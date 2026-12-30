//! Anonymized DNSCrypt relay. A client puts a server's address in front of its packet; the relay
//! sends the packet on over UDP and passes the answer back, so the server sees the relay's address
//! instead of the client's. Anyone can name any address, so only packets that look like DNSCrypt
//! go out, only to targets the operator allows, and only a reply to that packet, no larger than it,
//! comes back.

use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{fence, AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::poll::{AsSocket, Bell, Interest, PollSet};
use onetdns_core::udp::RecvWait;

use crate::{read_qname, CLIENT_MAGIC_LEN, RESOLVER_MAGIC};

/// Eight 0xff bytes and two zeros, which no client magic or DNS query starts with. An IPv6 or
/// IPv4-mapped address and a big-endian port follow.
pub const ANON_MAGIC: [u8; 10] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00];

/// The largest packet the protocol allows.
pub const MAX_PACKET: usize = 4096;

/// The largest packet a client sends a relay: the target's address and port, then the packet.
pub const MAX_ANONYMIZED: usize = ANON_MAGIC.len() + 16 + 2 + MAX_PACKET;

/// Resolver magic, nonce, MAC and a DNS header with one byte of padding.
const MIN_RESPONSE: usize = RESOLVER_MAGIC.len() + 24 + 16 + 12 + 1;

/// No answer fits a shorter query.
const MIN_QUERY: usize = MIN_RESPONSE;

/// Clients give up on a server after about this long: dnscrypt-proxy's default query timeout.
const RELAY_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the relay thread sleeps with nothing to wait for, in case a ring was lost.
const IDLE_WAIT: Duration = Duration::from_secs(1);

/// Keeps a lasting poll failure from spinning.
const POLL_FAILURE_PAUSE: Duration = Duration::from_millis(10);

/// Datagrams read from one target per wake, so a target flooding its socket cannot hold the thread.
const READS_PER_WAKE: usize = 8;

const RELAY_STACK_BYTES: usize = 128 * 1024;

pub fn is_anonymized(packet: &[u8]) -> bool {
    packet.starts_with(&ANON_MAGIC)
}

/// `packet` as a client sends it to a relay to have it passed on to `target`.
pub fn wrap(target: SocketAddr, packet: &[u8]) -> Vec<u8> {
    let ip = match target.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    let mut wrapped = Vec::with_capacity(MAX_ANONYMIZED - MAX_PACKET + packet.len());
    wrapped.extend_from_slice(&ANON_MAGIC);
    wrapped.extend_from_slice(&ip.octets());
    wrapped.extend_from_slice(&target.port().to_be_bytes());
    wrapped.extend_from_slice(packet);
    wrapped
}

pub struct Relay {
    allow_target: Box<dyn Fn(SocketAddr) -> bool + Send + Sync>,
    queue: Sender<Waiting>,
    /// Queries handed to the relay thread and not yet taken, counted in before their sockets open.
    queued: Arc<AtomicUsize>,
    /// The most sockets the queue may hold, and the relay thread may wait on.
    limit: usize,
    bell: SocketAddr,
    /// Set while the relay thread waits, so only a query handed over then rings it.
    parked: Arc<AtomicBool>,
}

/// A packet accepted for relaying, with where it goes.
pub struct Forward {
    target: SocketAddr,
    packet: Vec<u8>,
    kind: Kind,
}

enum Kind {
    Query,
    /// The question as `read_qname` gives it, with type and class.
    Certificate {
        question: Vec<u8>,
    },
}

/// What one receive from the target amounts to.
enum Heard {
    Answer(usize),
    Nothing,
    /// The target's port is closed, so no answer will come.
    Refused,
    /// Not the answer; the wait goes on.
    Other,
}

/// A relayed UDP query whose answer the relay thread waits for.
struct Waiting {
    socket: UdpSocket,
    forward: Forward,
    deadline: Instant,
    reply: Option<Box<dyn FnOnce(&[u8]) + Send>>,
}

/// The relay thread's end of the queue.
struct Handed {
    queries: Receiver<Waiting>,
    queued: Arc<AtomicUsize>,
}

impl Handed {
    fn take(&self) -> Result<Waiting, TryRecvError> {
        let query = self.queries.try_recv()?;
        self.queued.fetch_sub(1, Ordering::Relaxed);
        Ok(query)
    }
}

impl Relay {
    /// Starts the relay thread, which waits on every relayed UDP query at once. It ends within
    /// `RELAY_TIMEOUT` of the relay being dropped.
    pub fn new(
        allow_target: impl Fn(SocketAddr) -> bool + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Self::start(allow_target, socket_limit())
    }

    fn start(
        allow_target: impl Fn(SocketAddr) -> bool + Send + Sync + 'static,
        limit: usize,
    ) -> io::Result<Self> {
        let bell = Bell::new()?;
        let addr = bell.addr();
        // `queued` bounds it; a bounded channel would allocate all `limit` slots up front.
        let (queue, queries) = mpsc::channel();
        let queued = Arc::new(AtomicUsize::new(0));
        let handed = Handed {
            queries,
            queued: queued.clone(),
        };
        let parked = Arc::new(AtomicBool::new(false));
        let thread_parked = parked.clone();
        std::thread::Builder::new()
            .name("dnscrypt-relay".into())
            .stack_size(RELAY_STACK_BYTES)
            .spawn(move || wait_for_answers(&handed, &bell, &thread_parked, limit))?;
        Ok(Relay {
            allow_target: Box::new(allow_target),
            queue,
            queued,
            limit,
            bell: addr,
            parked,
        })
    }

    /// None when `packet` must not be relayed: not anonymized, not DNSCrypt inside, or headed for a
    /// target the operator does not allow.
    pub fn accept(&self, packet: &[u8]) -> Option<Forward> {
        let rest = packet.strip_prefix(&ANON_MAGIC)?;
        let (address, rest) = rest.split_first_chunk::<16>()?;
        let (port, inner) = rest.split_first_chunk::<2>()?;
        let ip = IpAddr::V6(Ipv6Addr::from(*address)).to_canonical();
        let target = SocketAddr::new(ip, u16::from_be_bytes(*port));
        let kind = kind_of(inner)?;
        (self.allow_target)(target).then(|| Forward {
            target,
            packet: inner.to_vec(),
            kind,
        })
    }

    /// For UDP, whose listener cannot wait: sends the packet on and leaves the wait to the relay
    /// thread, which passes the answer to `reply`. Dropped when that thread has fallen behind.
    pub fn send(&self, forward: Forward, reply: impl FnOnce(&[u8]) + Send + 'static) {
        let room = self
            .queued
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |queued| {
                (queued < self.limit).then_some(queued + 1)
            });
        if room.is_err() {
            onetdns_core::debug!(event = "dnscrypt.relay_busy", target = %forward.target, "The relay thread has fallen behind; dropped this relayed DNSCrypt query");
            return;
        }
        let sent = forward.open().filter(|socket| {
            socket.set_nonblocking(true).is_ok() && socket.send(&forward.packet).is_ok()
        });
        let Some(socket) = sent else {
            self.queued.fetch_sub(1, Ordering::Relaxed);
            return;
        };
        let query = Waiting {
            socket,
            forward,
            deadline: Instant::now() + RELAY_TIMEOUT,
            reply: Some(Box::new(reply)),
        };
        if self.queue.send(query).is_err() {
            self.queued.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        // Pairs with the fence in `wait_for_answers`: this sees the thread parked, or the thread
        // sees the query.
        fence(Ordering::SeqCst);
        if self.parked.load(Ordering::Relaxed) && self.parked.swap(false, Ordering::Relaxed) {
            onetdns_core::poll::ring(self.bell);
        }
    }
}

/// Each query holds a socket from before it is handed over until it is done, so the queue and the
/// relay thread's table get half each of an eighth of the descriptor limit. The forward socket
/// pool takes a quarter.
fn socket_limit() -> usize {
    (onetdns_core::udp::descriptor_limit() / 16).max(1)
}

/// The relay thread. When the table is full, the query that has waited longest gives way.
fn wait_for_answers(handed: &Handed, bell: &Bell, parked: &AtomicBool, limit: usize) {
    let mut waiting = VecDeque::new();
    let mut set = PollSet::default();
    let mut buf = vec![0u8; MAX_PACKET + 1];
    let admit = |waiting: &mut VecDeque<Waiting>, query| {
        if waiting.len() >= limit && waiting.pop_front().is_some() {
            onetdns_core::debug!(
                event = "dnscrypt.relay_full",
                "Too many relayed DNSCrypt queries are waiting; gave up the one waiting longest"
            );
        }
        waiting.push_back(query);
    };
    loop {
        loop {
            match handed.take() {
                Ok(query) => admit(&mut waiting, query),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }
        let now = Instant::now();
        waiting.retain(|query| query.deadline > now);
        parked.store(true, Ordering::Relaxed);
        // Pairs with the fence in `Relay::send`.
        fence(Ordering::SeqCst);
        match handed.take() {
            Ok(query) => {
                parked.store(false, Ordering::Relaxed);
                admit(&mut waiting, query);
                continue;
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => return,
        }
        let timeout = waiting
            .iter()
            .map(|query| query.deadline)
            .min()
            .map_or(IDLE_WAIT, |deadline| {
                deadline.saturating_duration_since(now)
            });
        let sockets = std::iter::once(bell.socket())
            .chain(waiting.iter().map(|query| &query.socket))
            .map(|socket| (socket as &dyn AsSocket, Interest::Read));
        let waited = set.wait(sockets, timeout);
        parked.store(false, Ordering::Relaxed);
        if waited.is_err() {
            std::thread::sleep(POLL_FAILURE_PAUSE);
            continue;
        }
        if set.ready(0) {
            bell.drain();
        }
        let mut index = 0;
        let _ = onetdns_core::isolation::catch_request(|| {
            waiting.retain_mut(|query| {
                index += 1;
                !(set.ready(index) && query.read(&mut buf))
            });
        });
    }
}

impl Waiting {
    /// True once the exchange is over: answered, or refused by the target.
    fn read(&mut self, buf: &mut [u8]) -> bool {
        // One byte more than the query, so a larger answer shows as such.
        let room = self.forward.packet.len() + 1;
        for _ in 0..READS_PER_WAKE {
            let received = self.socket.recv(&mut buf[..room]);
            match self.forward.hear(received, buf) {
                Heard::Answer(len) => {
                    if let Some(reply) = self.reply.take() {
                        reply(&buf[..len]);
                    }
                    return true;
                }
                Heard::Refused => return true,
                Heard::Nothing => return false,
                Heard::Other => {}
            }
        }
        false
    }
}

impl Forward {
    /// Sends the packet to its target and waits for the answer.
    pub fn exchange(&self) -> Option<Vec<u8>> {
        let socket = self.open()?;
        socket.send(&self.packet).ok()?;
        let deadline = Instant::now() + RELAY_TIMEOUT;
        // One byte more than the query, so a larger answer shows as such.
        let mut buf = vec![0u8; self.packet.len() + 1];
        loop {
            let wait = RecvWait::new(deadline.saturating_duration_since(Instant::now()));
            wait.install(&socket).ok()?;
            let received = wait.recv(&socket, &mut buf);
            match self.hear(received, &buf) {
                Heard::Answer(len) => return Some(buf[..len].to_vec()),
                Heard::Nothing | Heard::Refused => return None,
                Heard::Other if Instant::now() >= deadline => return None,
                Heard::Other => {}
            }
        }
    }

    /// A new socket on an ephemeral port, connected to the target so the kernel drops datagrams
    /// from anywhere else.
    fn open(&self) -> Option<UdpSocket> {
        let socket = onetdns_core::udp::connect(self.target).ok()?;
        onetdns_core::udp::allow_fragmentation(&socket);
        Some(socket)
    }

    fn hear(&self, received: io::Result<usize>, buf: &[u8]) -> Heard {
        match received {
            Ok(len) if len <= self.packet.len() && self.answered_by(&buf[..len]) => {
                Heard::Answer(len)
            }
            Ok(_) => Heard::Other,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                Heard::Nothing
            }
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                ) =>
            {
                Heard::Refused
            }
            // Windows fails the receive of a datagram larger than the buffer.
            Err(_) => Heard::Other,
        }
    }

    fn answered_by(&self, response: &[u8]) -> bool {
        match &self.kind {
            // The client nonce sits after a key-exchange field whose size depends on the
            // encryption system, so only the client checks it.
            Kind::Query => response.len() >= MIN_RESPONSE && response.starts_with(&RESOLVER_MAGIC),
            Kind::Certificate { question } => {
                response.len() >= 12
                    && response[..2] == self.packet[..2]
                    && response[2] & 0x80 != 0
                    && response[4..6] == [0, 1]
                    && certificate_question_at(response) == Some(question.clone())
            }
        }
    }
}

/// A sealed query, or a lookup of a provider's certificates.
fn kind_of(inner: &[u8]) -> Option<Kind> {
    if let Some(question) = certificate_lookup(inner) {
        return Some(Kind::Certificate { question });
    }
    // A client magic of all 0xff would nest another anonymized packet, and seven zeros would look
    // like QUIC to a server sharing the port.
    let query = (MIN_QUERY..=MAX_PACKET).contains(&inner.len())
        && inner[..CLIENT_MAGIC_LEN] != [0xff; CLIENT_MAGIC_LEN]
        && inner[..7] != [0; 7];
    query.then_some(Kind::Query)
}

/// One TXT question and nothing else but an OPT record for padding.
fn certificate_lookup(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 12 || packet.len() > MAX_PACKET {
        return None;
    }
    let count = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
    let plain_query = packet[2] & 0xf8 == 0;
    if !plain_query || count(4) != 1 || count(6) != 0 || count(8) != 0 || count(10) > 1 {
        return None;
    }
    certificate_question_at(packet)
}

/// The first question if it asks TXT IN of a name starting `2.dnscrypt`, as provider names do.
fn certificate_question_at(packet: &[u8]) -> Option<Vec<u8>> {
    let (mut name, end) = read_qname(packet, 12)?;
    let kind = packet.get(end..end + 4)?;
    let provider_like = name.starts_with(&[1, b'2']) && name.get(3..11) == Some(&b"dnscrypt"[..]);
    if !provider_like || kind != [0, 16, 0, 1] {
        return None;
    }
    name.extend_from_slice(kind);
    Some(name)
}

#[cfg(test)]
#[path = "../tests/unit/relay.rs"]
mod tests;
