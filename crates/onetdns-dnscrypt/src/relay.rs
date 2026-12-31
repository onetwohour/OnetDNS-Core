use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{fence, AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::isolation::catch_request;
use onetdns_core::listen::ACCEPT_RETRY;
use onetdns_core::poll::{Interest, Poller, Waker, Watch, WAITER};
use onetdns_core::timers::Timers;
use onetdns_core::upstream::{self, Room, Socket};

use crate::{read_qname, CLIENT_MAGIC_LEN, RESOLVER_MAGIC};

/// No client magic or DNS query starts with these.
pub const ANON_MAGIC: [u8; 10] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00];

/// The largest packet the protocol allows.
pub const MAX_PACKET: usize = 4096;

pub const MAX_ANONYMIZED: usize = ANON_MAGIC.len() + 16 + 2 + MAX_PACKET;

/// Resolver magic, nonce, MAC and a DNS header with one byte of padding.
const MIN_RESPONSE: usize = RESOLVER_MAGIC.len() + 24 + 16 + 12 + 1;

const MIN_QUERY: usize = MIN_RESPONSE;

/// dnscrypt-proxy's default query timeout.
const RELAY_TIMEOUT: Duration = Duration::from_secs(5);

/// A target flooding its socket cannot hold the thread.
const READS_PER_WAKE: usize = 8;

const RELAY_STACK_BYTES: usize = 128 * 1024;

pub fn is_anonymized(packet: &[u8]) -> bool {
    packet.starts_with(&ANON_MAGIC)
}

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
    queue: Sender<Query>,
    shared: Arc<Shared>,
}

struct Shared {
    waker: Waker,
    parked: AtomicBool,
    queued: AtomicUsize,
    room: Room,
    left: fn() -> usize,
}

impl Shared {
    fn fits(&self, queries: usize) -> bool {
        queries <= (self.left)() && self.room.fits(2 * queries)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.queue = mpsc::channel().0;
        self.shared.waker.wake();
    }
}

pub struct Forward {
    target: SocketAddr,
    packet: Vec<u8>,
    kind: Kind,
}

enum Kind {
    Query,
    Certificate { question: Vec<u8> },
}

enum Heard {
    Answer(usize),
    Nothing,
    Refused,
    Other,
}

struct Query {
    socket: Socket<UdpSocket>,
    forward: Forward,
    deadline: Instant,
    reply: Box<dyn FnOnce(&[u8]) + Send>,
}

impl Relay {
    pub fn new(
        allow_target: impl Fn(SocketAddr) -> bool + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Self::start(allow_target, upstream::left, Room::default())
    }

    fn start(
        allow_target: impl Fn(SocketAddr) -> bool + Send + Sync + 'static,
        left: fn() -> usize,
        room: Room,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            waker: Waker::new()?,
            parked: AtomicBool::new(false),
            queued: AtomicUsize::new(0),
            room,
            left,
        });
        let (queue, queries) = mpsc::channel();
        let (started, start) = mpsc::channel();
        let thread_shared = shared.clone();
        std::thread::Builder::new()
            .name("dnscrypt-relay".into())
            .stack_size(RELAY_STACK_BYTES)
            .spawn(move || wait_for_answers(&queries, &thread_shared, &started))?;
        start.recv().map_err(io::Error::other)??;
        Ok(Relay {
            allow_target: Box::new(allow_target),
            queue,
            shared,
        })
    }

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

    pub fn send(&self, forward: Forward, reply: impl FnOnce(&[u8]) + Send + 'static) {
        let shared = &*self.shared;
        if !shared.fits(shared.queued.fetch_add(1, Ordering::Relaxed) + 1) {
            shared.queued.fetch_sub(1, Ordering::Relaxed);
            onetdns_core::debug!(event = "dnscrypt.relay_busy", target = %forward.target, "The relay thread has fallen behind; dropped this relayed DNSCrypt query");
            return;
        }
        let handed = forward.open().is_ok_and(|socket| {
            let query = Query {
                socket,
                forward,
                deadline: Instant::now() + RELAY_TIMEOUT,
                reply: Box::new(reply),
            };
            self.queue.send(query).is_ok()
        });
        if !handed {
            shared.queued.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        // Pairs with `wait_for_answers`: this sees the thread parked, or it sees the query.
        fence(Ordering::SeqCst);
        if shared.parked.load(Ordering::Relaxed) && shared.parked.swap(false, Ordering::Relaxed) {
            shared.waker.wake();
        }
    }
}

fn wait_for_answers(handed: &Receiver<Query>, shared: &Shared, started: &Sender<io::Result<()>>) {
    let mut woken = Watch::default();
    let poller = Poller::new().and_then(|poller| {
        woken.follow(&poller, shared.waker.socket(), Interest::Read, WAITER)?;
        Ok(poller)
    });
    let mut table = match poller {
        Ok(poller) => Table::new(shared, poller),
        Err(error) => {
            let _ = started.send(Err(error));
            return;
        }
    };
    let _ = started.send(Ok(()));
    let mut ready = Vec::new();
    let mut buf = vec![0u8; MAX_PACKET + 1];
    while table.take(handed) {
        shared.parked.store(true, Ordering::Relaxed);
        // Pairs with the fence in `Relay::send`.
        fence(Ordering::SeqCst);
        if !table.take(handed) {
            return;
        }
        let due = table.timers.next_due();
        let wait = due.map(|at| at.saturating_duration_since(Instant::now()));
        let waited = table.poller.wait(&mut ready, wait);
        shared.parked.store(false, Ordering::Relaxed);
        if waited.is_err() {
            std::thread::sleep(ACCEPT_RETRY);
        }
        for event in &ready {
            if event.tag == WAITER {
                shared.waker.clear();
            } else {
                let _ = catch_request(|| table.on_ready(event.tag as usize, &mut buf));
            }
        }
        table.expire(Instant::now());
        let queued = shared.queued.load(Ordering::Relaxed);
        shared.room.shrink(2 * table.len().max(queued));
    }
}

struct Table<'a> {
    shared: &'a Shared,
    poller: Poller,
    slots: Vec<Option<Box<(Watch, Query)>>>,
    free: Vec<usize>,
    timers: Timers,
}

impl<'a> Table<'a> {
    fn new(shared: &'a Shared, poller: Poller) -> Self {
        Self {
            shared,
            poller,
            slots: Vec::new(),
            free: Vec::new(),
            timers: Timers::default(),
        }
    }

    fn len(&self) -> usize {
        self.slots.len() - self.free.len()
    }

    fn take(&mut self, handed: &Receiver<Query>) -> bool {
        loop {
            match handed.try_recv() {
                Ok(query) => {
                    self.shared.queued.fetch_sub(1, Ordering::Relaxed);
                    self.admit(query);
                }
                Err(error) => return error == TryRecvError::Empty,
            }
        }
    }

    fn admit(&mut self, query: Query) {
        while !self.shared.fits(self.len() + 1) && self.give_up_one() {
            onetdns_core::debug!(
                event = "dnscrypt.relay_full",
                "Too many relayed DNSCrypt queries are waiting; gave up the one waiting longest"
            );
        }
        let slot = self.free.pop().unwrap_or_else(|| {
            self.slots.push(None);
            self.slots.len() - 1
        });
        let mut watch = Watch::default();
        let tag = slot as u32;
        match watch.follow(&self.poller, &*query.socket, Interest::Read, tag) {
            Ok(()) => {
                self.timers.arm(slot, query.deadline);
                self.slots[slot] = Some(Box::new((watch, query)));
            }
            Err(_) => self.free.push(slot),
        }
    }

    fn give_up_one(&mut self) -> bool {
        while let Some(at) = self.timers.next_due() {
            if let Some(slot) = self.overdue(at) {
                self.remove(slot);
                return true;
            }
        }
        false
    }

    fn expire(&mut self, now: Instant) {
        while let Some(slot) = self.overdue(now) {
            self.remove(slot);
        }
    }

    fn overdue(&mut self, now: Instant) -> Option<usize> {
        while let Some(slot) = self.timers.due(now) {
            match self.slots[slot].as_deref() {
                Some((_, query)) if query.deadline <= now => return Some(slot),
                Some((_, query)) => self.timers.arm(slot, query.deadline),
                None => {}
            }
        }
        None
    }

    fn remove(&mut self, slot: usize) -> Option<Query> {
        let (_, query) = *self.slots[slot].take()?;
        self.free.push(slot);
        Some(query)
    }

    fn on_ready(&mut self, slot: usize, buf: &mut [u8]) {
        let Some(Some(waiting)) = self.slots.get(slot) else {
            return;
        };
        let heard = waiting.1.read(buf);
        if matches!(heard, Heard::Nothing) {
            return;
        }
        let ended = self.remove(slot);
        if let (Heard::Answer(len), Some(query)) = (heard, ended) {
            (query.reply)(&buf[..len]);
        }
    }
}

impl Query {
    fn read(&self, buf: &mut [u8]) -> Heard {
        // One byte more than the query, so a larger answer shows as such.
        let room = self.forward.packet.len() + 1;
        for _ in 0..READS_PER_WAKE {
            let received = self.socket.recv(&mut buf[..room]);
            match self.forward.hear(received, buf) {
                Heard::Other => {}
                heard => return heard,
            }
        }
        Heard::Nothing
    }
}

impl Forward {
    /// Connected, so the kernel drops datagrams from anywhere else.
    fn open(&self) -> io::Result<Socket<UdpSocket>> {
        let socket = upstream::udp_to(self.target)?;
        onetdns_core::udp::allow_fragmentation(&socket);
        socket.set_nonblocking(true)?;
        socket.send(&self.packet)?;
        Ok(socket)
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
            // The nonce follows a field whose size depends on the cipher; the client checks it.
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

fn kind_of(inner: &[u8]) -> Option<Kind> {
    if let Some(question) = certificate_lookup(inner) {
        return Some(Kind::Certificate { question });
    }
    // All 0xff would nest another anonymized packet, and seven zeros look like QUIC.
    let query = (MIN_QUERY..=MAX_PACKET).contains(&inner.len())
        && inner[..CLIENT_MAGIC_LEN] != [0xff; CLIENT_MAGIC_LEN]
        && inner[..7] != [0; 7];
    query.then_some(Kind::Query)
}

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
