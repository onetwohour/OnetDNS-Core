use std::convert::Infallible;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::udp::{shared_read_timeout, wake_readers, DRAIN_LIMIT};
use onetdns_core::workers::{Pool, Refused, Work};
use zeroize::Zeroizing;

use crate::relay::{self, Relay};
use crate::{
    decrypt_query, encrypt_response, Provider, CLIENT_MAGIC_LEN, CLIENT_NONCE_LEN, PUBKEY_LEN,
    RESOLVER_MAGIC,
};

const HEADER_LEN: usize = CLIENT_MAGIC_LEN + PUBKEY_LEN + CLIENT_NONCE_LEN;

const AEAD_TAG_LEN: usize = 16;

const RESPONSE_OVERHEAD: usize = RESOLVER_MAGIC.len() + 24 + AEAD_TAG_LEN;

const PAD_BLOCK: usize = 64;

/// A UDP response must not be longer than the query that asked for it, or a small spoofed query
/// becomes an amplifier. The plaintext is padded to a multiple of 64 with at least one byte of
/// padding, so the budget is what remains after that. Zero means no answer fits.
fn response_budget(query_len: usize) -> usize {
    let room = query_len.saturating_sub(RESPONSE_OVERHEAD);
    (room / PAD_BLOCK * PAD_BLOCK).saturating_sub(1)
}

/// TCP confirms the source with its handshake, so amplification does not apply; only the 16-bit
/// length prefix limits the answer.
const TCP_RESPONSE_BUDGET: usize = u16::MAX as usize - RESPONSE_OVERHEAD - PAD_BLOCK;

/// A TCP query has no reason to grow with the answer, and trusting the length prefix alone would
/// let the sender choose how much memory we allocate.
pub const MAX_TCP_QUERY: usize = 8192;

/// The DNS server behind a listener. It sees plain DNS messages, never their envelopes, and answers
/// within `budget` bytes.
pub trait Handler {
    /// Answers what needs no upstream, on the thread that read the query.
    fn local(&self, query: &[u8], src: SocketAddr, budget: usize) -> Local;

    /// Answers anything, waiting on upstreams if it must.
    fn resolve(&self, query: &[u8], src: SocketAddr, budget: usize) -> Option<Vec<u8>>;

    /// Whether `src` may have what bypasses the pipeline: a certificate, which anyone can ask for
    /// without encryption, and a relayed answer. Without this check both would be amplification
    /// paths past access control and rate limiting.
    fn allowed(&self, src: SocketAddr) -> bool;

    /// Asked first about every UDP packet: a source dropped by address gets nothing whatever the
    /// packet holds, so it must not cost a key exchange.
    fn drops(&self, src: SocketAddr) -> bool;
}

/// What `Handler::local` made of a query.
pub enum Local {
    Answer(Vec<u8>),
    /// Nothing goes back.
    Drop,
    /// It waits on upstreams, so `Handler::resolve` answers it.
    Resolve,
}

/// A query out of its envelope, with the key and nonce that seal its answer.
struct Query {
    message: Vec<u8>,
    src: SocketAddr,
    budget: usize,
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; CLIENT_NONCE_LEN],
}

impl Query {
    /// The memory it holds while it waits for a spare.
    fn bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.message.capacity()
    }

    /// None when the answer is over the budget.
    fn seal(&self, answer: &[u8]) -> Option<Vec<u8>> {
        if answer.len() > self.budget {
            onetdns_core::debug!(event = "dnscrypt.response_over_budget", client = %self.src, len = answer.len(), budget = self.budget, "Response exceeds the size budget; not sent");
            return None;
        }
        let (nonce, ct) = encrypt_response(&self.key, &self.nonce, answer);
        let mut out = Vec::with_capacity(RESOLVER_MAGIC.len() + nonce.len() + ct.len());
        out.extend_from_slice(&RESOLVER_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Some(out)
    }
}

enum Packet {
    Query(Query),
    /// The answer to a certificate lookup.
    Certificate(Vec<u8>),
}

/// Shared by UDP and TCP. The first 8 bytes tell an encrypted query (client magic) from a possible
/// certificate lookup; anything else gets nothing. Over UDP the budget keeps the answer within the
/// query length.
fn open<H: Handler>(
    provider: &Provider,
    packet: &[u8],
    src: SocketAddr,
    over_udp: bool,
    handler: &H,
) -> Option<Packet> {
    if packet.len() >= CLIENT_MAGIC_LEN && packet[..CLIENT_MAGIC_LEN] == provider.client_magic {
        if packet.len() < HEADER_LEN + AEAD_TAG_LEN {
            return None;
        }
        // Before the key exchange: a packet too short to carry any answer must not cost a scalar
        // multiplication and a decryption.
        let budget = if over_udp {
            response_budget(packet.len())
        } else {
            TCP_RESPONSE_BUDGET
        };
        if budget == 0 {
            return None;
        }
        let mut client_pk = [0u8; PUBKEY_LEN];
        client_pk.copy_from_slice(&packet[CLIENT_MAGIC_LEN..CLIENT_MAGIC_LEN + PUBKEY_LEN]);
        let mut nonce = [0u8; CLIENT_NONCE_LEN];
        nonce.copy_from_slice(&packet[CLIENT_MAGIC_LEN + PUBKEY_LEN..HEADER_LEN]);

        let key = provider.shared_key(&client_pk);
        let Some(message) = decrypt_query(&key, &nonce, &packet[HEADER_LEN..]) else {
            onetdns_core::trace!(%src, "Could not decrypt DNSCrypt request");
            return None;
        };
        Some(Packet::Query(Query {
            message,
            src,
            budget,
            key,
            nonce,
        }))
    } else if handler.allowed(src) {
        provider.cert_txt_response(packet).map(Packet::Certificate)
    } else {
        None
    }
}

/// One TCP transaction. The returned payload has no length prefix.
pub fn respond<H: Handler>(
    provider: &Provider,
    packet: &[u8],
    src: SocketAddr,
    handler: &H,
) -> Option<Vec<u8>> {
    match open(provider, packet, src, false, handler)? {
        Packet::Query(query) => {
            query.seal(&handler.resolve(&query.message, query.src, query.budget)?)
        }
        Packet::Certificate(answer) => Some(answer),
    }
}

/// Logs only every power-of-two failure: an unreachable client sending many queries would otherwise
/// turn logging into load.
fn record_send_error(src: SocketAddr, error: &std::io::Error) {
    use std::sync::atomic::AtomicU64;
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "dnscrypt.send_failed", client = %src, count = count, %error, "Could not send DNSCrypt response");
    }
}

fn send(socket: &UdpSocket, packet: &[u8], to: SocketAddr) {
    if let Err(error) = socket.send_to(packet, to) {
        record_send_error(to, &error);
    }
}

/// Seals `answer` and sends it to whoever asked.
fn reply(socket: &UdpSocket, query: &Query, answer: &[u8]) {
    if let Some(sealed) = query.seal(answer) {
        send(socket, &sealed, query.src);
    }
}

static DROPPED: AtomicU64 = AtomicU64::new(0);

/// UDP queries dropped because every spare of their reader was busy and its queue was full, or
/// because they still waited once `DRAIN_LIMIT` had passed after the readers stopped.
pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

/// What the spares of one reader do: resolve what waits on upstreams, so the reader goes on
/// reading, and answer through the socket.
struct Spares<H> {
    socket: Arc<Socket>,
    handler: Arc<H>,
    /// Set when the readers stop; what still waits past it is dropped.
    drain_until: OnceLock<Instant>,
}

impl<H: Handler> Spares<H> {
    fn resolve(&self, query: &Query) {
        if let Some(answer) = self
            .handler
            .resolve(&query.message, query.src, query.budget)
        {
            reply(&self.socket.udp, query, &answer);
        }
    }
}

impl<H: Handler + Send + Sync + 'static> Work for Spares<H> {
    type Job = Query;
    type Local = ();

    fn local(&self) {}

    fn run(&self, (): &mut (), query: Query) {
        if self
            .drain_until
            .get()
            .is_some_and(|until| Instant::now() >= *until)
        {
            DROPPED.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.resolve(&query);
    }
}

/// The listener socket, shared by the readers and the spares answering for them. Dropping the last
/// holder closes the socket and then `_closed`, which `serve` waits on.
struct Socket {
    udp: UdpSocket,
    _closed: Sender<Infallible>,
}

/// How often a reader on Unix, or the waiting thread on Windows, looks at the shutdown signal.
const SHUTDOWN_POLL: Duration = Duration::from_millis(500);

/// `workers` threads read the socket. A reader answers what needs no upstream itself and hands the
/// rest to its spares, so a query waiting on its upstreams does not leave the socket unread. While
/// every spare is busy the query waits in the reader's share of the receive buffer, and a full
/// share drops it as a full buffer would; the reader resolves a query itself only when it has no
/// spare at all. Each packet runs inside a fault isolation boundary, so a panic from a crafted
/// packet cannot kill a thread.
///
/// Returns once every query read has been answered, or dropped for still waiting `DRAIN_LIMIT`
/// after the readers stopped. Every reader must end on shutdown, or the socket stays bound after a
/// reload: on Unix they see the signal through the socket's receive timeout, and on Windows this
/// thread wakes them. Calls `ready` once a reader runs; an error before that means none will.
pub fn serve<H: Handler + Send + Sync + 'static>(
    provider: Provider,
    socket: UdpSocket,
    handler: Arc<H>,
    relay: Option<Arc<Relay>>,
    workers: usize,
    shutdown: &AtomicBool,
    ready: impl FnOnce(),
) -> std::io::Result<()> {
    let timeout = shared_read_timeout(SHUTDOWN_POLL);
    if let Err(error) = socket.set_read_timeout(timeout) {
        onetdns_core::error!(event = "dnscrypt.read_timeout_failed", %error, "Could not set a receive timeout; the DNSCrypt workers will not exit on reload and will keep the port bound");
    }
    let addr = socket.local_addr();
    let share = onetdns_core::udp::receive_buffer(&socket)? / workers.max(1);
    let (closed, all_closed) = std::sync::mpsc::channel();
    let socket = Arc::new(Socket {
        udp: socket,
        _closed: closed,
    });
    let spares: Vec<_> = (0..workers.max(1))
        .map(|_| {
            let spares = Spares {
                socket: socket.clone(),
                handler: handler.clone(),
                drain_until: OnceLock::new(),
            };
            Pool::new("dnscrypt-spare", spares, share)
        })
        .collect();
    let served = std::thread::scope(|scope| {
        let mut readers = Vec::new();
        for (index, spares) in spares.iter().enumerate() {
            let spawned = std::thread::Builder::new()
                .name(format!("dnscrypt-worker-{index}"))
                .spawn_scoped(scope, || {
                    read_and_answer(spares, &provider, relay.as_ref(), shutdown)
                });
            match spawned {
                Ok(reader) => readers.push(reader),
                Err(error) if readers.is_empty() => return Err(error),
                Err(error) => {
                    onetdns_core::error!(event = "dnscrypt.worker_spawn_failed", started = readers.len(), wanted = workers, %error, "Could not start every DNSCrypt worker; answering with fewer");
                    break;
                }
            }
        }
        ready();
        if timeout.is_none() {
            while !shutdown.load(Ordering::Relaxed) {
                std::thread::sleep(SHUTDOWN_POLL);
            }
            let running = || {
                readers
                    .iter()
                    .filter(|reader| !reader.is_finished())
                    .count()
            };
            if addr.and_then(|addr| wake_readers(addr, running)).is_err() {
                onetdns_core::error!(event = "dnscrypt.wake_failed", "Could not wake the DNSCrypt workers; shutdown waits until each receives its next query");
            }
        }
        Ok(())
    });
    // With the readers gone no query is handed over; the spares answer what they hold.
    let drain_until = Instant::now() + DRAIN_LIMIT;
    for spares in &spares {
        let _ = spares.work().drain_until.set(drain_until);
    }
    let panicked: usize = spares.iter().map(|spares| spares.close(None)).sum();
    if panicked > 0 {
        onetdns_core::error!(
            event = "dnscrypt.spare_panicked",
            spares = panicked,
            "A DNSCrypt spare thread exited outside a request boundary"
        );
    }
    drop(spares);
    drop(socket);
    // Nothing is ever sent; this returns once a relayed answer being sent lets the socket go too.
    let _ = all_closed.recv();
    served
}

fn read_and_answer<H: Handler + Send + Sync + 'static>(
    spares: &Arc<Pool<Spares<H>>>,
    provider: &Provider,
    relay: Option<&Arc<Relay>>,
    shutdown: &AtomicBool,
) {
    let Spares {
        socket, handler, ..
    } = spares.work();
    let mut buf = vec![0u8; relay::MAX_ANONYMIZED];
    // Checked before receiving, not after: a query read during a handoff must still be answered.
    while !shutdown.load(Ordering::Relaxed) {
        let (n, src) = match socket.udp.recv_from(&mut buf) {
            Ok(x) => x,
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => {
                onetdns_core::debug!(event = "dnscrypt.recv_failed", error = %e, "Failed to receive DNSCrypt packet");
                continue;
            }
        };
        let packet = &buf[..n];

        let _ = onetdns_core::isolation::catch_request(|| {
            if handler.drops(src) {
                return;
            }
            if let Some(relay) = relay.filter(|_| relay::is_anonymized(packet)) {
                if let Some(forward) = relay.accept(packet).filter(|_| handler.allowed(src)) {
                    // Weakly, so a late answer cannot keep the port bound after shutdown.
                    let socket = Arc::downgrade(socket);
                    relay.send(forward, move |answer| {
                        if let Some(socket) = socket.upgrade() {
                            send(&socket.udp, answer, src);
                        }
                    });
                }
                return;
            }
            match open(provider, packet, src, true, handler.as_ref()) {
                Some(Packet::Query(query)) => answer_or_hand_off(spares, query),
                Some(Packet::Certificate(answer)) => send(&socket.udp, &answer, src),
                None => {}
            }
        });
    }
}

/// Answers on this thread what needs no upstream and leaves the rest to a spare.
fn answer_or_hand_off<H: Handler + Send + Sync + 'static>(
    spares: &Arc<Pool<Spares<H>>>,
    query: Query,
) {
    let work = spares.work();
    match work.handler.local(&query.message, query.src, query.budget) {
        Local::Answer(answer) => reply(&work.socket.udp, &query, &answer),
        Local::Drop => {}
        Local::Resolve => match spares.submit_with(query.bytes(), || query) {
            Ok(()) => {}
            Err(Refused::Full(_)) => {
                DROPPED.fetch_add(1, Ordering::Relaxed);
            }
            // With no spare at all the socket waits here, as it does behind a busy Do53 reader.
            Err(Refused::Unserved(query)) => work.resolve(&query()),
        },
    }
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;
