use std::convert::Infallible;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::udp::{shared_read_timeout, wake_readers, DRAIN_LIMIT};
use onetdns_core::workers::{Pool, Refused, Work};
use onetdns_core::Counter;
use zeroize::Zeroizing;

use crate::relay::{self, Relay};
use crate::{
    decrypt_query, encrypt_response, padded_len, Provider, CLIENT_MAGIC_LEN, CLIENT_NONCE_LEN,
    PAD_BLOCK, PUBKEY_LEN, RESOLVER_MAGIC,
};

const HEADER_LEN: usize = CLIENT_MAGIC_LEN + PUBKEY_LEN + CLIENT_NONCE_LEN;

const AEAD_TAG_LEN: usize = 16;

const RESPONSE_OVERHEAD: usize = RESOLVER_MAGIC.len() + 24 + AEAD_TAG_LEN;

/// How long an answer may be when its packet may take `largest` bytes. The plaintext is padded to a
/// multiple of 64 with at least one byte of padding. Zero means no answer fits.
fn response_budget(largest: usize) -> usize {
    let room = largest.saturating_sub(RESPONSE_OVERHEAD);
    (room / PAD_BLOCK * PAD_BLOCK).saturating_sub(1)
}

/// The DNS server behind a UDP listener. It sees plain DNS messages, never their envelopes, and
/// answers within `budget` bytes.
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

/// What seals the answer to one query.
pub struct Envelope {
    budget: usize,
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; CLIENT_NONCE_LEN],
}

impl Envelope {
    /// Appends the packet that carries `answer` to `out`, or nothing when it is over the budget.
    #[must_use]
    pub fn seal(&self, answer: &[u8], out: &mut Vec<u8>) -> bool {
        if answer.len() > self.budget {
            onetdns_core::debug!(
                event = "dnscrypt.response_over_budget",
                len = answer.len(),
                budget = self.budget,
                "Response exceeds the size budget; not sent"
            );
            return false;
        }
        out.reserve(RESPONSE_OVERHEAD + padded_len(answer.len()));
        out.extend_from_slice(&RESOLVER_MAGIC);
        encrypt_response(&self.key, &self.nonce, answer, out);
        true
    }
}

/// A query that waits for a spare.
struct Query {
    message: Box<[u8]>,
    src: SocketAddr,
    envelope: Envelope,
}

pub enum Packet<'a> {
    Query(&'a [u8], Envelope),
    /// The answer to a certificate lookup.
    Certificate(Vec<u8>),
}

/// The first 8 bytes tell an encrypted query (client magic), which is decrypted where it lies, from
/// a possible certificate lookup, answered when `allowed`; anything else gets nothing. The answer
/// takes `largest` bytes at most: over UDP no more than the query, or a small spoofed query becomes
/// an amplifier.
pub fn open<'a>(
    provider: &Provider,
    packet: &'a mut [u8],
    largest: usize,
    allowed: impl FnOnce() -> bool,
) -> Option<Packet<'a>> {
    if packet.starts_with(&provider.client_magic) {
        if packet.len() < HEADER_LEN + AEAD_TAG_LEN {
            return None;
        }
        // Before the key exchange: a packet too short to carry any answer must not cost a scalar
        // multiplication and a decryption.
        let budget = response_budget(largest);
        if budget == 0 {
            return None;
        }
        let mut client_pk = [0u8; PUBKEY_LEN];
        client_pk.copy_from_slice(&packet[CLIENT_MAGIC_LEN..CLIENT_MAGIC_LEN + PUBKEY_LEN]);
        let mut nonce = [0u8; CLIENT_NONCE_LEN];
        nonce.copy_from_slice(&packet[CLIENT_MAGIC_LEN + PUBKEY_LEN..HEADER_LEN]);

        let key = provider.shared_key(&client_pk);
        let message = decrypt_query(&key, &nonce, &mut packet[HEADER_LEN..])?;
        let envelope = Envelope { budget, key, nonce };
        Some(Packet::Query(message, envelope))
    } else if allowed() {
        provider.cert_txt_response(packet).map(Packet::Certificate)
    } else {
        None
    }
}

/// An unreachable client sending many queries repeats this, so only some are logged.
fn record_send_error(src: SocketAddr, error: &std::io::Error) {
    static FAILURES: LazyLock<Counter> = LazyLock::new(Counter::default);
    if let Some(count) = FAILURES.sampled() {
        onetdns_core::warn!(event = "dnscrypt.send_failed", client = %src, count = count, %error, "Could not send DNSCrypt response");
    }
}

fn send(socket: &UdpSocket, packet: &[u8], to: SocketAddr) {
    if let Err(error) = socket.send_to(packet, to) {
        record_send_error(to, &error);
    }
}

/// Seals `answer` in `out` and sends it to whoever asked.
fn reply(
    socket: &UdpSocket,
    src: SocketAddr,
    envelope: &Envelope,
    answer: &[u8],
    out: &mut Vec<u8>,
) {
    out.clear();
    if envelope.seal(answer, out) {
        send(socket, out, src);
    }
}

static DROPPED: LazyLock<Counter> = LazyLock::new(Counter::default);

/// UDP queries dropped because every spare of their reader was busy and its queue was full, or
/// because they still waited once `DRAIN_LIMIT` had passed after the readers stopped.
pub fn dropped() -> u64 {
    DROPPED.total()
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
    fn resolve(&self, message: &[u8], src: SocketAddr, envelope: &Envelope, out: &mut Vec<u8>) {
        if let Some(answer) = self.handler.resolve(message, src, envelope.budget) {
            reply(&self.socket.udp, src, envelope, &answer, out);
        }
    }
}

impl<H: Handler + Send + Sync + 'static> Work for Spares<H> {
    type Job = Query;
    type Local = Vec<u8>;

    fn local(&self) -> Vec<u8> {
        Vec::new()
    }

    fn run(&self, out: &mut Vec<u8>, query: Query) {
        if self
            .drain_until
            .get()
            .is_some_and(|until| Instant::now() >= *until)
        {
            DROPPED.add(1);
            return;
        }
        self.resolve(&query.message, query.src, &query.envelope, out);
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
    let mut out = Vec::new();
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
        let packet = &mut buf[..n];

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
            match open(provider, packet, n, || handler.allowed(src)) {
                Some(Packet::Query(message, envelope)) => {
                    answer_or_hand_off(spares, message, src, envelope, &mut out)
                }
                Some(Packet::Certificate(answer)) => send(&socket.udp, &answer, src),
                None => {}
            }
        });
    }
}

/// Answers on this thread what needs no upstream and leaves the rest to a spare.
fn answer_or_hand_off<H: Handler + Send + Sync + 'static>(
    spares: &Arc<Pool<Spares<H>>>,
    message: &[u8],
    src: SocketAddr,
    envelope: Envelope,
    out: &mut Vec<u8>,
) {
    let work = spares.work();
    match work.handler.local(message, src, envelope.budget) {
        Local::Answer(answer) => return reply(&work.socket.udp, src, &envelope, &answer, out),
        Local::Drop => return,
        Local::Resolve => {}
    }
    let bytes = std::mem::size_of::<Query>() + message.len();
    let query = || Query {
        message: message.into(),
        src,
        envelope,
    };
    match spares.submit_with(bytes, query) {
        Ok(()) => {}
        Err(Refused::Full(_)) => {
            DROPPED.add(1);
        }
        // With no spare at all the socket waits here, as it does behind a busy Do53 reader.
        Err(Refused::Unserved(query)) => {
            let query = query();
            work.resolve(&query.message, src, &query.envelope, out);
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;
