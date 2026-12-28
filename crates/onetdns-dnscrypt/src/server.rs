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
pub(crate) mod tests {
    use super::*;
    use std::sync::mpsc::{self, Receiver};
    use std::sync::Mutex;

    /// Leaves every query to `resolve`, which `answer` answers.
    pub(crate) struct Answering<F> {
        answer: F,
        allow: Arc<AtomicBool>,
        drop: bool,
    }

    impl<F: Fn(&[u8]) -> Option<Vec<u8>>> Answering<F> {
        /// Gating nothing.
        pub(crate) fn new(answer: F) -> Self {
            Answering {
                answer,
                allow: Arc::new(AtomicBool::new(true)),
                drop: false,
            }
        }
    }

    impl<F: Fn(&[u8]) -> Option<Vec<u8>>> Handler for Answering<F> {
        fn local(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Local {
            Local::Resolve
        }

        fn resolve(&self, query: &[u8], _src: SocketAddr, _budget: usize) -> Option<Vec<u8>> {
            (self.answer)(query)
        }

        fn allowed(&self, _src: SocketAddr) -> bool {
            self.allow.load(Ordering::Relaxed)
        }

        fn drops(&self, _src: SocketAddr) -> bool {
            self.drop
        }
    }

    #[test]
    /// The budget is the DNS message length; magic, nonce, tag and padding to a multiple of 64 make
    /// up the rest of the packet.
    fn a_response_never_outgrows_the_query_that_asked_for_it() {
        for query_len in [132usize, 256, 324, 512, 1024, 1500, 4096] {
            let budget = response_budget(query_len);
            let padded = crate::pad(&vec![0u8; budget], PAD_BLOCK).len();
            let packet = RESPONSE_OVERHEAD + padded;
            assert!(
                packet <= query_len,
                "질의 {query_len}B 에 응답 {packet}B 는 증폭입니다 (예산 {budget})"
            );
        }
    }

    #[test]
    fn a_query_too_short_to_carry_an_answer_gets_no_budget() {
        for query_len in [0usize, 48, 100, 111] {
            assert_eq!(response_budget(query_len), 0, "{query_len}B");
        }
    }

    const QUERY: &[u8] =
        b"\x00\x09\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01";

    /// The query itself, flagged as a response.
    fn echo(query: &[u8]) -> Option<Vec<u8>> {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        Some(answer)
    }

    /// True once `done` holds, false after five seconds.
    fn eventually(done: impl Fn() -> bool) -> bool {
        let give_up = std::time::Instant::now() + Duration::from_secs(5);
        while !done() {
            if std::time::Instant::now() >= give_up {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    #[test]
    /// A reader whose spares are all busy keeps what fits in its share of the receive buffer and
    /// drops the rest, as a full buffer would; with no spare at all it resolves the query itself.
    fn a_reader_drops_what_its_busy_spares_have_no_room_for() {
        let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let (closed, _all_closed) = mpsc::channel();
        let socket = Arc::new(Socket {
            udp: onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap(),
            _closed: closed,
        });
        let held = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handler = Arc::new(Answering::new({
            let (held, entered) = (held.clone(), entered.clone());
            move |query: &[u8]| {
                entered.fetch_add(1, Ordering::SeqCst);
                let (hold, released) = &*held;
                let hold = hold.lock().unwrap();
                let _ = released.wait_timeout_while(hold, Duration::from_secs(5), |hold| *hold);
                echo(query)
            }
        }));
        let query = || Query {
            message: QUERY.to_vec(),
            src: client.local_addr().unwrap(),
            budget: 256,
            key: Zeroizing::new([7; 32]),
            nonce: [0; CLIENT_NONCE_LEN],
        };
        let room = query().bytes();
        let spares = Spares {
            socket,
            handler,
            drain_until: OnceLock::new(),
        };
        let spares = Pool::without_extras("test-spares", spares, room);

        answer_or_hand_off(&spares, query());
        assert_eq!(
            entered.load(Ordering::SeqCst),
            1,
            "예비 워커가 하나도 없는데 리더가 직접 풀지 않았습니다"
        );

        *held.0.lock().unwrap() = true;
        let stay = Arc::new(AtomicBool::new(true));
        let lent = std::thread::spawn({
            let (spares, stay) = (spares.clone(), stay.clone());
            move || spares.serve(&mut (), || stay.load(Ordering::SeqCst))
        });
        while let Err(Refused::Unserved(_)) = spares.submit_with(room, query) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(eventually(|| entered.load(Ordering::SeqCst) == 2));
        let before = dropped();
        answer_or_hand_off(&spares, query());
        answer_or_hand_off(&spares, query());
        assert!(dropped() > before, "넘치는 질의를 세지 않았습니다");

        stay.store(false, Ordering::SeqCst);
        *held.0.lock().unwrap() = false;
        held.1.notify_all();
        lent.join().unwrap();
        assert_eq!(
            entered.load(Ordering::SeqCst),
            3,
            "자리에 든 질의만 풀어야 합니다"
        );
        assert_eq!(spares.close(None), 0);
    }

    #[test]
    /// Once the readers stop, a spare answers what waits within the drain limit and drops the rest.
    fn a_query_still_waiting_past_the_drain_limit_is_dropped() {
        let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (closed, _all_closed) = mpsc::channel();
        let socket = Arc::new(Socket {
            udp: onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap(),
            _closed: closed,
        });
        let spares = |drain_until| Spares {
            socket: socket.clone(),
            handler: Arc::new(Answering::new(echo)),
            drain_until,
        };
        let query = || Query {
            message: QUERY.to_vec(),
            src: client.local_addr().unwrap(),
            budget: 256,
            key: Zeroizing::new([7; 32]),
            nonce: [0; CLIENT_NONCE_LEN],
        };
        let mut buf = [0u8; 512];

        spares(OnceLock::from(Instant::now() + DRAIN_LIMIT)).run(&mut (), query());
        assert!(
            client.recv_from(&mut buf).is_ok(),
            "유예 안에 꺼낸 질의에 답하지 않았습니다"
        );

        let before = dropped();
        spares(OnceLock::from(Instant::now())).run(&mut (), query());
        assert!(
            dropped() > before,
            "유예가 지나 버린 질의를 세지 않았습니다"
        );
        client
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(
            client.recv_from(&mut buf).is_err(),
            "유예가 지난 질의에 답했습니다"
        );
    }

    fn ask_for_cert(allow: bool, drop: bool) -> bool {
        let provider = Provider::generate("2.dnscrypt-cert.test", 86_400);
        let server = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = server.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let handler = Arc::new(Answering {
            answer: echo,
            allow: Arc::new(AtomicBool::new(allow)),
            drop,
        });
        let thread = std::thread::spawn(move || {
            let _ = serve(provider, server, handler, None, 2, &worker_stop, || {});
        });

        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in "2.dnscrypt-cert.test".split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 16, 0, 1]);

        // Connected, so a datagram another test's server sends to a port this socket took over is
        // not taken for an answer.
        let client = onetdns_core::udp::connect(addr).unwrap();
        client.send(&query).unwrap();
        let wait = onetdns_core::udp::RecvWait::new(Duration::from_millis(700));
        wait.install(&client).unwrap();
        let mut buf = [0u8; 4096];
        let answered = wait.recv(&client, &mut buf).is_ok();
        stop.store(true, Ordering::Release);
        let _ = thread.join();
        answered
    }

    fn build_query(provider: &Provider, dns: &[u8], pad_to: usize) -> Vec<u8> {
        use x25519_dalek::{PublicKey, StaticSecret};

        let mut csk = [0u8; 32];
        onetdns_core::fill_random(&mut csk);
        let client_sk = StaticSecret::from(csk);
        let client_pk = PublicKey::from(&client_sk).to_bytes();
        let raw = client_sk
            .diffie_hellman(&PublicKey::from(provider.resolver_pk))
            .to_bytes();
        let shared = crate::box_beforenm(&raw);

        let mut client_nonce = [0u8; 12];
        onetdns_core::fill_random(&mut client_nonce);
        let mut nonce = [0u8; 24];
        nonce[..12].copy_from_slice(&client_nonce);

        let mut padded = dns.to_vec();
        padded.push(0x80);
        while padded.len() < pad_to {
            padded.push(0);
        }
        let mut packet = Vec::new();
        packet.extend_from_slice(&provider.client_magic);
        packet.extend_from_slice(&client_pk);
        packet.extend_from_slice(&client_nonce);
        packet.extend_from_slice(&crate::secretbox_seal(&shared, &nonce, &padded));
        packet
    }

    /// The budget `packet` opens with; None when it does not open as a query.
    fn budget(provider: &Provider, packet: &[u8], over_udp: bool) -> Option<usize> {
        let src: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        match open(provider, packet, src, over_udp, &Answering::new(echo))? {
            Packet::Query(query) => Some(query.budget),
            Packet::Certificate(_) => None,
        }
    }

    #[test]
    /// TCP sources are confirmed by the handshake, so answers keep their full size; shrinking them
    /// would leave large answers no way through.
    fn tcp_does_not_shrink_the_answer_to_the_query() {
        let provider = Provider::generate("2.dnscrypt-cert.test", 86_400);
        let packet = build_query(&provider, QUERY, 256);
        let udp = budget(&provider, &packet, true).expect("UDP 로 열려야 합니다");
        let tcp = budget(&provider, &packet, false).expect("TCP 로 열려야 합니다");
        assert!(
            udp < packet.len(),
            "UDP 예산 {udp}은 질의 {}보다 작아야 합니다",
            packet.len()
        );
        assert!(tcp > 4096, "TCP 예산 {tcp}이 질의 길이에 묶여 있습니다");
    }

    #[test]
    /// Packets between the minimum header and the smallest answerable size can still decrypt, so
    /// UDP must refuse them by length alone; TCP keeps answering them.
    fn short_udp_queries_are_refused_before_they_reach_the_handler() {
        let provider = Provider::generate("2.dnscrypt-cert.test", 86_400);
        let shortest = HEADER_LEN + AEAD_TAG_LEN + QUERY.len() + 1;
        for pad_to in QUERY.len() + 1..=111 - HEADER_LEN - AEAD_TAG_LEN {
            let packet = build_query(&provider, QUERY, pad_to);
            assert!((shortest..=111).contains(&packet.len()));
            assert_eq!(budget(&provider, &packet, true), None, "{}B", packet.len());
        }
        let packet = build_query(&provider, QUERY, QUERY.len() + 1);
        assert!(
            budget(&provider, &packet, false).is_some(),
            "같은 패킷이 TCP 로는 열려야 합니다"
        );
    }

    /// A listener on loopback that echoes every query.
    fn spawn_listener(
        provider: Provider,
        allow: Arc<AtomicBool>,
        relay: Option<Arc<Relay>>,
    ) -> (SocketAddr, Arc<AtomicBool>) {
        let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let handler = Arc::new(Answering {
            answer: echo,
            allow,
            drop: false,
        });
        std::thread::spawn(move || serve(provider, socket, handler, relay, 2, &worker_stop, || {}));
        (addr, stop)
    }

    #[test]
    /// The relay passes a sealed query on to an allowed target and its answer back; another target
    /// or a client the gate refuses gets nothing.
    fn the_listener_relays_anonymized_queries_to_allowed_targets() {
        let server = Provider::generate("2.dnscrypt-cert.server", 3_600);
        let cert = crate::client::Certificate::verify(
            &server.cert_bytes(),
            &server.provider_public_key(),
            crate::unix_now(),
        )
        .unwrap();
        let (server_addr, server_stop) =
            spawn_listener(server, Arc::new(AtomicBool::new(true)), None);
        let gate_open = Arc::new(AtomicBool::new(true));
        let (relay_addr, relay_stop) = spawn_listener(
            Provider::generate("2.dnscrypt-cert.relay", 3_600),
            gate_open.clone(),
            Some(Arc::new(
                Relay::new(move |target| target == server_addr).unwrap(),
            )),
        );

        let session = crate::client::Session::new(&cert).unwrap();
        let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(700)))
            .unwrap();
        let ask_padded = |target: SocketAddr, len: usize| {
            let (sealed, nonce) = session.seal(QUERY, len);
            client
                .send_to(&relay::wrap(target, &sealed), relay_addr)
                .unwrap();
            let mut buf = [0u8; 4096];
            let (len, _) = client.recv_from(&mut buf).ok()?;
            session.open(&buf[..len], &nonce)
        };
        let ask = |target: SocketAddr| ask_padded(target, 512);

        let answer = ask(server_addr).expect("릴레이를 거친 응답");
        assert_eq!(&answer[..3], &[0x00, 0x09, 0x81]);
        assert!(
            ask_padded(server_addr, 4096).is_some(),
            "가장 큰 질의를 릴레이 헤더와 함께 받지 못했습니다"
        );
        let elsewhere = SocketAddr::new(server_addr.ip(), server_addr.port().wrapping_add(1));
        assert!(
            ask(elsewhere).is_none(),
            "허용하지 않은 대상으로 보냈습니다"
        );
        gate_open.store(false, Ordering::Relaxed);
        assert!(ask(server_addr).is_none(), "막힌 클라이언트를 중계했습니다");

        server_stop.store(true, Ordering::Release);
        relay_stop.store(true, Ordering::Release);
    }

    #[test]
    /// The certificate lookup needs no encryption or authentication, answers with four times the
    /// query size and bypasses the pipeline, so it has to be gated here.
    fn the_certificate_lookup_answers_only_allowed_clients() {
        assert!(
            ask_for_cert(true, false),
            "허용된 클라이언트는 답을 받아야 합니다"
        );
        assert!(
            !ask_for_cert(false, false),
            "막힌 클라이언트에게 인증서를 내주면 안 됩니다"
        );
        assert!(
            !ask_for_cert(true, true),
            "주소로 버리는 클라이언트에게는 아무것도 보내면 안 됩니다"
        );
    }

    /// Leaves every query to `resolve`, which echoes it once the test lets it go.
    struct Held {
        entered: Mutex<Sender<()>>,
        release: Mutex<Receiver<()>>,
    }

    impl Handler for Held {
        fn local(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Local {
            Local::Resolve
        }

        fn resolve(&self, query: &[u8], _src: SocketAddr, _budget: usize) -> Option<Vec<u8>> {
            self.entered.lock().unwrap().send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
            echo(query)
        }

        fn allowed(&self, _src: SocketAddr) -> bool {
            true
        }

        fn drops(&self, _src: SocketAddr) -> bool {
            false
        }
    }

    #[test]
    /// A successor reads the socket once this listener stops, so a query this one read is still its
    /// to answer: the spare keeps the socket open, and `serve` waits for it.
    fn a_query_read_before_shutdown_is_answered_before_serve_returns() {
        let provider = Provider::generate("2.dnscrypt-cert.test", 3_600);
        let cert = crate::client::Certificate::verify(
            &provider.cert_bytes(),
            &provider.provider_public_key(),
            crate::unix_now(),
        )
        .unwrap();
        let (entered, resolving) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let handler = Arc::new(Held {
            entered: Mutex::new(entered),
            release: Mutex::new(released),
        });
        let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let serving = {
            let stop = stop.clone();
            std::thread::spawn(move || serve(provider, socket, handler, None, 1, &stop, || {}))
        };

        let session = crate::client::Session::new(&cert).unwrap();
        let client = onetdns_core::udp::connect(addr).unwrap();
        let (sealed, nonce) = session.seal(QUERY, 256);
        client.send(&sealed).unwrap();
        resolving
            .recv_timeout(Duration::from_secs(5))
            .expect("예비 워커가 질의를 받지 않았습니다");

        stop.store(true, Ordering::Release);
        // Wakes the reader at once; it answers nothing to this and then ends.
        client.send(&[0]).unwrap();
        std::thread::sleep(SHUTDOWN_POLL * 2);
        assert!(
            !serving.is_finished(),
            "읽은 질의에 답하기 전에 serve 가 돌아왔습니다"
        );

        release.send(()).unwrap();
        let wait = onetdns_core::udp::RecvWait::new(Duration::from_secs(5));
        wait.install(&client).unwrap();
        let mut buf = [0u8; 4096];
        let len = wait
            .recv(&client, &mut buf)
            .expect("멈춘 뒤에도 읽은 질의의 답이 와야 합니다");
        let answer = session.open(&buf[..len], &nonce).expect("봉인한 답");
        assert_eq!(&answer[..3], &[0x00, 0x09, 0x81]);
        serving.join().unwrap().unwrap();
    }
}
