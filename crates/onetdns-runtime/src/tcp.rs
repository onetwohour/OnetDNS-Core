//! Do53 TCP listener. Each connection is served on a thread of its own, so a slow client holds up
//! only its own connection.

use std::io::{self, ErrorKind, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::admission::{ConnectionGuard, ConnectionLimiter};
use onetdns_core::listen::{accept_may_continue, ACCEPT_RETRY};
use onetdns_core::poll::{AsSocket, Bell, Interest, PollSet};
use onetdns_core::tcp::{WriteBy, DRAIN_IDLE};
use onetdns_core::IpNet;
use onetdns_proto::{Message, Writer};

use crate::{Handler, Now, RequestCtx, Transmit, Transport, WireDisposition};

const PROXY_HEADER_DEADLINE: Duration = Duration::from_secs(5);

/// Bounds how long a slow connection can take to send one message from its first byte, and to
/// take one response.
const DNS_MESSAGE_DEADLINE: Duration = Duration::from_secs(10);

/// How long a connection waits for its next query when the handler sets no idle timeout.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Sends each response as a length-prefixed message through `send_frame`; one that cannot be
/// encoded becomes a SERVFAIL.
struct Frames<'a, F> {
    request: &'a Message,
    writer: &'a mut Writer,
    send_frame: F,
}

impl<F: FnMut(&[u8]) -> io::Result<()>> Transmit for Frames<'_, F> {
    fn send(&mut self, response: &Message) -> Option<&[u8]> {
        self.writer.clear();
        if response.try_encode_into(self.writer).is_err() {
            self.writer.clear();
            crate::encoding_failure_response(self.request, response)
                .try_encode_into(self.writer)
                .ok()?;
        }
        (self.send_frame)(&self.writer.buf).ok()?;
        Some(&self.writer.buf)
    }
}

/// Each response has its own DNS_MESSAGE_DEADLINE, however slowly the client reads, and ends once
/// `abort` is set.
fn send_response(stream: &TcpStream, payload: &[u8], abort: &AtomicBool) -> io::Result<()> {
    write_dns_frame(
        &mut WriteBy::new(stream, Instant::now() + DNS_MESSAGE_DEADLINE).stop_on(abort),
        payload,
    )
}

/// Sends the length prefix and body in one vectored write, so the prefix does not leave in a
/// packet of its own. A short write may stop inside the prefix, so the rest is resumed from there.
fn write_dns_frame<W: Write>(stream: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u16::try_from(payload.len()).map_err(|_| {
        io::Error::new(ErrorKind::InvalidInput, "DNS/TCP frame exceeds 65535 bytes")
    })?;
    let prefix = len.to_be_bytes();
    let slices = [IoSlice::new(&prefix), IoSlice::new(payload)];
    let written = loop {
        match stream.write_vectored(&slices) {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            result => break result?,
        }
    };
    if written == 0 {
        return Err(io::Error::new(
            ErrorKind::WriteZero,
            "failed to write DNS/TCP frame",
        ));
    }
    if written < prefix.len() {
        stream.write_all(&prefix[written..])?;
        stream.write_all(payload)
    } else {
        stream.write_all(&payload[written - prefix.len()..])
    }
}

/// Once `shutdown` is set, nothing new is accepted and a connection answers what it receives, then
/// closes after DRAIN_IDLE without a request. `abort` closes it at the next check.
#[derive(Clone, Default)]
pub(crate) struct ConnectionStop {
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) abort: Arc<AtomicBool>,
    /// Connections accepted and not yet closed.
    open: Arc<AtomicUsize>,
}

/// Counts its connection as open until dropped.
struct Open(Arc<AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

impl ConnectionStop {
    fn aborted(&self) -> bool {
        self.abort.load(Ordering::Relaxed)
    }

    /// Whether a connection without a request since `idle_since` should close.
    fn drained(&self, idle_since: Instant) -> bool {
        self.shutdown.load(Ordering::Relaxed) && idle_since.elapsed() >= DRAIN_IDLE
    }

    pub(crate) fn open(&self) -> usize {
        self.open.load(Ordering::Acquire)
    }

    fn opened(&self) -> Open {
        self.open.fetch_add(1, Ordering::Relaxed);
        Open(self.open.clone())
    }
}

pub(crate) struct ConnectionConfig {
    pub poll: Duration,
    pub proxy_protocol: bool,
    pub trusted_proxies: Vec<IpNet>,
}

/// Accepts connections and serves each on a thread of its own. A connection past `limiter` is
/// closed at once. A stop rings `bell`; `config.poll` bounds the wait should the ring be lost.
pub(crate) fn accept_worker<H: Handler>(
    listener: TcpListener,
    bell: Bell,
    stop: ConnectionStop,
    limiter: Arc<ConnectionLimiter>,
    handler: Arc<H>,
    config: Arc<ConnectionConfig>,
) {
    let mut waiting = PollSet::default();
    while !stop.shutdown.load(Ordering::Relaxed) {
        let watched = [
            (&listener as &dyn AsSocket, Interest::Read),
            (bell.socket() as &dyn AsSocket, Interest::Read),
        ];
        match waiting.wait(watched, config.poll) {
            Ok(()) => {
                if waiting.ready(1) {
                    bell.drain();
                }
                if !waiting.ready(0) {
                    continue;
                }
            }
            // The listener is tried anyway, so connections are still taken between the pauses.
            Err(error) => {
                record_accept_error("wait", &error);
                std::thread::sleep(ACCEPT_RETRY);
            }
        }
        match listener.accept() {
            Ok((stream, peer)) => match limiter.try_acquire() {
                Some(slot) => serve(stream, peer, slot, &handler, &stop, &config),
                None => note_tcp_drop(
                    TcpDrop::ConnectionLimit,
                    peer,
                    "maximum concurrent connections reached",
                ),
            },
            // Another reader of the socket took the connection.
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) if accept_may_continue(&error) => {}
            Err(error) => {
                record_accept_error("accept", &error);
                std::thread::sleep(ACCEPT_RETRY);
            }
        }
    }
}

/// Logs every power-of-two failure, so a listener that keeps failing is reported without the log
/// becoming load.
fn record_accept_error(stage: &'static str, error: &io::Error) {
    static ERRORS: AtomicU64 = AtomicU64::new(0);
    let count = ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "tcp.accept_failed", stage = stage, %error, count = count, "Could not accept a DNS/TCP connection");
    }
}

/// Starts the connection's thread, which holds `slot` until the connection closes. A connection
/// whose thread cannot start is closed. Each connection is a fault isolation boundary.
fn serve<H: Handler>(
    stream: TcpStream,
    peer: SocketAddr,
    slot: ConnectionGuard,
    handler: &Arc<H>,
    stop: &ConnectionStop,
    config: &Arc<ConnectionConfig>,
) {
    let open = stop.opened();
    let (handler, stop, config) = (handler.clone(), stop.clone(), config.clone());
    let started = std::thread::Builder::new()
        .name("onetdns-tcp-conn".into())
        .spawn(move || {
            let _held = (open, slot);
            let _ = onetdns_core::isolation::catch_request(|| {
                handle_conn(stream, peer, &handler, &stop, &config);
            });
        });
    if let Err(error) = started {
        note_tcp_drop(TcpDrop::ConnectionThread, peer, &error.to_string());
    }
}

fn trusted_peer(peer: SocketAddr, trusted: &[IpNet]) -> bool {
    trusted.iter().any(|net| net.contains(&peer.ip()))
}

/// Serves every query on one connection. With PROXY on, an untrusted peer is closed before its
/// header is read; otherwise anyone could forge the source address. A message with the response
/// bit set closes the connection, since servers answering each other would loop.
#[expect(clippy::too_many_lines)]
fn handle_conn<H: Handler>(
    mut stream: TcpStream,
    mut peer: SocketAddr,
    handler: &Arc<H>,
    stop: &ConnectionStop,
    config: &ConnectionConfig,
) {
    if let Err(error) = stream
        .set_nonblocking(false)
        .and_then(|()| stream.set_read_timeout(Some(config.poll)))
    {
        note_tcp_drop(TcpDrop::SocketOptions, peer, &error.to_string());
        return;
    }
    let _ = stream.set_nodelay(true);

    if config.proxy_protocol {
        if !trusted_peer(peer, &config.trusted_proxies) {
            note_tcp_drop(
                TcpDrop::UntrustedProxy,
                peer,
                "Connection from an address not in trusted_proxies",
            );
            return;
        }
        match read_proxy_header(&mut stream, &stop.abort) {
            Some(Some(real)) => peer = real,
            Some(None) => {}
            None => {
                note_tcp_drop(
                    TcpDrop::ProxyHeader,
                    peer,
                    "PROXY header is missing or malformed",
                );
                return;
            }
        }
    }

    let mut writer = Writer::new();
    let mut body: Vec<u8> = Vec::with_capacity(512);

    loop {
        if stop.aborted() {
            return;
        }

        let idle = handler.stream_idle_timeout().unwrap_or(TCP_IDLE_TIMEOUT);
        let mut wait = Wait::idle(idle, DNS_MESSAGE_DEADLINE);
        let mut lenb = [0u8; 2];
        if !read_exact_until(&mut stream, &mut lenb, stop, &mut wait) {
            return;
        }
        let len = usize::from(u16::from_be_bytes(lenb));
        if len == 0 {
            return;
        }
        body.resize(len, 0);
        if !read_exact_until(&mut stream, &mut body, stop, &mut wait) {
            return;
        }
        let ctx = RequestCtx {
            src: peer,
            transport: Transport::Do53Tcp,
            raw: Some(body.as_slice()),
            auth_identity: None,
        };
        writer.clear();
        match handler.handle_tcp_wire(&body, &ctx, &mut writer, Now::read()) {
            WireDisposition::Respond => {
                if send_response(&stream, &writer.buf, &stop.abort).is_err() {
                    return;
                }
                continue;
            }
            WireDisposition::Drop => return,
            WireDisposition::Fallback => {}
        }

        let request = match Message::parse(&body) {
            Ok(m) => m,
            Err(_) => {
                // Answer and keep the connection: the length prefix still marks where the next
                // message starts.
                if body.len() >= 12 && body[2] & 0x80 == 0 {
                    if let Some(response) = handler.handle_unparsable(&body, &ctx) {
                        writer.clear();
                        if response.try_encode_into(&mut writer).is_ok()
                            && send_response(&stream, &writer.buf, &stop.abort).is_err()
                        {
                            return;
                        }
                    }
                }
                continue;
            }
        };
        if request.header.response {
            return;
        }

        if let Some(completed) =
            handler.handle_preencoded_stream(&request, &ctx, &mut writer, &mut |wire| {
                send_response(&stream, wire, &stop.abort).is_ok()
            })
        {
            if !completed {
                return;
            }
            continue;
        }

        let mut out = Frames {
            request: &request,
            writer: &mut writer,
            send_frame: |wire: &[u8]| send_response(&stream, wire, &stop.abort),
        };
        let completed = handler.handle_stream(&request, &ctx, &mut out);
        if !completed {
            return;
        }
    }
}

/// Why a connection was closed right after accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpDrop {
    /// The process already holds as many client connections as it allows.
    ConnectionLimit,
    /// No thread could be started to serve it.
    ConnectionThread,
    SocketOptions,
    UntrustedProxy,
    ProxyHeader,
}

static TCP_DROPS: [AtomicU64; TcpDrop::ALL.len()] =
    [const { AtomicU64::new(0) }; TcpDrop::ALL.len()];

impl TcpDrop {
    pub const ALL: [Self; 5] = [
        Self::ConnectionLimit,
        Self::ConnectionThread,
        Self::SocketOptions,
        Self::UntrustedProxy,
        Self::ProxyHeader,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::ConnectionLimit => "connection_limit",
            Self::ConnectionThread => "connection_thread",
            Self::SocketOptions => "socket_options",
            Self::UntrustedProxy => "untrusted_proxy",
            Self::ProxyHeader => "proxy_header",
        }
    }

    /// Connections this process has dropped for this reason, over all listeners.
    pub fn count(self) -> u64 {
        TCP_DROPS[self as usize].load(Ordering::Relaxed)
    }
}

/// Logged sampled at powers of two of each reason's count, so a flood of one reason cannot hide
/// the first drop of another: a misconfigured front proxy loses every connection here.
fn note_tcp_drop(reason: TcpDrop, peer: SocketAddr, detail: &str) {
    let count = TCP_DROPS[reason as usize].fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "tcp.connection_dropped", reason = reason.name(), peer = %peer, count = count, detail = detail, "Connection dropped right after accept");
    }
}

/// Peeks for the header's length, then reads exactly the header so the query after it stays in
/// the socket. Bytes of an incomplete header are read out before waiting: peeking them again would
/// return at once and spin. v2 TLVs are read and dropped. `Some(Some(addr))` names the client,
/// `Some(None)` is the proxy's own connection, and `None` means close.
fn read_proxy_header(stream: &mut TcpStream, abort: &AtomicBool) -> Option<Option<SocketAddr>> {
    use crate::proxy::{parse, ProxyParse, MAX_PARSED};
    let deadline = Instant::now() + PROXY_HEADER_DEADLINE;
    let mut buf = [0u8; MAX_PARSED];
    let mut have = 0;
    let (client, len) = loop {
        let seen = have + header_io(deadline, abort, || stream.peek(&mut buf[have..]))?;
        match parse(&buf[..seen]) {
            ProxyParse::Addr(addr, len) => break (Some(addr), len),
            ProxyParse::Local(len) => break (None, len),
            ProxyParse::Incomplete if seen < MAX_PARSED => {
                while have < seen {
                    let read = header_io(deadline, abort, || stream.read(&mut buf[have..seen]))?;
                    have += read;
                }
            }
            ProxyParse::Incomplete | ProxyParse::NotProxy => return None,
        }
    };
    let mut left = len.checked_sub(have)?;
    while left > 0 {
        let chunk = left.min(MAX_PARSED);
        left -= header_io(deadline, abort, || stream.read(&mut buf[..chunk]))?;
    }
    Some(client)
}

/// One peek or read of a PROXY header, retried on each read timeout until `deadline` or `abort`.
/// `None` on end of stream or error.
fn header_io(
    deadline: Instant,
    abort: &AtomicBool,
    mut io: impl FnMut() -> io::Result<usize>,
) -> Option<usize> {
    loop {
        if Instant::now() >= deadline {
            return None;
        }
        match io() {
            Ok(0) => return None,
            Ok(n) => return Some(n),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                if abort.load(Ordering::Relaxed) {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

/// When a connection gives up on the message it waits for: idle until the message's first byte,
/// then the message's own deadline counted from that byte.
enum Wait {
    /// No byte of the message yet, since `since`: the connection closes at `until`, and DRAIN_IDLE
    /// after `since` at shutdown. The message gets `message` from its first byte.
    Idle {
        since: Instant,
        until: Instant,
        message: Duration,
    },
    /// The message started arriving and must be complete by then.
    Message(Instant),
}

impl Wait {
    fn idle(idle: Duration, message: Duration) -> Self {
        let since = Instant::now();
        Wait::Idle {
            since,
            until: since + idle,
            message,
        }
    }

    fn deadline(&self) -> Instant {
        match *self {
            Wait::Idle { until, .. } => until,
            Wait::Message(deadline) => deadline,
        }
    }
}

/// Fills `buf` within `wait`. Each read timeout rechecks the deadline and shutdown, so a
/// connection sending a byte at a time is still cut off. False on deadline, shutdown, EOF or error.
fn read_exact_until(
    stream: &mut TcpStream,
    buf: &mut [u8],
    stop: &ConnectionStop,
    wait: &mut Wait,
) -> bool {
    let mut got = 0;
    while got < buf.len() {
        if stop.aborted() || Instant::now() >= wait.deadline() {
            return false;
        }
        match stream.read(&mut buf[got..]) {
            Ok(0) => return false,
            Ok(k) => {
                let now = Instant::now();
                match *wait {
                    Wait::Idle { message, .. } => *wait = Wait::Message(now + message),
                    Wait::Message(deadline) if now >= deadline => return false,
                    Wait::Message(_) => {}
                }
                got += k;
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if let Wait::Idle { since, .. } = *wait {
                    if stop.drained(since) {
                        return false;
                    }
                }
            }
            Err(_) => return false,
        }
    }
    true
}

#[cfg(test)]
mod proxy_header_tests {
    use super::*;
    use crate::proxy::MAX_PARSED;
    use std::net::Shutdown;

    /// The server end reads with a short timeout, as a connection worker's does.
    fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.set_nodelay(true).unwrap();
        let (server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        (client, server)
    }

    /// Sends each piece in its own segment, then closes the sending side so the server reads to
    /// the end.
    fn send(mut client: TcpStream, pieces: &[&[u8]]) {
        for piece in pieces {
            client.write_all(piece).unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
        client.shutdown(Shutdown::Write).unwrap();
    }

    fn header_then_rest(pieces: Vec<Vec<u8>>) -> (Option<Option<SocketAddr>>, Vec<u8>) {
        let (client, mut server) = connected();
        let sender = std::thread::spawn(move || {
            let pieces: Vec<&[u8]> = pieces.iter().map(Vec::as_slice).collect();
            send(client, &pieces);
        });
        let header = read_proxy_header(&mut server, &AtomicBool::new(false));
        sender.join().unwrap();
        let mut rest = Vec::new();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = server.read_to_end(&mut rest);
        (header, rest)
    }

    fn v2_ipv4(tlvs: usize) -> Vec<u8> {
        let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
        header.extend_from_slice(&[0x21, 0x11]);
        header.extend_from_slice(&u16::try_from(12 + tlvs).unwrap().to_be_bytes());
        header.extend_from_slice(&[192, 0, 2, 7, 198, 51, 100, 1]);
        header.extend_from_slice(&5300u16.to_be_bytes());
        header.extend_from_slice(&53u16.to_be_bytes());
        header.resize(header.len() + tlvs, 0x04);
        header
    }

    #[test]
    fn a_header_sent_at_once_is_read_without_the_query_after_it() {
        let mut sent = b"PROXY TCP4 192.0.2.7 198.51.100.1 5300 53\r\n".to_vec();
        sent.extend_from_slice(b"QUERY");
        let (header, rest) = header_then_rest(vec![sent]);
        assert_eq!(header, Some(Some("192.0.2.7:5300".parse().unwrap())));
        assert_eq!(
            rest, b"QUERY",
            "the query after the header must stay unread"
        );
    }

    #[test]
    fn a_header_sent_in_pieces_is_still_read() {
        let line = b"PROXY TCP6 2001:db8::7 2001:db8::1 5300 53\r\n";
        let mut pieces: Vec<Vec<u8>> = line.chunks(10).map(<[u8]>::to_vec).collect();
        pieces.push(b"QUERY".to_vec());
        let (header, rest) = header_then_rest(pieces);
        assert_eq!(header, Some(Some("[2001:db8::7]:5300".parse().unwrap())));
        assert_eq!(rest, b"QUERY");
    }

    #[test]
    /// TLVs are skipped by the length in the header, however long, without being buffered.
    fn v2_tlvs_longer_than_what_is_parsed_are_skipped() {
        let sent = v2_ipv4(4 * MAX_PARSED);
        // The TLVs arrive partly with the address and partly later.
        let (first, second) = sent.split_at(40);
        let mut second = second.to_vec();
        second.extend_from_slice(b"QUERY");
        let (header, rest) = header_then_rest(vec![first.to_vec(), second]);
        assert_eq!(header, Some(Some("192.0.2.7:5300".parse().unwrap())));
        assert_eq!(
            rest, b"QUERY",
            "the TLVs must be skipped and the query after them stay unread"
        );
    }

    #[test]
    /// A header that stops arriving is given up once the server stops, not at its deadline.
    fn a_stalled_header_ends_when_the_server_stops() {
        let (mut client, mut server) = connected();
        client.write_all(b"PROXY TCP4 192.0.2.7").unwrap();
        let abort = Arc::new(AtomicBool::new(false));
        let stopping = abort.clone();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            stopping.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        assert_eq!(read_proxy_header(&mut server, &abort), None);
        let waited = started.elapsed();
        stopper.join().unwrap();
        drop(client);
        assert!(
            waited < PROXY_HEADER_DEADLINE / 2,
            "a stopping server must not wait out the deadline on an incomplete header: {waited:?}"
        );
    }

    #[test]
    fn a_v1_line_longer_than_the_specification_is_refused() {
        let mut line = b"PROXY TCP4 ".to_vec();
        line.resize(MAX_PARSED + 20, b'1');
        line.extend_from_slice(b"\r\n");
        let (header, _) = header_then_rest(vec![line]);
        assert_eq!(
            header, None,
            "a v1 line longer than the specification must be refused"
        );
    }
}

#[cfg(test)]
mod malformed_tests {
    use super::*;
    use onetdns_proto::{Name, RecordType};

    /// FORMERR for unparsable messages, NOERROR for the rest.
    struct TwoAnswerHandler;

    impl Handler for TwoAnswerHandler {
        fn handle(&self, request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            let mut response = Message::default();
            response.header.id = request.header.id;
            response.header.response = true;
            response.questions = request.questions.clone();
            Some(response)
        }

        fn handle_unparsable(&self, packet: &[u8], _ctx: &RequestCtx<'_>) -> Option<Message> {
            let mut response = Message::default();
            response.header.id = u16::from_be_bytes([packet[0], packet[1]]);
            response.header.response = true;
            response.header.rcode = 1;
            Some(response)
        }
    }

    fn send_frame(stream: &mut TcpStream, payload: &[u8]) {
        let mut framed = (payload.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(payload);
        stream.write_all(&framed).expect("Could not send the frame");
    }

    fn recv_frame(stream: &mut TcpStream) -> Option<Message> {
        let mut length = [0u8; 2];
        if stream.read_exact(&mut length).is_err() {
            return None;
        }
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut body).ok()?;
        Message::parse(&body).ok()
    }

    #[test]
    /// Breaking the connection would make a client that pipelines queries lose all of them over one
    /// broken message.
    fn a_malformed_message_does_not_end_the_tcp_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("Could not bind the listen address");
        let address = listener.local_addr().expect("Could not read the address");
        // Connected here, so a failed connect fails the test instead of leaving accept waiting.
        let mut stream = TcpStream::connect(address).expect("Could not connect");

        let client = std::thread::spawn(move || {
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("Could not set the deadline");

            // The header claims two questions but carries one.
            let mut broken = vec![0u8; 12];
            broken[0..2].copy_from_slice(&0x4321u16.to_be_bytes());
            broken[4..6].copy_from_slice(&2u16.to_be_bytes());
            broken.extend_from_slice(&[2, b'n', b's', 0, 0, 1, 0, 1]);
            assert!(Message::parse(&broken).is_err(), "Control case is invalid");
            send_frame(&mut stream, &broken);
            let first = recv_frame(&mut stream);

            let good = Message::query(0x1234, Name::from_str("ok.test").unwrap(), RecordType::A)
                .try_encode()
                .expect("Could not build the query");
            send_frame(&mut stream, &good);
            let second = recv_frame(&mut stream);
            (first, second)
        });

        let (stream, peer) = listener.accept().expect("Did not receive");
        let config = ConnectionConfig {
            poll: Duration::from_millis(200),
            proxy_protocol: false,
            trusted_proxies: Vec::new(),
        };
        handle_conn(
            stream,
            peer,
            &Arc::new(TwoAnswerHandler),
            &ConnectionStop::default(),
            &config,
        );

        let (first, second) = client.join().expect("Client died");
        let first = first.expect("Did not answer an unreadable message");
        assert_eq!(first.header.rcode, 1);
        assert_eq!(first.header.id, 0x4321);
        let second = second.expect("Closed the connection on a single unreadable message");
        assert_eq!(second.header.rcode, 0);
        assert_eq!(second.header.id, 0x1234);
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    struct ShortVectoredWriter {
        bytes: Vec<u8>,
        first_limit: usize,
        vectored_calls: usize,
    }

    impl Write for ShortVectoredWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            self.vectored_calls += 1;
            let mut remaining = self.first_limit;
            let mut written = 0;
            for buf in bufs {
                let take = remaining.min(buf.len());
                self.bytes.extend_from_slice(&buf[..take]);
                written += take;
                remaining -= take;
                if remaining == 0 {
                    break;
                }
            }
            Ok(written)
        }
    }

    #[test]
    fn dns_frame_vectored_write_handles_short_prefix_and_body() {
        for first_limit in [1, 4, usize::MAX] {
            let mut writer = ShortVectoredWriter {
                bytes: Vec::new(),
                first_limit,
                vectored_calls: 0,
            };
            write_dns_frame(&mut writer, b"abcdef").unwrap();
            assert_eq!(writer.bytes, b"\0\x06abcdef");
            assert_eq!(writer.vectored_calls, 1);
        }
    }

    #[test]
    fn dns_frame_rejects_oversized_payload() {
        let mut writer = Vec::new();
        let error = write_dns_frame(&mut writer, &vec![0; usize::from(u16::MAX) + 1])
            .expect_err("oversized DNS/TCP frame");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(writer.is_empty());
    }

    #[test]
    /// The SERVFAIL keeps the RA the handler set, since it says what the server offers.
    fn an_unencodable_response_goes_out_as_servfail() {
        let request = Message::query(
            11,
            onetdns_proto::Name::from_str("invalid.example").unwrap(),
            onetdns_proto::RecordType::A,
        );
        for recursion_available in [false, true] {
            let mut response = request.clone();
            response.header.response = true;
            response.header.recursion_available = recursion_available;
            response.header.rcode = 0x1fff;
            let (mut writer, mut stream) = (Writer::new(), Vec::new());
            let mut out = Frames {
                request: &request,
                writer: &mut writer,
                send_frame: |wire: &[u8]| write_dns_frame(&mut stream, wire),
            };
            let wire = out
                .send(&response)
                .expect("the response went out unchanged instead of as SERVFAIL")
                .to_vec();
            let header = Message::parse(&wire).unwrap().header;
            assert_eq!(header.rcode, onetdns_proto::ResponseCode::ServFail.0);
            assert_eq!(
                header.recursion_available, recursion_available,
                "the SERVFAIL changed RA"
            );
            assert_eq!(
                &stream[2..],
                wire.as_slice(),
                "the handler was told other bytes than the ones sent"
            );
        }
    }

    /// Answers nothing; these tests look only at which connections are taken.
    struct Silent;

    impl Handler for Silent {
        fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            None
        }
    }

    fn config(poll: Duration) -> Arc<ConnectionConfig> {
        Arc::new(ConnectionConfig {
            poll,
            proxy_protocol: false,
            trusted_proxies: Vec::new(),
        })
    }

    #[test]
    fn idle_acceptor_serves_a_new_connection_without_poll_interval_delay() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = ConnectionStop::default();
        let bell = Bell::new().unwrap();
        let ring_at = bell.addr();
        let worker = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                accept_worker(
                    listener,
                    bell,
                    stop,
                    ConnectionLimiter::new(8),
                    Arc::new(Silent),
                    config(Duration::from_millis(500)),
                )
            })
        };

        std::thread::sleep(Duration::from_millis(20));
        let started = Instant::now();
        let client = TcpStream::connect(address).unwrap();
        while stop.open() == 0 && started.elapsed() < Duration::from_millis(400) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            stop.open(),
            1,
            "500ms poll interval must not delay a ready TCP listener"
        );
        drop(client);

        stop.shutdown.store(true, Ordering::Relaxed);
        onetdns_core::poll::ring(ring_at);
        worker.join().unwrap();
    }

    #[test]
    fn a_connection_over_the_limit_is_closed_at_once() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let limiter = ConnectionLimiter::new(1);
        let held = limiter.try_acquire().unwrap();
        let refused = TcpDrop::ConnectionLimit.count();
        let stop = ConnectionStop::default();
        let worker = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                accept_worker(
                    listener,
                    Bell::new().unwrap(),
                    stop,
                    limiter,
                    Arc::new(Silent),
                    config(Duration::from_millis(50)),
                )
            })
        };

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let closed = client.read(&mut [0u8; 1]).is_ok_and(|read| read == 0);
        // Unrung, the acceptor sees the stop within its poll interval.
        stop.shutdown.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        drop(held);

        assert!(
            closed,
            "A connection over the limit must be closed, not left waiting"
        );
        assert_eq!(
            stop.open(),
            0,
            "A connection over the limit must not be served"
        );
        assert!(
            TcpDrop::ConnectionLimit.count() > refused,
            "A connection over the limit must be counted"
        );
    }

    /// A connected pair whose server end reads with a short timeout, as a connection's does.
    fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        (client, server)
    }

    #[test]
    /// The idle timeout ends at the message's first byte, and the length and the body share the
    /// message's deadline counted from that byte.
    fn a_message_gets_its_deadline_at_its_first_byte() {
        let (mut client, mut server) = connected();
        // Only the ratios matter: the first byte comes within the idle timeout, the second after
        // both the idle timeout and the message time counted from the start, and the body after
        // the message deadline. Scale every value together so a slow machine cannot reorder them.
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            client.write_all(&[0]).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            client.write_all(&[1]).unwrap();
            std::thread::sleep(Duration::from_millis(400));
            let _ = client.write_all(&[0]);
        });
        let stop = ConnectionStop::default();
        let started = Instant::now();
        let mut wait = Wait::idle(Duration::from_millis(400), Duration::from_millis(400));
        let mut length = [0u8; 2];
        assert!(
            read_exact_until(&mut server, &mut length, &stop, &mut wait),
            "A message that started within the idle timeout must get its time from its first byte"
        );
        assert_eq!(u16::from_be_bytes(length), 1);
        assert!(
            !read_exact_until(&mut server, &mut [0u8; 1], &stop, &mut wait),
            "A body that came after the message deadline must not be taken"
        );
        assert!(started.elapsed() < Duration::from_millis(1200));
        sender.join().unwrap();
    }

    /// Answers every query, and keeps an idle connection for the time it holds.
    struct Idle(Duration);

    impl Handler for Idle {
        fn handle(&self, request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            let mut response = request.clone();
            response.header.response = true;
            Some(response)
        }

        fn stream_idle_timeout(&self) -> Option<Duration> {
            Some(self.0)
        }
    }

    #[test]
    /// A client reuses a connection for as long as the server advertised in EDNS TCP Keepalive,
    /// so the connection stays open that long and no longer.
    fn an_idle_connection_stays_as_long_as_the_handler_says() {
        let (mut client, server) = connected();
        let peer = client.local_addr().unwrap();
        let idle = Duration::from_millis(300);
        let serving = std::thread::spawn(move || {
            let handler = Arc::new(Idle(idle));
            handle_conn(
                server,
                peer,
                &handler,
                &ConnectionStop::default(),
                &config(Duration::from_millis(50)),
            );
        });
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let name = onetdns_proto::Name::from_str("idle.test").unwrap();
        let query = Message::query(1, name, onetdns_proto::RecordType::A);
        write_dns_frame(&mut client, &query.try_encode().unwrap()).unwrap();
        let mut length = [0u8; 2];
        client.read_exact(&mut length).unwrap();
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
        client.read_exact(&mut answer).unwrap();
        let answered = Instant::now();
        let closed = client.read(&mut [0u8; 1]).is_ok_and(|read| read == 0);
        let lasted = answered.elapsed();
        serving.join().unwrap();
        assert!(
            closed,
            "An idle connection must close after its idle timeout"
        );
        // The server starts its wait once it has sent the answer, which can be before it is read.
        let earliest = idle - Duration::from_millis(50);
        assert!(
            lasted >= earliest && lasted < Duration::from_secs(2),
            "The idle timeout is {idle:?}, but the connection stayed open for {lasted:?}"
        );
    }

    /// Sends large frames until the client stops taking them, as a zone transfer does.
    struct Transfer;

    impl Handler for Transfer {
        fn handle(&self, _request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
            None
        }

        fn handle_preencoded_stream(
            &self,
            _request: &Message,
            _ctx: &RequestCtx<'_>,
            _out: &mut Writer,
            emit: &mut dyn FnMut(&[u8]) -> bool,
        ) -> Option<bool> {
            let frame = vec![0u8; 60_000];
            while emit(&frame) {}
            Some(false)
        }
    }

    #[test]
    /// Each frame has its own deadline, so only the abort ends a transfer to a client that stopped
    /// reading.
    fn an_abort_ends_a_transfer_the_client_stopped_reading() {
        let (mut client, server) = connected();
        let peer = client.local_addr().unwrap();
        let stop = ConnectionStop::default();
        let serving = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let handler = Arc::new(Transfer);
                handle_conn(
                    server,
                    peer,
                    &handler,
                    &stop,
                    &config(Duration::from_millis(50)),
                );
            })
        };
        let name = onetdns_proto::Name::from_str("transfer.test").unwrap();
        let query = Message::query(1, name, onetdns_proto::RecordType::A);
        write_dns_frame(&mut client, &query.try_encode().unwrap()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let aborted = Instant::now();
        stop.abort.store(true, Ordering::SeqCst);
        serving.join().unwrap();
        assert!(
            aborted.elapsed() < Duration::from_secs(1),
            "the transfer went on for {:?} after the abort",
            aborted.elapsed()
        );
        drop(client);
    }
}
