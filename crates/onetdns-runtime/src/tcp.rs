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
#[path = "../tests/unit/tcp.rs"]
mod tests;
