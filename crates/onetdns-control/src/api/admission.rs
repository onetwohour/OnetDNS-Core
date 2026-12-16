//! Admission: a connection gets a thread only once its request header is complete, within the connection and byte budgets.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::MutexExt;
use onetdns_tls::record::{ClientHelloScan, MAX_CLIENT_HELLO_PREFIX};

use super::http::MAX_REQUEST_HEAD;

const MAX_CONTROL_CONNECTIONS: usize = 128;

/// Streaming connections stay open long, so they get a smaller limit of their own.
const MAX_CONTROL_STREAM_CONNECTIONS: usize = 64;

/// One TCP connection, plain or TLS, shared by the read, write and shutdown paths without
/// duplicating the OS handle. Socket options and shutdown act on the TCP socket under the TLS layer.
#[derive(Clone)]
pub(super) struct SharedTcp {
    socket: RawTcp,
    tls: Option<onetdns_tls::SharedTlsStream<RawTcp>>,
}

/// The socket itself, below any TLS layer.
#[derive(Clone)]
enum RawTcp {
    Socket(Arc<Socket>),
    /// An HTTP/2 request relayed by DoH: reads return EOF and writes are collected.
    Relayed(Arc<Relayed>),
}

/// The write deadline lives with the socket, so the writes the TLS layer makes keep it too.
struct Socket {
    stream: TcpStream,
    write_deadline: Mutex<Option<Instant>>,
}

pub(super) struct Relayed {
    peer: SocketAddr,
    local: SocketAddr,
    pub(super) response: Mutex<Vec<u8>>,
}

impl Read for RawTcp {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Socket(socket) => (&socket.stream).read(buf),
            Self::Relayed(_) => Ok(0),
        }
    }
}

impl Write for RawTcp {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Socket(socket) => {
                let deadline = *socket.write_deadline.lock_recover();
                if let Some(deadline) = deadline {
                    let left = onetdns_core::tcp::time_left(deadline)?;
                    socket.stream.set_write_timeout(Some(left))?;
                }
                (&socket.stream).write(buf)
            }
            Self::Relayed(relayed) => {
                relayed.response.lock_recover().extend_from_slice(buf);
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Socket(socket) => (&socket.stream).flush(),
            Self::Relayed(_) => Ok(()),
        }
    }
}

impl SharedTcp {
    pub(super) fn new(stream: TcpStream) -> Self {
        Self {
            socket: RawTcp::Socket(Arc::new(Socket {
                stream,
                write_deadline: Mutex::new(None),
            })),
            tls: None,
        }
    }

    pub(super) fn relayed(peer: SocketAddr, local: SocketAddr) -> (Self, Arc<Relayed>) {
        let relayed = Arc::new(Relayed {
            peer,
            local,
            response: Mutex::new(Vec::new()),
        });
        let stream = Self {
            socket: RawTcp::Relayed(relayed.clone()),
            tls: None,
        };
        (stream, relayed)
    }

    /// Reads and writes then go through `conn`. `pending` is ciphertext read past the handshake.
    pub(super) fn with_tls(&self, conn: onetdns_tls::TlsConnection, pending: &[u8]) -> Self {
        Self {
            socket: self.socket.clone(),
            tls: Some(onetdns_tls::SharedTlsStream::new(
                conn,
                self.socket.clone(),
                pending,
            )),
        }
    }

    pub(super) fn is_tls(&self) -> bool {
        self.tls.is_some() || matches!(self.socket, RawTcp::Relayed(_))
    }

    fn socket(&self) -> Option<&TcpStream> {
        match &self.socket {
            RawTcp::Socket(socket) => Some(&socket.stream),
            RawTcp::Relayed(_) => None,
        }
    }

    /// From now on, writes through any handle of this connection, TLS included, end by `deadline`.
    pub(super) fn set_write_deadline(&self, deadline: Instant) {
        if let RawTcp::Socket(socket) = &self.socket {
            *socket.write_deadline.lock_recover() = Some(deadline);
        }
    }

    #[cfg(test)]
    pub(super) fn write_deadline(&self) -> Option<Instant> {
        match &self.socket {
            RawTcp::Socket(socket) => *socket.write_deadline.lock_recover(),
            RawTcp::Relayed(_) => None,
        }
    }

    /// Lets the peer tell the end of a TLS response from a truncation.
    pub(super) fn finish(&mut self) {
        if let Some(tls) = &mut self.tls {
            let _ = tls.send_close_notify();
        }
    }

    pub(super) fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        match &self.socket {
            RawTcp::Socket(socket) => socket.stream.peer_addr(),
            RawTcp::Relayed(relayed) => Ok(relayed.peer),
        }
    }

    pub(super) fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match &self.socket {
            RawTcp::Socket(socket) => socket.stream.local_addr(),
            RawTcp::Relayed(relayed) => Ok(relayed.local),
        }
    }

    /// Applies to every path reading this socket.
    pub(super) fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.socket()
            .map_or(Ok(()), |stream| stream.set_read_timeout(timeout))
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.socket()
            .map_or(Ok(()), |stream| stream.set_write_timeout(timeout))
    }

    /// Non-blocking only during admission.
    pub(super) fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        self.socket()
            .map_or(Ok(()), |stream| stream.set_nonblocking(nonblocking))
    }

    pub(super) fn shutdown(&self, how: std::net::Shutdown) -> std::io::Result<()> {
        self.socket().map_or(Ok(()), |stream| stream.shutdown(how))
    }
}

impl Read for SharedTcp {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &mut self.tls {
            Some(tls) => tls.read(buf),
            None => self.socket.read(buf),
        }
    }
}

impl Write for SharedTcp {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match &mut self.tls {
            Some(tls) => tls.write(buf),
            None => self.socket.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.tls {
            Some(tls) => tls.flush(),
            None => self.socket.flush(),
        }
    }
}

/// A connection with the request bytes admission already read put in front. Deadlines and
/// shutdown are enforced by the wrapping `DeadlineTcp`.
pub(super) struct AdmittedTcp {
    stream: SharedTcp,
    /// Request bytes admission already read.
    prefix: Vec<u8>,
    prefix_offset: usize,
    /// Returns the global admission byte budget when the prefix is dropped.
    _admission_bytes: Option<AdmissionBytesGuard>,
}

impl AdmittedTcp {
    pub(super) fn new(
        stream: SharedTcp,
        prefix: Vec<u8>,
        admission_bytes: Option<AdmissionBytesGuard>,
    ) -> Self {
        Self {
            stream,
            prefix,
            prefix_offset: 0,
            _admission_bytes: admission_bytes,
        }
    }
}

impl Read for AdmittedTcp {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.prefix_offset < self.prefix.len() {
            let available = &self.prefix[self.prefix_offset..];
            let copied = available.len().min(buf.len());
            buf[..copied].copy_from_slice(&available[..copied]);
            self.prefix_offset += copied;
            return Ok(copied);
        }
        self.stream.read(buf)
    }
}

impl AdmittedTcp {
    /// Admission bytes not read yet.
    pub(super) fn unread_prefix(&self) -> &[u8] {
        &self.prefix[self.prefix_offset..]
    }
}

/// Only the TLS handshake writes through this; requests answer on the `SharedTcp`.
impl Write for AdmittedTcp {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

impl onetdns_core::tcp::SocketTimeouts for AdmittedTcp {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.stream.set_write_timeout(timeout)
    }
}

/// Gives the connection slot back on drop.
pub(super) struct ActiveConnectionGuard(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// This connection's share of the global memory budget for unauthenticated request bytes.
pub(super) struct AdmissionBytesGuard {
    /// Bytes reserved by every pending or active connection.
    total: Arc<std::sync::atomic::AtomicUsize>,
    held: usize,
}

impl AdmissionBytesGuard {
    pub(super) fn new(total: Arc<std::sync::atomic::AtomicUsize>) -> Self {
        Self { total, held: 0 }
    }

    /// Reserves as much as fits under the global limit, atomically.
    fn reserve(&mut self, wanted: usize) -> usize {
        use std::sync::atomic::Ordering;
        let mut current = self.total.load(Ordering::Acquire);
        loop {
            let granted = wanted.min(MAX_CONTROL_ADMISSION_BYTES.saturating_sub(current));
            if granted == 0 {
                return 0;
            }
            match self.total.compare_exchange_weak(
                current,
                current + granted,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.held += granted;
                    return granted;
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Returns reserved bytes that were not read.
    fn release(&mut self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        debug_assert!(bytes <= self.held);
        self.held -= bytes;
        self.total
            .fetch_sub(bytes, std::sync::atomic::Ordering::AcqRel);
    }
}

impl Drop for AdmissionBytesGuard {
    fn drop(&mut self) {
        self.release(self.held);
    }
}

/// Takes a slot atomically; `None` when all are taken.
pub(super) fn acquire_connection_slot(
    active: &Arc<std::sync::atomic::AtomicUsize>,
) -> Option<ActiveConnectionGuard> {
    use std::sync::atomic::Ordering;
    active
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < MAX_CONTROL_CONNECTIONS).then_some(count + 1)
        })
        .ok()
        .map(|_| ActiveConnectionGuard(active.clone()))
}

static ACTIVE_STREAM_CONNECTIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Gives the streaming slot back on drop.
pub(super) struct StreamSlotGuard;

impl Drop for StreamSlotGuard {
    fn drop(&mut self) {
        ACTIVE_STREAM_CONNECTIONS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// `None` when all are taken.
pub(super) fn acquire_stream_slot() -> Option<StreamSlotGuard> {
    use std::sync::atomic::Ordering;
    if ACTIVE_STREAM_CONNECTIONS.fetch_add(1, Ordering::AcqRel) >= MAX_CONTROL_STREAM_CONNECTIONS {
        ACTIVE_STREAM_CONNECTIONS.fetch_sub(1, Ordering::AcqRel);
        return None;
    }
    Some(StreamSlotGuard)
}

pub(super) const CONTROL_ADMISSION_READ_BYTES: usize = 16 * 1024;
/// Interval for rechecking pending connections.
pub(super) const CONTROL_ADMISSION_POLL_MS: u64 = 10;
/// Longest recheck interval for a pending connection that makes no progress.
pub(super) const CONTROL_ADMISSION_MAX_BACKOFF_MS: u64 = 250;
/// Unauthenticated request bytes held across the whole process.
const MAX_CONTROL_ADMISSION_BYTES: usize = 8 * 1024 * 1024;

/// A control connection held without a thread until its request is complete.
pub(super) struct PendingControlConnection {
    pub(super) stream: SharedTcp,
    pub(super) peer: SocketAddr,
    pub(super) accepted: Instant,
    /// Counted from accept.
    pub(super) deadline: Instant,
    /// Request bytes admission read so far.
    pub(super) received: Vec<u8>,
    /// Earliest recheck of a connection that made no progress.
    pub(super) next_probe: Instant,
    pub(super) probe_delay: Duration,
    pub(super) admission_bytes: AdmissionBytesGuard,
    /// Counts toward the connection limit while pending.
    pub(super) guard: ActiveConnectionGuard,
    pub(super) awaiting: Awaiting,
}

/// What a pending control connection must receive before a thread takes it.
pub(super) enum Awaiting {
    /// On the HTTPS listener, the ClientHello; the thread then runs the handshake with `config`.
    Hello {
        config: Arc<onetdns_tls::ServerConfig>,
        scan: ClientHelloScan,
    },
    /// A plain request.
    Request(RequestScan),
}

impl Awaiting {
    pub(super) fn new(tls: Option<Arc<onetdns_tls::ServerConfig>>) -> Self {
        match tls {
            Some(config) => Self::Hello {
                config,
                scan: ClientHelloScan::default(),
            },
            None => Self::Request(RequestScan::Head { searched: 0 }),
        }
    }
}

/// How far admission has read a plain request.
pub(super) enum RequestScan {
    /// The head has not ended within the first `searched` bytes.
    Head { searched: usize },
    /// The head has ended, and the parser will read `required` bytes in all.
    Body { required: usize },
}

impl RequestScan {
    /// Total bytes the parser will read, as far as `received` tells; `received` extends what the
    /// last call saw. Only new bytes are searched for the end of the head.
    fn required(&mut self, received: &[u8], max_body: usize) -> usize {
        const END: &[u8] = b"\r\n\r\n";
        match *self {
            Self::Body { required } => required,
            Self::Head { searched } => {
                let Some(at) = received[searched..]
                    .windows(END.len())
                    .position(|window| window == END)
                else {
                    // The end may straddle the next read.
                    *self = Self::Head {
                        searched: received.len().saturating_sub(END.len() - 1),
                    };
                    // A head this long without its end is already too long; the parser answers it.
                    return MAX_REQUEST_HEAD;
                };
                let required =
                    control_request_required_bytes(received, searched + at + END.len(), max_body);
                *self = Self::Body { required };
                required
            }
        }
    }
}

pub(super) enum ControlAdmissionState {
    Pending,
    /// Enough arrived for the parser to read without blocking.
    Ready,
    /// The peer closed before completing the request.
    Closed,
    /// The global unauthenticated byte budget is full.
    Overloaded,
}

/// Total bytes the parser will read for a request whose headers are complete. Admits nothing:
/// only a single valid Content-Length is waited for; duplicates, malformed values,
/// Transfer-Encoding and bodies over `max_body` count as ready at the headers, so the parser
/// rejects them at once.
fn control_request_required_bytes(header: &[u8], header_end: usize, max_body: usize) -> usize {
    let Ok(text) = std::str::from_utf8(&header[..header_end]) else {
        return header_end;
    };
    let mut content_length = None;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((name, raw_value)) = line.split_once(':') else {
            return header_end;
        };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return header_end;
        }
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if content_length.is_some() {
            return header_end;
        }
        let value = raw_value.trim_matches([' ', '\t']);
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return header_end;
        }
        let Ok(length) = value.parse::<usize>() else {
            return header_end;
        };
        if length > max_body {
            return header_end;
        }
        content_length = Some(length);
    }
    header_end
        .checked_add(content_length.unwrap_or(0))
        .unwrap_or(header_end)
}

/// Reads available bytes without blocking and reports whether the request is complete.
pub(super) fn control_admission_state(
    pending: &mut PendingControlConnection,
    scratch: &mut [u8],
    max_body: usize,
) -> std::io::Result<ControlAdmissionState> {
    loop {
        let required = match &mut pending.awaiting {
            Awaiting::Hello { scan, .. } => match scan.complete(&pending.received) {
                Ok(true) => return Ok(ControlAdmissionState::Ready),
                Ok(false) if pending.received.len() < MAX_CLIENT_HELLO_PREFIX => {
                    Ok(MAX_CLIENT_HELLO_PREFIX)
                }
                Ok(false) => Err("TLS ClientHello did not end within 64 KiB"),
                Err(message) => Err(message),
            }
            .map_err(|message| std::io::Error::new(std::io::ErrorKind::InvalidData, message))?,
            Awaiting::Request(request) => request.required(&pending.received, max_body),
        };
        if pending.received.len() >= required {
            return Ok(ControlAdmissionState::Ready);
        }
        let read_len = (required - pending.received.len()).min(scratch.len());
        let reserved = pending.admission_bytes.reserve(read_len);
        if reserved == 0 {
            return Ok(ControlAdmissionState::Overloaded);
        }
        match pending.stream.read(&mut scratch[..reserved]) {
            Ok(0) => {
                pending.admission_bytes.release(reserved);
                return Ok(ControlAdmissionState::Closed);
            }
            Ok(read) => {
                pending.admission_bytes.release(reserved - read);
                pending.received.extend_from_slice(&scratch[..read]);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                pending.admission_bytes.release(reserved);
                return Ok(ControlAdmissionState::Pending);
            }
            Err(error) => {
                pending.admission_bytes.release(reserved);
                return Err(error);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    use onetdns_core::tcp::DeadlineTcp;

    use crate::api::serve::CONTROL_CONNECTION_STACK_BYTES;
    use crate::api::testing::TEST_MAX_BODY;

    #[test]
    fn stream_slots_are_bounded_and_released() {
        let mut held = Vec::new();
        while let Some(g) = acquire_stream_slot() {
            held.push(g);
            assert!(
                held.len() <= MAX_CONTROL_STREAM_CONNECTIONS,
                "Concurrency limit reached; cannot acquire a slot"
            );
        }
        assert!(!held.is_empty());
        held.pop();
        assert!(
            acquire_stream_slot().is_some(),
            "A slot can be acquired again after release"
        );
    }

    #[test]
    fn control_connection_slots_are_bounded_balanced_and_released() {
        assert_eq!(
            MAX_CONTROL_CONNECTIONS,
            MAX_CONTROL_STREAM_CONNECTIONS * 2,
            "Streaming at capacity still leaves 64 regular and Raft connections"
        );
        assert_eq!(CONTROL_CONNECTION_STACK_BYTES, 1024 * 1024);

        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut held = Vec::new();
        while let Some(guard) = acquire_connection_slot(&active) {
            held.push(guard);
        }
        assert_eq!(held.len(), MAX_CONTROL_CONNECTIONS);
        assert_eq!(
            active.load(std::sync::atomic::Ordering::Acquire),
            MAX_CONTROL_CONNECTIONS,
            "A rejected acquire does not increase the active connection count"
        );
        held.pop();
        assert!(acquire_connection_slot(&active).is_some());
    }

    #[test]
    fn shared_tcp_clone_keeps_one_socket_owner() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let mut shared = SharedTcp::new(client);
        let clone = shared.clone();

        assert!(std::ptr::eq(
            shared.socket().unwrap(),
            clone.socket().unwrap()
        ));
        shared.write_all(b"x").unwrap();
        let mut byte = [0u8; 1];
        server.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"x");
        clone.shutdown(std::net::Shutdown::Both).unwrap();
    }

    #[test]
    fn a_write_after_its_deadline_fails_at_once() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut writer = SharedTcp::new(server);
        writer.set_write_deadline(Instant::now() + Duration::from_secs(10));
        writer.write_all(b"in time").unwrap();
        writer.set_write_deadline(Instant::now());
        let late = writer.write_all(b"late");
        assert!(
            matches!(&late, Err(error) if error.kind() == std::io::ErrorKind::TimedOut),
            "기한이 지난 쓰기가 성공함: {late:?}"
        );
    }

    /// Windows loopback takes even 64 MiB into its buffers at once, so a writer never waits on a
    /// slow reader there.
    #[cfg(unix)]
    mod slow_reader {
        use super::*;
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::api::testing::test_certificate;

        /// Reads 256 KiB every 25 ms until `done`: often enough that no single write waits long,
        /// slowly enough that a 64 MiB response takes seconds. Only a deadline on the whole
        /// response ends it in time.
        fn read_slowly(mut peer: TcpStream, done: Arc<AtomicBool>) {
            let mut chunk = vec![0u8; 256 * 1024];
            while !done.load(Ordering::Relaxed) && matches!(peer.read(&mut chunk), Ok(1..)) {
                std::thread::sleep(Duration::from_millis(25));
            }
        }

        fn assert_write_ends_by_its_deadline(mut writer: SharedTcp, done: &AtomicBool) {
            let started = Instant::now();
            writer.set_write_deadline(started + Duration::from_millis(500));
            let written = writer.write_all(&vec![0u8; 64 * 1024 * 1024]);
            let took = started.elapsed();
            done.store(true, Ordering::Relaxed);
            assert!(
                written.is_err() && took < Duration::from_secs(3),
                "기한이 지나도 응답을 계속 씀: {written:?}, {took:?}"
            );
        }

        #[test]
        fn a_response_write_ends_by_its_deadline_however_the_client_reads() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (server, _) = listener.accept().unwrap();
            let done = Arc::new(AtomicBool::new(false));
            let reader_done = done.clone();
            let reader = std::thread::spawn(move || read_slowly(client, reader_done));
            assert_write_ends_by_its_deadline(SharedTcp::new(server), &done);
            reader.join().unwrap();
        }

        #[test]
        /// The TLS layer writes a whole response in one call, a record at a time; every record
        /// still ends by the deadline.
        fn a_tls_response_write_ends_by_its_deadline_too() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            // Connected here, so a failed connect fails the test instead of leaving accept waiting.
            let mut tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let done = Arc::new(AtomicBool::new(false));
            let client_done = done.clone();
            let client = std::thread::spawn(move || {
                let config = onetdns_tls::ClientConfig {
                    server_name: "admin.example.com".to_string(),
                    verify_name: true,
                    roots: None,
                    insecure_verifier: Some(
                        onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(
                        ),
                    ),
                    ..Default::default()
                };
                onetdns_tls::client_handshake(&mut tcp, &config).expect("TLS 핸드셰이크");
                read_slowly(tcp, client_done);
            });
            let (mut server, _) = listener.accept().unwrap();
            let conn = onetdns_tls::server_handshake(&mut server, &test_certificate())
                .expect("TLS 핸드셰이크");
            assert_write_ends_by_its_deadline(SharedTcp::new(server).with_tls(conn, &[]), &done);
            client.join().unwrap();
        }
    }

    #[test]
    fn request_deadline_rejects_slow_drip_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            for byte in b"GET / HTTP/1.1\r\n" {
                if stream.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        });

        let started = Instant::now();
        let stream = TcpStream::connect(addr).unwrap();
        let mut reader = BufReader::new(DeadlineTcp::new(
            AdmittedTcp::new(SharedTcp::new(stream), Vec::new(), None),
            started + Duration::from_millis(120),
        ));
        let mut line = String::new();
        let error = reader.read_line(&mut line).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() < Duration::from_millis(500));
        server.join().unwrap();
    }

    #[test]
    fn control_admission_waits_for_complete_request_and_replays_it() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, peer) = listener.accept().unwrap();
        let shared = SharedTcp::new(server);
        shared.set_nonblocking(true).unwrap();
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let admission_total = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut pending = PendingControlConnection {
            stream: shared,
            peer,
            accepted: Instant::now(),
            deadline: Instant::now() + Duration::from_secs(1),
            received: Vec::new(),
            next_probe: Instant::now(),
            probe_delay: Duration::from_millis(CONTROL_ADMISSION_POLL_MS),
            admission_bytes: AdmissionBytesGuard::new(admission_total.clone()),
            guard: acquire_connection_slot(&active).unwrap(),
            awaiting: Awaiting::new(None),
        };
        let request = b"POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\n{}{}";
        let body_tail = 2;
        client
            .write_all(&request[..request.len() - body_tail])
            .unwrap();
        let mut scratch = [0u8; CONTROL_ADMISSION_READ_BYTES];
        // `write_all` only fills the send buffer; when bytes reach the receiver is up to the
        // kernel. Checking once before the first part arrives proves nothing about Pending, so wait
        // for it.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(matches!(
                control_admission_state(&mut pending, &mut scratch, TEST_MAX_BODY).unwrap(),
                ControlAdmissionState::Pending
            ));
            if !pending.received.is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "요청 앞부분이 도착하지 않았습니다"
            );
            std::thread::sleep(Duration::from_millis(1));
        }

        client
            .write_all(&request[request.len() - body_tail..])
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if matches!(
                control_admission_state(&mut pending, &mut scratch, TEST_MAX_BODY).unwrap(),
                ControlAdmissionState::Ready
            ) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "요청 나머지가 도착하지 않았습니다"
            );
            std::thread::sleep(Duration::from_millis(1));
        }

        pending.stream.set_nonblocking(false).unwrap();
        let admission_bytes = std::mem::replace(
            &mut pending.admission_bytes,
            AdmissionBytesGuard::new(admission_total.clone()),
        );
        let mut reader = DeadlineTcp::new(
            AdmittedTcp::new(
                pending.stream.clone(),
                std::mem::take(&mut pending.received),
                Some(admission_bytes),
            ),
            pending.deadline,
        )
        .stop_on(Arc::new(std::sync::atomic::AtomicBool::new(false)));
        let mut received = vec![0u8; request.len()];
        reader.read_exact(&mut received).unwrap();
        assert_eq!(received, request, "기존 파서가 원래 요청을 그대로 봅니다");
    }

    #[test]
    fn control_admission_detects_close_after_partial_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, peer) = listener.accept().unwrap();
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let admission_total = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut pending = PendingControlConnection {
            stream: SharedTcp::new(server),
            peer,
            accepted: Instant::now(),
            deadline: Instant::now() + Duration::from_secs(1),
            received: Vec::new(),
            next_probe: Instant::now(),
            probe_delay: Duration::from_millis(CONTROL_ADMISSION_POLL_MS),
            admission_bytes: AdmissionBytesGuard::new(admission_total),
            guard: acquire_connection_slot(&active).unwrap(),
            awaiting: Awaiting::new(None),
        };
        pending.stream.set_nonblocking(true).unwrap();
        client.write_all(b"G").unwrap();
        drop(client);

        let mut scratch = [0u8; CONTROL_ADMISSION_READ_BYTES];
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if matches!(
                control_admission_state(&mut pending, &mut scratch, TEST_MAX_BODY).unwrap(),
                ControlAdmissionState::Closed
            ) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "부분 요청 뒤 FIN을 감지해야 합니다"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(pending.received, b"G");
    }

    #[test]
    fn admission_byte_budget_is_bounded_and_released() {
        use std::sync::atomic::Ordering;

        let total = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut first = AdmissionBytesGuard::new(total.clone());
        let mut second = AdmissionBytesGuard::new(total.clone());
        let mut denied = AdmissionBytesGuard::new(total.clone());
        assert_eq!(
            first.reserve(MAX_CONTROL_ADMISSION_BYTES - 1),
            MAX_CONTROL_ADMISSION_BYTES - 1
        );
        assert_eq!(second.reserve(2), 1);
        assert_eq!(denied.reserve(1), 0);
        assert_eq!(total.load(Ordering::Acquire), MAX_CONTROL_ADMISSION_BYTES);

        drop(second);
        assert_eq!(denied.reserve(1), 1);
        drop(first);
        drop(denied);
        assert_eq!(total.load(Ordering::Acquire), 0);
    }

    #[test]
    fn control_admission_reports_full_global_byte_budget() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, peer) = listener.accept().unwrap();
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let admission_total = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut blocker = AdmissionBytesGuard::new(admission_total.clone());
        assert_eq!(
            blocker.reserve(MAX_CONTROL_ADMISSION_BYTES),
            MAX_CONTROL_ADMISSION_BYTES
        );
        let mut pending = PendingControlConnection {
            stream: SharedTcp::new(server),
            peer,
            accepted: Instant::now(),
            deadline: Instant::now() + Duration::from_secs(1),
            received: Vec::new(),
            next_probe: Instant::now(),
            probe_delay: Duration::from_millis(CONTROL_ADMISSION_POLL_MS),
            admission_bytes: AdmissionBytesGuard::new(admission_total),
            guard: acquire_connection_slot(&active).unwrap(),
            awaiting: Awaiting::new(None),
        };
        pending.stream.set_nonblocking(true).unwrap();
        client.write_all(b"G").unwrap();

        let mut scratch = [0u8; CONTROL_ADMISSION_READ_BYTES];
        assert!(matches!(
            control_admission_state(&mut pending, &mut scratch, TEST_MAX_BODY).unwrap(),
            ControlAdmissionState::Overloaded
        ));
        assert!(pending.received.is_empty());
        drop(blocker);
        // `write_all` only fills the send buffer; a single read may still find the socket empty.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(matches!(
                control_admission_state(&mut pending, &mut scratch, TEST_MAX_BODY).unwrap(),
                ControlAdmissionState::Pending
            ));
            if !pending.received.is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "보낸 바이트가 받는 쪽에 도착하지 않았습니다"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(pending.received, b"G");
    }

    #[test]
    fn control_admission_defers_malformed_framing_to_the_authoritative_parser() {
        let oversize = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            TEST_MAX_BODY + 1
        );
        for request in [
            b"POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nContent-Length: nope\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            oversize.as_bytes(),
        ] {
            let header_end = request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .unwrap()
                + 4;
            assert_eq!(
                control_request_required_bytes(request, header_end, TEST_MAX_BODY),
                header_end
            );
        }
    }

    #[test]
    /// Only new bytes are searched for the end of the head, so it must still be found when reads
    /// split it; from then on the head gives the request's length.
    fn a_request_head_split_across_reads_is_found() {
        let request = b"POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n{}{}";
        let head_end = request.len() - 4;
        let mut scan = RequestScan::Head { searched: 0 };
        for end in 0..=request.len() {
            let expected = if end < head_end {
                MAX_REQUEST_HEAD
            } else {
                request.len()
            };
            assert_eq!(
                scan.required(&request[..end], TEST_MAX_BODY),
                expected,
                "{end}바이트까지 받았을 때"
            );
        }
    }
}
