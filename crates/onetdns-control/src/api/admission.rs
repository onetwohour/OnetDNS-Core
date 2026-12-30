//! Admission: a connection gets a thread only once its request header is complete, within the connection and byte budgets.

use std::io::{IoSlice, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::memory::{Budget, Buffer, Holder, Replay, Share};
use onetdns_core::poll::{AsSocket, Interest};
use onetdns_core::tcp::send_by;
use onetdns_core::MutexExt;
use onetdns_tls::record::{ClientHelloScan, MAX_CLIENT_HELLO_PREFIX};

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
                match deadline {
                    Some(deadline) => send_by(&socket.stream, &[IoSlice::new(buf)], deadline),
                    None => (&socket.stream).write(buf),
                }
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

    /// Writes below any TLS layer, by `deadline`.
    fn send_by(&self, bufs: &[IoSlice<'_>], deadline: Instant) -> std::io::Result<usize> {
        match &self.socket {
            RawTcp::Socket(socket) => send_by(&socket.stream, bufs, deadline),
            RawTcp::Relayed(relayed) => {
                let mut response = relayed.response.lock_recover();
                bufs.iter().for_each(|buf| response.extend_from_slice(buf));
                Ok(bufs.iter().map(|buf| buf.len()).sum())
            }
        }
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

impl onetdns_core::tcp::SocketTimeouts for SharedTcp {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        SharedTcp::set_read_timeout(self, timeout)
    }

    fn send_by(&self, bufs: &[IoSlice<'_>], deadline: Instant) -> std::io::Result<usize> {
        SharedTcp::send_by(self, bufs, deadline)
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

/// A connection with the ClientHello admission already read put in front, for the TLS handshake.
/// Deadlines and shutdown are enforced by the wrapping `DeadlineTcp`.
pub(super) struct AdmittedTcp {
    stream: SharedTcp,
    prefix: Replay,
}

impl AdmittedTcp {
    /// `share` pays for `prefix` until it is read.
    pub(super) fn new(stream: SharedTcp, prefix: Vec<u8>, share: Share) -> Self {
        Self {
            stream,
            prefix: Replay::new(prefix, Some(share)),
        }
    }

    /// Admission bytes not read yet.
    pub(super) fn unread_prefix(&self) -> &[u8] {
        self.prefix.unread()
    }
}

impl Read for AdmittedTcp {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.prefix.read(buf) {
            0 => self.stream.read(buf),
            copied => Ok(copied),
        }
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
        SharedTcp::set_read_timeout(&self.stream, timeout)
    }

    fn send_by(&self, bufs: &[IoSlice<'_>], deadline: Instant) -> std::io::Result<usize> {
        SharedTcp::send_by(&self.stream, bufs, deadline)
    }
}

/// Gives the connection slot back on drop.
pub(super) struct ActiveConnectionGuard(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// The memory the requests of every management listener may hold until they are answered. It is
/// apart from that of the DNS listeners, so filling a DNS port does not keep anyone off this API.
pub fn request_budget() -> Arc<Budget> {
    static BUDGET: OnceLock<Arc<Budget>> = OnceLock::new();
    BUDGET
        .get_or_init(|| Arc::new(Budget::new(Holder::ControlRequests.bytes())))
        .clone()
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

/// The most one read of a TLS stream returns: one record's plaintext.
pub(super) const CONTROL_ADMISSION_READ_BYTES: usize = onetdns_tls::record::MAX_FRAGMENT;

/// A control connection held without a thread until its request is complete.
pub(super) struct PendingControlConnection {
    /// Non-blocking until a thread takes it.
    pub(super) stream: TcpStream,
    pub(super) peer: SocketAddr,
    pub(super) accepted: Instant,
    /// Counted from accept.
    pub(super) deadline: Instant,
    /// Request bytes admission read so far, paid for by a share of `request_budget`.
    pub(super) received: Buffer,
    /// Counts toward the connection limit while pending.
    pub(super) guard: ActiveConnectionGuard,
    pub(super) awaiting: Awaiting,
}

impl PendingControlConnection {
    /// Its socket, watched for the rest of the request.
    pub(super) fn watched(&self) -> (&dyn AsSocket, Interest) {
        (&self.stream, Interest::Read)
    }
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
    pub(super) fn required(&mut self, received: &[u8], limit: usize) -> usize {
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
                    // Until it ends, a head may take all the memory for requests.
                    return limit;
                };
                let required =
                    control_request_required_bytes(received, searched + at + END.len(), limit);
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
    /// The memory for requests is spent, and this one keeps more than its part or would need to.
    Overloaded,
}

/// Total bytes the parser will read for a request whose headers are complete. Admits nothing:
/// only a single valid Content-Length is waited for; duplicates, malformed values,
/// Transfer-Encoding and requests longer than `limit` count as ready at the headers, so the parser
/// rejects them at once.
fn control_request_required_bytes(header: &[u8], header_end: usize, limit: usize) -> usize {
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
        content_length = Some(length);
    }
    header_end
        .checked_add(content_length.unwrap_or(0))
        .filter(|&required| required <= limit)
        .unwrap_or(header_end)
}

/// Reads available bytes without blocking and reports whether the request is complete.
pub(super) fn control_admission_state(
    pending: &mut PendingControlConnection,
    scratch: &mut [u8],
    limit: usize,
) -> std::io::Result<ControlAdmissionState> {
    loop {
        let required = match &mut pending.awaiting {
            Awaiting::Hello { scan, .. } => match scan.complete(&pending.received) {
                Ok(true) => return Ok(ControlAdmissionState::Ready),
                Ok(false) if pending.received.len() < MAX_CLIENT_HELLO_PREFIX => {
                    Ok(MAX_CLIENT_HELLO_PREFIX)
                }
                Ok(false) => Err("TLS ClientHello did not end within the prefix limit"),
                Err(message) => Err(message),
            }
            .map_err(|message| std::io::Error::new(std::io::ErrorKind::InvalidData, message))?,
            Awaiting::Request(request) => request.required(&pending.received, limit),
        };
        if pending.received.len() >= required {
            return Ok(ControlAdmissionState::Ready);
        }
        let read_len = (required - pending.received.len()).min(scratch.len());
        match pending.stream.read(&mut scratch[..read_len]) {
            Ok(0) => return Ok(ControlAdmissionState::Closed),
            Ok(read) => {
                if !pending.received.extend(&scratch[..read], required) {
                    return Ok(ControlAdmissionState::Overloaded);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(ControlAdmissionState::Pending);
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api/admission.rs"]
mod tests;
