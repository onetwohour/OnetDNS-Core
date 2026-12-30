//! Connection admission for encrypted TCP.

use std::io::{self, IoSlice, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) use onetdns_core::admission::{ConnectionGuard, ConnectionLimiter};
use onetdns_core::listen::{accept_may_continue, ACCEPT_RETRY, LISTEN_BACKLOG};
use onetdns_core::memory::{Buffer, Replay, Share};
use onetdns_core::poll::{AsSocket, Bell, Interest, PacedPoll};
use onetdns_core::tcp::{DeadlineTcp, DRAIN_IDLE, DRAIN_LIMIT};
use onetdns_core::MutexExt;
use onetdns_dnscrypt::server::MAX_TCP_QUERY;
use onetdns_tls::record::{ClientHelloScan, MAX_CLIENT_HELLO_PREFIX};

use super::observe;
use crate::threads;

/// Set explicitly so a connection does not reserve the OS default stack. The handshake verifies
/// client certificates, and ML-DSA-87 verification alone needs most of this in unoptimized builds;
/// running out of stack kills the process. Stacks are committed as used, so the reservation costs
/// address space only.
pub(crate) const CONNECTION_THREAD_STACK_BYTES: usize = 1024 * 1024;

const ENCRYPTED_PREFIX_TIMEOUT: Duration = Duration::from_secs(30);

/// Framing that thread-less admission waits for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionProtocol {
    /// The first ClientHello, which may span TLS records.
    Tls,
    /// A DNSCrypt frame with a 2-byte length prefix.
    Dnscrypt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionState {
    Pending,
    Ready,
}

/// Replays the bytes admission already read, then reads the socket.
pub(crate) struct PrefixedTcp {
    stream: TcpStream,
    prefix: Replay,
}

/// A connection collecting its first encrypted frame without a thread.
pub(crate) struct PendingEncryptedConnection {
    stream: TcpStream,
    peer: SocketAddr,
    /// Paid for by a share of the memory every waiting connection shares.
    prefix: Buffer,
    /// Held while pending, so waiting connections count against the limits too.
    guard: ConnectionGuard,
    frame: FirstFrame,
    accepted: Instant,
    deadline: Instant,
}

impl PrefixedTcp {
    /// `share` pays for `prefix` until it is replayed.
    pub(crate) fn new(stream: TcpStream, prefix: Vec<u8>, share: Option<Share>) -> Self {
        Self {
            stream,
            prefix: Replay::new(prefix, share),
        }
    }

    pub(crate) fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.stream.local_addr()
    }

    pub(crate) fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.stream.set_nonblocking(nonblocking)
    }

    /// The socket and the admission bytes not yet replayed.
    pub(crate) fn into_parts(self) -> (TcpStream, Vec<u8>) {
        (self.stream, self.prefix.into_unread())
    }
}

impl onetdns_core::tcp::SocketTimeouts for PrefixedTcp {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    fn send_by(&self, bufs: &[IoSlice<'_>], deadline: Instant) -> io::Result<usize> {
        onetdns_core::tcp::send_by(&self.stream, bufs, deadline)
    }
}

/// Reads the pending connections `readable` picks by index and hands the complete ones to
/// `ready`; `failed` sees rejections, deadlines, socket errors, and connections the memory for
/// first frames lets go. It goes from the back, so a `swap_remove` moves only a connection already
/// handled.
pub(crate) fn poll_pending_encrypted_connections<F, E>(
    pending: &mut Vec<PendingEncryptedConnection>,
    readable: impl Fn(usize) -> bool,
    mut ready: F,
    mut failed: E,
) where
    F: FnMut(PrefixedTcp, SocketAddr, ConnectionGuard),
    E: FnMut(SocketAddr, io::Error),
{
    let now = Instant::now();
    for index in (0..pending.len()).rev() {
        let state = if now >= pending[index].deadline {
            Err(io::ErrorKind::TimedOut.into())
        } else if !pending[index].prefix.share().fits() {
            Err(first_frames_overspent())
        } else if readable(index) {
            pending[index].read_available()
        } else {
            continue;
        };
        match state {
            Ok(AdmissionState::Pending) => {}
            Ok(AdmissionState::Ready) => {
                let connection = pending.swap_remove(index);
                let peer = connection.peer();
                match connection.into_ready() {
                    Ok((stream, peer, guard)) => ready(stream, peer, guard),
                    Err(error) => failed(peer, error),
                }
            }
            Err(error) => {
                let connection = pending.swap_remove(index);
                let peer = connection.peer();
                drop(connection);
                failed(peer, error);
            }
        }
    }
}

impl PendingEncryptedConnection {
    pub(crate) fn admit(
        stream: TcpStream,
        peer: SocketAddr,
        limiter: &Arc<ConnectionLimiter>,
        protocol: AdmissionProtocol,
    ) -> io::Result<Option<Self>> {
        let Some(guard) = limiter.try_acquire() else {
            return Ok(None);
        };
        let deadline = Instant::now() + ENCRYPTED_PREFIX_TIMEOUT;
        let share = limiter.first_frame_share();
        Self::with_deadline(stream, peer, guard, share, protocol, deadline).map(Some)
    }

    fn with_deadline(
        stream: TcpStream,
        peer: SocketAddr,
        guard: ConnectionGuard,
        share: Share,
        protocol: AdmissionProtocol,
        deadline: Instant,
    ) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        // With Nagle on, each answer written in several TLS records waits for the client's
        // delayed ACK.
        let _ = stream.set_nodelay(true);
        Ok(Self {
            stream,
            peer,
            prefix: Buffer::new(share),
            guard,
            frame: FirstFrame::new(protocol),
            accepted: Instant::now(),
            deadline,
        })
    }

    pub(crate) fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Its socket, watched for the rest of the first frame.
    fn watched(&self) -> (&dyn AsSocket, Interest) {
        (&self.stream, Interest::Read)
    }

    /// When a draining listener must look at it again if nothing arrives: once DRAIN_IDLE has
    /// passed since the accept with nothing received, it is closed.
    fn drain_due(&self) -> Instant {
        if self.prefix.is_empty() {
            self.accepted + DRAIN_IDLE
        } else {
            self.deadline
        }
    }

    /// Reads what is available and reports whether the first frame is complete.
    fn read_available(&mut self) -> io::Result<AdmissionState> {
        let limit = self.frame.limit();
        let mut scratch = [0u8; 2048];
        loop {
            let remaining = limit.saturating_sub(self.prefix.len());
            if remaining == 0 {
                return Err(invalid_admission(
                    "Frame did not end within the encrypted TCP prefix limit",
                ));
            }
            let read_limit = remaining.min(scratch.len());
            match self.stream.read(&mut scratch[..read_limit]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(read) => {
                    if !self.prefix.extend(&scratch[..read], limit) {
                        return Err(first_frames_overspent());
                    }
                    if self.frame.state(&self.prefix)? == AdmissionState::Ready {
                        return Ok(AdmissionState::Ready);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(AdmissionState::Pending);
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub(crate) fn into_ready(self) -> io::Result<(PrefixedTcp, SocketAddr, ConnectionGuard)> {
        self.stream.set_nonblocking(false)?;
        let (prefix, share) = self.prefix.into_parts();
        Ok((
            PrefixedTcp::new(self.stream, prefix, Some(share)),
            self.peer,
            self.guard,
        ))
    }
}

/// For a waiting connection that keeps more than its part, or would need to, when the first frames
/// of all of them hold all the memory they may.
fn first_frames_overspent() -> io::Error {
    io::Error::new(
        io::ErrorKind::OutOfMemory,
        "First frames of waiting connections hold all the memory they may",
    )
}

impl Read for PrefixedTcp {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self.prefix.read(output) {
            0 => self.stream.read(output),
            count => Ok(count),
        }
    }
}

impl Write for PrefixedTcp {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.stream.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// What admission has checked of a connection's first frame.
enum FirstFrame {
    Tls(ClientHelloScan),
    Dnscrypt,
}

impl FirstFrame {
    fn new(protocol: AdmissionProtocol) -> Self {
        match protocol {
            AdmissionProtocol::Tls => Self::Tls(ClientHelloScan::default()),
            AdmissionProtocol::Dnscrypt => Self::Dnscrypt,
        }
    }

    /// Bytes read before the frame must have ended.
    fn limit(&self) -> usize {
        match self {
            Self::Tls(_) => MAX_CLIENT_HELLO_PREFIX,
            Self::Dnscrypt => MAX_TCP_QUERY + 2,
        }
    }

    /// Whether `prefix`, which extends the one last checked, holds the whole frame. Checks lengths
    /// only; the TLS or DNSCrypt parser still decides what the bytes mean.
    fn state(&mut self, prefix: &[u8]) -> io::Result<AdmissionState> {
        match self {
            Self::Tls(hello) => match hello.complete(prefix) {
                Ok(true) => Ok(AdmissionState::Ready),
                Ok(false) => Ok(AdmissionState::Pending),
                Err(message) => Err(invalid_admission(message)),
            },
            Self::Dnscrypt => dnscrypt_prefix_state(prefix),
        }
    }
}

fn dnscrypt_prefix_state(prefix: &[u8]) -> io::Result<AdmissionState> {
    if prefix.len() < 2 {
        return Ok(AdmissionState::Pending);
    }
    let frame_len = u16::from_be_bytes([prefix[0], prefix[1]]) as usize;
    if frame_len == 0 || frame_len > MAX_TCP_QUERY {
        return Err(invalid_admission(
            "DNSCrypt TCP frame length is out of range",
        ));
    }
    if prefix.len() >= frame_len + 2 {
        Ok(AdmissionState::Ready)
    } else {
        Ok(AdmissionState::Pending)
    }
}

fn invalid_admission(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Starts a connection thread with the stack bound above.
pub(crate) fn spawn_bounded_connection_thread<F, T>(
    name: &'static str,
    body: F,
) -> std::io::Result<thread::JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    thread::Builder::new()
        .name(name.into())
        .stack_size(CONNECTION_THREAD_STACK_BYTES)
        .spawn(body)
}

/// Tracks only the connections of one listener.
pub struct ConnectionTracker {
    active: Mutex<usize>,
    idle: Condvar,
}

/// Wakes the listener's shutdown wait on drop.
pub struct ConnectionActivity {
    tracker: Arc<ConnectionTracker>,
}

impl ConnectionTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(0),
            idle: Condvar::new(),
        })
    }

    pub fn track(self: &Arc<Self>) -> ConnectionActivity {
        let mut active = self.active.lock_recover();
        *active += 1;
        ConnectionActivity {
            tracker: self.clone(),
        }
    }

    /// Waits for this listener's connections only, not for other listeners sharing admission.
    pub fn wait_until_idle(&self) {
        let mut active = self.active.lock_recover();
        while *active != 0 {
            active = self
                .idle
                .wait(active)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    /// False when connections are still open after `timeout`.
    pub fn wait_until_idle_for(&self, timeout: Duration) -> bool {
        let active = self.active.lock_recover();
        let (active, _) = self
            .idle
            .wait_timeout_while(active, timeout, |active| *active != 0)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *active == 0
    }
}

impl Drop for ConnectionActivity {
    fn drop(&mut self) {
        let mut active = self.tracker.active.lock_recover();
        *active -= 1;
        let idle = *active == 0;
        drop(active);
        if idle {
            self.tracker.idle.notify_all();
        }
    }
}

/// What ends an admitted connection. `shutdown` and `stop` close it at once; once `drain` is set it
/// answers what it receives and closes when idle (`DeadlineTcp::drain_on`).
#[derive(Clone, Default)]
pub(crate) struct ConnectionSignals {
    /// The server's. Without it, connections end only with their listener.
    pub(crate) shutdown: Option<Arc<AtomicBool>>,
    /// Set by the listener DRAIN_LIMIT after it starts draining.
    pub(crate) stop: Arc<AtomicBool>,
    /// Set when the listener stops accepting.
    pub(crate) drain: Arc<AtomicBool>,
}

impl ConnectionSignals {
    pub(crate) fn watch<S>(&self, stream: DeadlineTcp<S>) -> DeadlineTcp<S> {
        let stream = stream
            .stop_on(self.stop.clone())
            .drain_on(self.drain.clone());
        match &self.shutdown {
            Some(shutdown) => stream.stop_on(shutdown.clone()),
            None => stream,
        }
    }

    /// Flags that end the connection immediately.
    pub(crate) fn stop_flags(&self) -> Vec<Arc<AtomicBool>> {
        let mut flags = vec![self.stop.clone()];
        flags.extend(self.shutdown.clone());
        flags
    }

    /// Whether the server or the listener is stopping; a connection ended by that is not counted
    /// as an error.
    pub(crate) fn stopping(&self) -> bool {
        self.aborted() || self.drain.load(Ordering::Relaxed)
    }

    fn aborted(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
            || self
                .shutdown
                .as_ref()
                .is_some_and(|shutdown| shutdown.load(Ordering::Relaxed))
    }
}

/// A connection whose first frame has arrived. Keep `hold` for as long as the connection is
/// served: it holds the admission slot and makes dropping the listener wait for the connection.
pub(crate) struct AdmittedConnection {
    pub(crate) stream: PrefixedTcp,
    pub(crate) peer: SocketAddr,
    pub(crate) signals: ConnectionSignals,
    pub(crate) hold: ConnectionHold,
}

pub(crate) struct ConnectionHold {
    _guard: ConnectionGuard,
    _activity: ConnectionActivity,
}

/// One listening address of an encrypted TCP transport. Dropping it stops accepting and waits for
/// the connections it accepted to finish, closing those still open after DRAIN_LIMIT.
///
/// The loop waits with `poll` and never changes the listening socket's blocking mode or connects
/// to it, so the socket can be handed to another process that keeps accepting on it.
pub(crate) struct EncryptedTcpListener {
    addr: SocketAddr,
    signals: ConnectionSignals,
    /// The accept loop waits on it along with the listening socket.
    bell: SocketAddr,
    thread: Option<thread::JoinHandle<()>>,
    /// Signalled once the accept loop no longer reads the listening socket.
    stopped_accepting: Option<mpsc::Receiver<()>>,
    /// Kept so `socket` can hand it on; closed when the listener stops reading.
    socket: Option<TcpListener>,
}

impl EncryptedTcpListener {
    /// `transport` names the transport in logs and in the thread name. `serve` gets each
    /// connection on the accept thread and must not block. Setting `shutdown` ends every
    /// connection at once; without it they end with the listener.
    pub(crate) fn spawn<D, F>(
        listener: TcpListener,
        transport: &'static str,
        protocol: AdmissionProtocol,
        admission: Arc<ConnectionLimiter>,
        drops_source: D,
        shutdown: Option<Arc<AtomicBool>>,
        serve: F,
    ) -> io::Result<Self>
    where
        D: Fn(IpAddr) -> bool + Send + 'static,
        F: FnMut(AdmittedConnection) + Send + 'static,
    {
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let socket = listener.try_clone()?;
        let bell = Bell::new()?;
        let signals = ConnectionSignals {
            shutdown,
            ..ConnectionSignals::default()
        };
        let ring_at = bell.addr();
        let accept = AcceptLoop {
            transport,
            protocol,
            admission,
            drops_source,
            signals: signals.clone(),
            bell,
        };
        let (stopped, stopped_accepting) = mpsc::channel();
        let thread = thread::Builder::new()
            .name(format!("{transport}-listener"))
            .spawn(move || accept.run(listener, stopped, serve))?;
        Ok(Self {
            addr,
            signals,
            bell: ring_at,
            thread: Some(thread),
            stopped_accepting: Some(stopped_accepting),
            socket: Some(socket),
        })
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// A duplicate of the listening socket, which stays open after this listener stops.
    pub(crate) fn socket(&self) -> io::Result<TcpListener> {
        match &self.socket {
            Some(socket) => socket.try_clone(),
            None => Err(io::Error::other("the listener has stopped reading")),
        }
    }

    /// Tells the accept loop to stop, without waiting for it.
    pub(crate) fn signal_stop(&self) {
        if !self.signals.drain.swap(true, Ordering::AcqRel) {
            onetdns_core::poll::ring(self.bell);
        }
    }

    /// Stops accepting and closes this listener's handles to the socket, returning once nothing in
    /// it reads the socket. Connections already accepted are served until it is dropped.
    pub(crate) fn stop_reading(&mut self) {
        self.signal_stop();
        if let Some(stopped) = self.stopped_accepting.take() {
            let _ = stopped.recv();
        }
        self.socket = None;
    }

    /// Stops reading and leaves the connections it accepted to drain on its own thread: a request
    /// on one of them can be what lets the listener go, as an admin request on a DoH address is.
    pub(crate) fn retire(mut self) {
        self.stop_reading();
        drop(self.thread.take());
    }

    /// After `stop_reading`, whether every connection this listener accepted has ended.
    pub(crate) fn drained(&self) -> bool {
        self.thread
            .as_ref()
            .is_none_or(thread::JoinHandle::is_finished)
    }
}

impl Drop for EncryptedTcpListener {
    fn drop(&mut self) {
        self.signal_stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct AcceptLoop<D> {
    transport: &'static str,
    protocol: AdmissionProtocol,
    admission: Arc<ConnectionLimiter>,
    drops_source: D,
    signals: ConnectionSignals,
    bell: Bell,
}

impl<D: Fn(IpAddr) -> bool> AcceptLoop<D> {
    /// Waits on the listener, the bell, and every pending connection at once, so the loop runs
    /// only when a connection arrives, a first frame makes progress, a deadline passes, or a stop
    /// rings.
    fn run(
        self,
        listener: TcpListener,
        stopped_accepting: mpsc::Sender<()>,
        mut serve: impl FnMut(AdmittedConnection),
    ) {
        // A server stop rings the bell too, so the drain hears it at once.
        let _sleeper = self
            .signals
            .shutdown
            .as_ref()
            .map(|shutdown| threads::Sleeper::bell(self.bell.addr(), &[shutdown]));
        let tracker = ConnectionTracker::new();
        let mut pending: Vec<PendingEncryptedConnection> = Vec::new();
        let mut poll = PacedPoll::default();
        while !self.signals.stopping() {
            let now = Instant::now();
            // A stop rings the bell, so the wait is bounded only for a lost ring.
            let timeout = pending
                .iter()
                .map(|connection| connection.deadline.saturating_duration_since(now))
                .fold(threads::SHUTDOWN_POLL, Duration::min);
            let watched = [
                (&listener as &dyn AsSocket, Interest::Read),
                (self.bell.socket() as &dyn AsSocket, Interest::Read),
            ];
            let sockets = watched
                .into_iter()
                .chain(pending.iter().map(PendingEncryptedConnection::watched));
            if let Err(error) = poll.wait(sockets, timeout) {
                observe::record_error(self.transport, "wait", None, error);
            }
            if poll.ready(1) {
                self.bell.drain();
            }
            self.admit_ready(
                &mut pending,
                |index| poll.ready(index + watched.len()),
                &tracker,
                &mut serve,
            );
            if poll.ready(0) && !self.accept_batch(&listener, &mut pending) {
                thread::sleep(ACCEPT_RETRY);
            }
        }
        drop(listener);
        let _ = stopped_accepting.send(());
        self.drain(pending, &mut poll, &tracker, &mut serve);
    }

    /// Goes on admitting the connections the listener took: one that sent nothing within
    /// DRAIN_IDLE of its accept is closed, and those left DRAIN_LIMIT after the stop are cut.
    fn drain(
        &self,
        mut pending: Vec<PendingEncryptedConnection>,
        poll: &mut PacedPoll,
        tracker: &Arc<ConnectionTracker>,
        serve: &mut impl FnMut(AdmittedConnection),
    ) {
        let until = Instant::now() + DRAIN_LIMIT;
        loop {
            let now = Instant::now();
            pending
                .retain(|connection| !connection.prefix.is_empty() || now < connection.drain_due());
            if pending.is_empty() || self.signals.aborted() || now >= until {
                break;
            }
            let due = pending
                .iter()
                .map(PendingEncryptedConnection::drain_due)
                .fold(until, Instant::min);
            let watched = [(self.bell.socket() as &dyn AsSocket, Interest::Read)];
            let sockets = watched
                .into_iter()
                .chain(pending.iter().map(PendingEncryptedConnection::watched));
            // An abort rings the bell, so the wait is bounded only for a lost ring.
            let timeout = due
                .saturating_duration_since(now)
                .min(threads::SHUTDOWN_POLL);
            if let Err(error) = poll.wait(sockets, timeout) {
                observe::record_error(self.transport, "wait", None, error);
            }
            if poll.ready(0) {
                self.bell.drain();
            }
            self.admit_ready(
                &mut pending,
                |index| poll.ready(index + watched.len()),
                tracker,
                serve,
            );
        }
        drop(pending);
        if !tracker.wait_until_idle_for(until.saturating_duration_since(Instant::now())) {
            self.signals.stop.store(true, Ordering::Release);
            tracker.wait_until_idle();
        }
    }

    fn admit_ready(
        &self,
        pending: &mut Vec<PendingEncryptedConnection>,
        readable: impl Fn(usize) -> bool,
        tracker: &Arc<ConnectionTracker>,
        serve: &mut impl FnMut(AdmittedConnection),
    ) {
        let failed_stage = match self.protocol {
            AdmissionProtocol::Tls => "handshake_admission",
            AdmissionProtocol::Dnscrypt => "frame_admission",
        };
        poll_pending_encrypted_connections(
            pending,
            readable,
            |stream, peer, guard| {
                serve(AdmittedConnection {
                    stream,
                    peer,
                    signals: self.signals.clone(),
                    hold: ConnectionHold {
                        _guard: guard,
                        _activity: tracker.track(),
                    },
                })
            },
            |peer, error| observe::record_error(self.transport, failed_stage, Some(peer), error),
        );
    }

    /// Takes at most one accept queue, so a flood of connections does not hold up a stop or the
    /// pending connections. False after an accept fails in a way that may last.
    fn accept_batch(
        &self,
        listener: &TcpListener,
        pending: &mut Vec<PendingEncryptedConnection>,
    ) -> bool {
        for _ in 0..LISTEN_BACKLOG {
            let (stream, peer) = match listener.accept() {
                Ok(accepted) => accepted,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if accept_may_continue(&error) => continue,
                Err(error) => {
                    observe::record_error(self.transport, "accept", None, error);
                    return false;
                }
            };
            if (self.drops_source)(peer.ip()) {
                continue;
            }
            match PendingEncryptedConnection::admit(stream, peer, &self.admission, self.protocol) {
                Ok(Some(connection)) => pending.push(connection),
                Ok(None) => observe::record_error(
                    self.transport,
                    "connection_limit",
                    Some(peer),
                    "maximum concurrent connections reached",
                ),
                Err(error) => {
                    observe::record_error(self.transport, "admission_start", Some(peer), error)
                }
            }
        }
        true
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/connection_limit.rs"]
mod tests;
