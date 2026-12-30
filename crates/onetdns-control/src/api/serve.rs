//! Listeners, TLS, connection threads, handing connections to the next server, and draining.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::listen::{accept_may_continue, ACCEPT_RETRY};
use onetdns_core::memory::{Budget, Buffer, Share};
use onetdns_core::poll::{AsSocket, Interest, PacedPoll, Waker};
use onetdns_core::tcp::{DeadlineTcp, DRAIN_IDLE};
use onetdns_core::MutexExt;

use super::admission::{
    acquire_connection_slot, control_admission_state, AdmittedTcp, Awaiting, ControlAdmissionState,
    PendingControlConnection, SharedTcp, CONTROL_ADMISSION_READ_BYTES,
};
use super::failures::record_control_error;
use super::http::{
    handle_conn_inner, handle_conn_until_shutdown, record_overloaded, write_overloaded,
    write_simple, write_too_large,
};
use super::AppState;

/// The connection thread applies config itself, including blocklist compilation and zone
/// parsing, whose frames are much larger in unoptimized builds; running out of stack kills the
/// process. Stacks are committed as used, so reserving one per connection costs no memory.
pub(super) const CONTROL_CONNECTION_STACK_BYTES: usize = 1024 * 1024;
/// For the whole request, not each read.
pub(super) const CONTROL_READ_TIMEOUT_SECS: u64 = 15;
/// For the whole response, not each write; a WebSocket gets it at each send.
pub(super) const CONTROL_WRITE_TIMEOUT_SECS: u64 = 30;

/// How long a stopped listener waits for requests still arriving.
const CONTROL_DRAIN_GRACE_SECS: u64 = 5;

/// Flags that end a connection early. `drain`: the listener stopped accepting, and a read with
/// nothing received yet ends after DRAIN_IDLE. `stop`: reads end now. The dashboard WebSocket
/// closes on either.
#[derive(Clone, Default)]
pub(super) struct ConnectionEnd {
    pub(super) drain: Option<Arc<std::sync::atomic::AtomicBool>>,
    pub(super) stop: Vec<Arc<std::sync::atomic::AtomicBool>>,
}

impl ConnectionEnd {
    pub(super) fn ending(&self) -> bool {
        self.drain
            .iter()
            .chain(&self.stop)
            .any(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
    }
}

/// Hands a completed request to a connection thread.
fn spawn_control_connection(
    pending: PendingControlConnection,
    state: &AppState,
    shutdown: &Arc<std::sync::atomic::AtomicBool>,
    connections: &mut Vec<std::thread::JoinHandle<()>>,
) {
    let PendingControlConnection {
        stream,
        peer,
        accepted: _,
        deadline,
        received,
        guard,
        awaiting,
    } = pending;
    if let Err(error) = stream.set_nonblocking(false) {
        record_control_error("socket_blocking", Some(peer), error);
        return;
    }
    let stream = SharedTcp::new(stream);
    let st = state.clone();
    let connection_shutdown = shutdown.clone();
    match std::thread::Builder::new()
        .name("onetdns-control-client".to_string())
        .stack_size(CONTROL_CONNECTION_STACK_BYTES)
        .spawn(move || {
            let _guard = guard;
            let served = match awaiting {
                Awaiting::Request(_) => {
                    handle_conn_until_shutdown(stream, &st, connection_shutdown, deadline, received)
                }
                Awaiting::Hello { config, .. } => {
                    let (client_hello, share) = received.into_parts();
                    match accept_tls(stream, client_hello, share, config, deadline) {
                        Ok(mut stream) => {
                            let served = handle_conn_until_shutdown(
                                stream.clone(),
                                &st,
                                connection_shutdown,
                                deadline,
                                Buffer::new(Share::new(st.requests.clone())),
                            );
                            stream.finish();
                            served
                        }
                        // The peer closed or stalled; logged like any other closed connection.
                        Err(
                            error @ (onetdns_tls::TlsError::Io(_) | onetdns_tls::TlsError::Eof),
                        ) => Err(error.into()),
                        Err(error) => {
                            record_control_error("tls_handshake", Some(peer), error);
                            Ok(())
                        }
                    }
                }
            };
            record_connection_end(peer, served);
        }) {
        Ok(thread) => connections.push(thread),
        Err(error) => record_control_error("thread_spawn", Some(peer), error),
    }
}

/// Peer closes and timeouts go to the debug log; other errors are recorded.
fn record_connection_end(peer: SocketAddr, served: std::io::Result<()>) {
    let Err(error) = served else {
        return;
    };
    if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::NotConnected
    ) {
        onetdns_core::debug!(event = "control.connection_closed", transport = "control", peer = %peer, error = %error, "Closed dashboard connection");
    } else {
        record_control_error("connection", Some(peer), error);
    }
}

/// Runs the TLS handshake within the request deadline, starting with the ClientHello admission read.
/// `share` pays for the ClientHello until the handshake has read it.
fn accept_tls(
    stream: SharedTcp,
    client_hello: Vec<u8>,
    share: Share,
    config: Arc<onetdns_tls::ServerConfig>,
    deadline: Instant,
) -> Result<SharedTcp, onetdns_tls::TlsError> {
    let mut handshake = DeadlineTcp::new(
        AdmittedTcp::new(stream.clone(), client_hello, share),
        deadline,
    );
    let conn = onetdns_tls::server_handshake(&mut handshake, config)?;
    Ok(stream.with_tls(conn, handshake.get_ref().unread_prefix()))
}

/// Reads the pending connections `readable` picks by index, hands over those whose request is
/// complete, and cuts those past their deadline or, while the memory for requests is overspent,
/// past their part of it. It goes from the back, so a `swap_remove` moves only a connection already
/// handled.
fn promote_control_connections(
    pending: &mut Vec<PendingControlConnection>,
    readable: impl Fn(usize) -> bool,
    state: &AppState,
    shutdown: &Arc<std::sync::atomic::AtomicBool>,
    connections: &mut Vec<std::thread::JoinHandle<()>>,
    scratch: &mut [u8],
) {
    let now = Instant::now();
    for index in (0..pending.len()).rev() {
        if now >= pending[index].deadline {
            let expired = pending.swap_remove(index);
            if matches!(expired.awaiting, Awaiting::Request(_))
                && expired.stream.set_nonblocking(false).is_ok()
            {
                let _ = write_simple(
                    SharedTcp::new(expired.stream),
                    "408 Request Timeout",
                    "text/plain",
                    "",
                    "Management request was not received in time",
                );
            }
            continue;
        }
        let admission = if !pending[index].received.share().fits() {
            Ok(ControlAdmissionState::Overloaded)
        } else if readable(index) {
            control_admission_state(&mut pending[index], scratch, state.requests.limit())
        } else {
            continue;
        };
        match admission {
            Ok(ControlAdmissionState::Pending) => {}
            Ok(ControlAdmissionState::Closed) => {
                pending.swap_remove(index);
            }
            Ok(ControlAdmissionState::Overloaded) => {
                let overloaded = pending.swap_remove(index);
                record_overloaded(Some(overloaded.peer));
                if matches!(overloaded.awaiting, Awaiting::Request(_))
                    && overloaded.stream.set_nonblocking(false).is_ok()
                {
                    let _ = write_overloaded(SharedTcp::new(overloaded.stream));
                }
            }
            Ok(ControlAdmissionState::Ready) => {
                let ready = pending.swap_remove(index);
                spawn_control_connection(ready, state, shutdown, connections);
            }
            Err(error) => {
                let failed = pending.swap_remove(index);
                record_control_error("connection_admission", Some(failed.peer), error);
            }
        }
    }
}

/// What a connection the listener takes needs to join admission.
struct Intake {
    certificate: Option<CertificateSource>,
    /// Connections pending or served, against the connection limit.
    active: Arc<std::sync::atomic::AtomicUsize>,
    /// What pending requests are read into.
    requests: Arc<Budget>,
}

impl Intake {
    /// Takes at most a full accept queue, so a flood of connections holds off neither a stop nor
    /// the connections already pending. False after an accept fails in a way that may last.
    fn accept(&self, listener: &TcpListener, pending: &mut Vec<PendingControlConnection>) -> bool {
        for _ in 0..onetdns_core::listen::LISTEN_BACKLOG {
            match listener.accept() {
                Ok((stream, peer)) => pending.extend(self.admit(stream, peer)),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) if accept_may_continue(&error) => {}
                Err(error) => {
                    record_control_error("accept", None, error);
                    return false;
                }
            }
        }
        true
    }

    fn admit(&self, stream: TcpStream, peer: SocketAddr) -> Option<PendingControlConnection> {
        if let Err(error) = stream
            .set_read_timeout(Some(Duration::from_secs(CONTROL_READ_TIMEOUT_SECS)))
            .and_then(|()| {
                stream.set_write_timeout(Some(Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS)))
            })
        {
            record_control_error("socket_options", Some(peer), error);
            return None;
        }
        let tls = match &self.certificate {
            Some(certificate) => {
                let Some(config) = certificate() else {
                    record_control_error(
                        "tls_certificate",
                        Some(peer),
                        "No TLS certificate is available for the HTTPS management listener",
                    );
                    return None;
                };
                Some(config)
            }
            None => None,
        };
        let Some(guard) = acquire_connection_slot(&self.active) else {
            record_control_error(
                "connection_limit",
                Some(peer),
                "Too many concurrent management connections",
            );
            if tls.is_none() {
                let _ = write_simple(
                    SharedTcp::new(stream),
                    "503 Service Unavailable",
                    "text/plain",
                    "Retry-After: 1\r\n",
                    "Too many management requests. Try again shortly",
                );
            }
            return None;
        };
        if let Err(error) = stream.set_nonblocking(true) {
            record_control_error("socket_nonblocking", Some(peer), error);
            return None;
        }
        let accepted = Instant::now();
        Some(PendingControlConnection {
            stream,
            peer,
            accepted,
            deadline: accepted + Duration::from_secs(CONTROL_READ_TIMEOUT_SECS),
            received: Buffer::new(Share::new(self.requests.clone())),
            guard,
            awaiting: Awaiting::new(tls),
        })
    }
}

/// Takes an open listener so a config reapply keeps the same socket and dashboard connections
/// survive. Only connections with a complete request get a thread; partial ones stay in
/// non-blocking admission.
///
/// Returns once `shutdown` is set and it no longer accepts, so another handle on the same socket
/// takes the connections that arrive next. The connections it took are answered on the returned
/// thread. Whoever sets `shutdown` wakes `waker`, which the loop waits on with its sockets.
pub fn serve_listener(
    listener: TcpListener,
    state: AppState,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    waker: &Waker,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    serve_listener_with(listener, state, shutdown, waker, None)
}

/// The certificate the HTTPS listener presents; read at each accept, so a renewed certificate
/// applies to the next connection. `None` while no certificate is available.
pub type CertificateSource = Arc<dyn Fn() -> Option<Arc<onetdns_tls::ServerConfig>> + Send + Sync>;

/// `serve_listener` for HTTPS. Requests are answered only at a public origin
/// (`ProxyPolicy::origins`). Its connection limit is separate from the plain listener's, so
/// connections from the network cannot use up local access.
pub fn serve_https_listener(
    listener: TcpListener,
    state: AppState,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    waker: &Waker,
    certificate: CertificateSource,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    serve_listener_with(listener, state, shutdown, waker, Some(certificate))
}

/// The management server on a `listen_doh` address. DoH hands it whole HTTP/1.1 connections and
/// single HTTP/2 requests that are not DNS. It runs on the DoH connection thread and applies the
/// HTTPS listener's rules.
pub struct SharedWeb {
    state: AppState,
    /// Same connection limit as the HTTPS listener.
    active: Arc<std::sync::atomic::AtomicUsize>,
    /// Set when another management server takes over; open connections then end.
    retired: Arc<std::sync::atomic::AtomicBool>,
}

/// An HTTP/1.1 connection DoH gives up after its TLS handshake, before its first request.
pub struct HandedOver<P> {
    pub peer: SocketAddr,
    pub socket: TcpStream,
    pub tls: onetdns_tls::TlsConnection,
    /// Received but not decrypted.
    pub ciphertext: Vec<u8>,
    /// Decrypted but not read.
    pub plaintext: Vec<u8>,
    /// DoH's listener has stopped, so the connection is to end when idle.
    pub drain: Arc<std::sync::atomic::AtomicBool>,
    /// The connection is to end now.
    pub stop: Arc<std::sync::atomic::AtomicBool>,
    /// Dropped once the socket has closed.
    pub place: P,
}

impl SharedWeb {
    pub fn new(state: AppState, retired: Arc<std::sync::atomic::AtomicBool>) -> Self {
        Self {
            state,
            active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            retired,
        }
    }

    /// What pays for a request from its first byte until it is answered.
    pub fn requests(&self) -> &Arc<Budget> {
        &self.state.requests
    }

    /// Serves the connection on a thread of its own.
    pub fn take_over<P: Send + 'static>(self: Arc<Self>, connection: HandedOver<P>) {
        let peer = connection.peer;
        let spawned = std::thread::Builder::new()
            .name("onetdns-control-client".to_string())
            .stack_size(CONTROL_CONNECTION_STACK_BYTES)
            .spawn(move || {
                let _ = onetdns_core::isolation::catch_request(|| self.serve(connection));
            });
        if let Err(error) = spawned {
            record_control_error("thread_spawn", Some(peer), error);
        }
    }

    fn serve<P>(&self, connection: HandedOver<P>) {
        let HandedOver {
            peer,
            place: _place,
            socket,
            tls,
            ciphertext,
            plaintext,
            drain,
            stop,
        } = connection;
        let timeouts = socket
            .set_nonblocking(false)
            .and_then(|()| {
                socket.set_read_timeout(Some(Duration::from_secs(CONTROL_READ_TIMEOUT_SECS)))
            })
            .and_then(|()| {
                socket.set_write_timeout(Some(Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS)))
            });
        if let Err(error) = timeouts {
            record_control_error("socket_options", Some(peer), error);
            return;
        }
        let mut stream = SharedTcp::new(socket).with_tls(tls, &ciphertext);
        let Some(_slot) = acquire_connection_slot(&self.active) else {
            record_control_error(
                "connection_limit",
                Some(peer),
                "Too many concurrent management connections",
            );
            let _ = write_simple(
                stream.clone(),
                "503 Service Unavailable",
                "text/plain",
                "Retry-After: 1\r\n",
                "Too many management requests. Try again shortly",
            );
            stream.finish();
            return;
        };
        let mut received = Buffer::new(Share::new(self.state.requests.clone()));
        let read = received.extend(&plaintext, self.state.requests.limit());
        drop(plaintext);
        if !read {
            record_overloaded(Some(peer));
            let _ = write_overloaded(stream.clone());
            stream.finish();
            return;
        }
        let end = ConnectionEnd {
            drain: Some(drain),
            stop: vec![stop, self.retired.clone()],
        };
        let served = handle_conn_inner(
            stream.clone(),
            &self.state,
            &end,
            Instant::now() + Duration::from_secs(CONTROL_READ_TIMEOUT_SECS),
            received,
        );
        stream.finish();
        record_connection_end(peer, served);
    }

    /// Answers one HTTP/2 request that DoH converted to HTTP/1.1 and returns the HTTP/1.1 response.
    /// No WebSocket here: HTTP/2 has no Upgrade.
    pub fn answer(&self, request: Buffer, peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
        relayed_response(peer, local, |stream| {
            let served = match acquire_connection_slot(&self.active) {
                Some(_slot) => handle_conn_inner(
                    stream,
                    &self.state,
                    &ConnectionEnd::default(),
                    Instant::now() + Duration::from_secs(CONTROL_READ_TIMEOUT_SECS),
                    request,
                ),
                None => {
                    record_control_error(
                        "connection_limit",
                        Some(peer),
                        "Too many concurrent management connections",
                    );
                    write_simple(
                        stream,
                        "503 Service Unavailable",
                        "text/plain",
                        "Retry-After: 1\r\n",
                        "Too many management requests. Try again shortly",
                    )
                }
            };
            record_connection_end(peer, served);
        })
    }

    /// The response to an HTTP/2 request too large for `requests` even when no other request holds
    /// any; its body has at least `bytes`. It is recorded as an HTTP/1.1 one would be.
    pub fn too_large(&self, bytes: usize, peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
        relayed_response(peer, local, |stream| {
            let _ = write_too_large(stream, Some(peer), bytes);
        })
    }

    /// The response to an HTTP/2 request `requests` cannot hold while other requests hold the
    /// rest. It is recorded as an HTTP/1.1 one would be.
    pub fn overloaded(&self, peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
        record_overloaded(Some(peer));
        relayed_response(peer, local, |stream| {
            let _ = write_overloaded(stream);
        })
    }
}

/// What `write` sends on a stream that keeps it for DoH to relay.
fn relayed_response(peer: SocketAddr, local: SocketAddr, write: impl FnOnce(SharedTcp)) -> Vec<u8> {
    let (stream, relayed) = SharedTcp::relayed(peer, local);
    write(stream);
    let response = std::mem::take(&mut *relayed.response.lock_recover());
    response
}

/// Waits on the listener, the waker, and every pending connection at once, so the loop runs only
/// when a connection arrives, a request makes progress, a deadline passes, or a stop wakes it.
fn serve_listener_with(
    listener: TcpListener,
    state: AppState,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    waker: &Waker,
    certificate: Option<CertificateSource>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    use std::sync::atomic::Ordering;
    listener.set_nonblocking(true)?;
    let intake = Intake {
        certificate,
        active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        requests: state.requests.clone(),
    };
    let mut connections = Vec::new();
    let mut pending: Vec<PendingControlConnection> = Vec::new();
    let mut poll = PacedPoll::default();
    let mut scratch = [0u8; CONTROL_ADMISSION_READ_BYTES];
    while !shutdown.load(Ordering::Relaxed) {
        let now = Instant::now();
        let timeout = pending
            .iter()
            .map(|waiting| waiting.deadline.saturating_duration_since(now))
            .min()
            .unwrap_or(Duration::MAX);
        let watched = [
            (&listener as &dyn AsSocket, Interest::Read),
            (waker.socket() as &dyn AsSocket, Interest::Read),
        ];
        let sockets = watched
            .into_iter()
            .chain(pending.iter().map(PendingControlConnection::watched));
        if let Err(error) = poll.wait(sockets, timeout) {
            record_control_error("wait", None, error);
        }
        if poll.ready(1) {
            waker.clear();
        }
        reap_control_connections(&mut connections);
        promote_control_connections(
            &mut pending,
            |index| poll.ready(index + watched.len()),
            &state,
            &shutdown,
            &mut connections,
            &mut scratch,
        );
        if poll.ready(0) && !intake.accept(&listener, &mut pending) {
            std::thread::sleep(ACCEPT_RETRY);
        }
    }

    std::thread::Builder::new()
        .name("onetdns-control-drain".into())
        .spawn(move || drain_control_connections(pending, connections, &state, &shutdown))
}

/// Answers the connections the listener took. Pending ones go on through admission: one that sent
/// nothing within DRAIN_IDLE of being accepted is closed, and one still sending its request after
/// CONTROL_DRAIN_GRACE_SECS is cut. A received request is answered however long that takes, since
/// cutting its connection would lose the answer without stopping the work.
fn drain_control_connections(
    mut pending: Vec<PendingControlConnection>,
    mut connections: Vec<std::thread::JoinHandle<()>>,
    state: &AppState,
    shutdown: &Arc<std::sync::atomic::AtomicBool>,
) {
    let drain_deadline = Instant::now() + Duration::from_secs(CONTROL_DRAIN_GRACE_SECS);
    let mut poll = PacedPoll::default();
    let mut scratch = [0u8; CONTROL_ADMISSION_READ_BYTES];
    loop {
        let now = Instant::now();
        let silent_until = |waiting: &PendingControlConnection| {
            waiting
                .received
                .is_empty()
                .then(|| waiting.accepted + DRAIN_IDLE)
        };
        pending.retain(|waiting| {
            let idle = silent_until(waiting).is_some_and(|until| now >= until);
            if idle {
                let _ = waiting.stream.shutdown(std::net::Shutdown::Both);
            }
            !idle
        });
        if pending.is_empty() || now >= drain_deadline {
            break;
        }
        let due = pending
            .iter()
            .flat_map(|waiting| silent_until(waiting).into_iter().chain([waiting.deadline]))
            .fold(drain_deadline, Instant::min);
        let sockets = pending.iter().map(PendingControlConnection::watched);
        if let Err(error) = poll.wait(sockets, due.saturating_duration_since(now)) {
            record_control_error("wait", None, error);
        }
        promote_control_connections(
            &mut pending,
            |index| poll.ready(index),
            state,
            shutdown,
            &mut connections,
            &mut scratch,
        );
    }
    for waiting in &pending {
        let _ = waiting.stream.shutdown(std::net::Shutdown::Both);
    }
    for thread in connections {
        let _ = thread.join();
    }
}

/// Joins finished connection threads, whose handles would pile up otherwise.
fn reap_control_connections(connections: &mut Vec<std::thread::JoinHandle<()>>) {
    let mut index = 0;
    while index < connections.len() {
        if connections[index].is_finished() {
            let thread = connections.swap_remove(index);
            let _ = thread.join();
        } else {
            index += 1;
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api/serve.rs"]
mod tests;
