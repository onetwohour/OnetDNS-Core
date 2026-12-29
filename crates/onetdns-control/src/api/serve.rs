//! Listeners, TLS, connection threads, handing connections to the next server, and draining.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::listen::{accept_may_continue, ACCEPT_RETRY};
use onetdns_core::memory::{Budget, Buffer, Share};
use onetdns_core::poll::{AsSocket, Bell, Interest, PacedPoll};
use onetdns_core::tcp::{DeadlineTcp, DRAIN_IDLE};
use onetdns_core::MutexExt;

use super::admission::{
    acquire_connection_slot, control_admission_state, AdmittedTcp, Awaiting, ControlAdmissionState,
    PendingControlConnection, SharedTcp, CONTROL_ADMISSION_READ_BYTES,
};
use super::failures::record_control_error;
use super::http::{
    handle_conn_inner, handle_conn_until_shutdown, record_overloaded, write_overloaded,
    write_simple, write_too_large, MAX_REQUEST_HEAD,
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

/// A stop rings the accept loop's bell, so this bounds its wait only for a ring that went missing:
/// a stop then takes no longer to reach it than it takes the server's other jobs.
const MAX_WAIT: Duration = Duration::from_millis(500);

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
                    match accept_tls(stream, client_hello, share, &config, deadline) {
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
                        Err(error @ (onetdns_tls::TlsError::Io | onetdns_tls::TlsError::Eof)) => {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                error.to_string(),
                            ))
                        }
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
    config: &onetdns_tls::ServerConfig,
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
/// thread. Whoever sets `shutdown` rings `bell`, which the loop waits on with its sockets.
pub fn serve_listener(
    listener: TcpListener,
    state: AppState,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    bell: Bell,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    serve_listener_with(listener, state, shutdown, bell, None)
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
    bell: Bell,
    certificate: CertificateSource,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    serve_listener_with(listener, state, shutdown, bell, Some(certificate))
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

/// The DoH connection's flags: `drain` when its listener stops accepting, `stop` to end now.
pub struct HandoffSignals {
    pub drain: Arc<std::sync::atomic::AtomicBool>,
    pub stop: Vec<Arc<std::sync::atomic::AtomicBool>>,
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

    /// The longest request head read, its blank line included.
    pub fn max_head(&self) -> usize {
        MAX_REQUEST_HEAD
    }

    /// Takes over an HTTP/1.1 connection after DoH's TLS handshake. `ciphertext`: bytes DoH read
    /// but did not decrypt. `request`: plaintext DoH already read, from the start of the request.
    pub fn serve_connection(
        &self,
        socket: TcpStream,
        tls: onetdns_tls::TlsConnection,
        ciphertext: &[u8],
        request: Vec<u8>,
        signals: HandoffSignals,
    ) {
        let Ok(peer) = socket.peer_addr() else {
            return;
        };
        let timeouts = socket
            .set_read_timeout(Some(Duration::from_secs(CONTROL_READ_TIMEOUT_SECS)))
            .and_then(|()| {
                socket.set_write_timeout(Some(Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS)))
            });
        if let Err(error) = timeouts {
            record_control_error("socket_options", Some(peer), error);
            return;
        }
        let mut stream = SharedTcp::new(socket).with_tls(tls, ciphertext);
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
        if !received.extend(&request, request.len()) {
            record_overloaded(Some(peer));
            let _ = write_overloaded(stream.clone());
            stream.finish();
            return;
        }
        drop(request);
        let mut stop = signals.stop;
        stop.push(self.retired.clone());
        let end = ConnectionEnd {
            drain: Some(signals.drain),
            stop,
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

/// Waits on the listener, the bell, and every pending connection at once, so the loop runs only
/// when a connection arrives, a request makes progress, a deadline passes, or a stop rings.
fn serve_listener_with(
    listener: TcpListener,
    state: AppState,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    bell: Bell,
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
            .fold(MAX_WAIT, Duration::min);
        let watched = [
            (&listener as &dyn AsSocket, Interest::Read),
            (bell.socket() as &dyn AsSocket, Interest::Read),
        ];
        let sockets = watched
            .into_iter()
            .chain(pending.iter().map(PendingControlConnection::watched));
        if let Err(error) = poll.wait(sockets, timeout) {
            record_control_error("wait", None, error);
        }
        if poll.ready(1) {
            bell.drain();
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
mod tests {
    use super::*;
    use std::io::{Read, Write};

    use onetdns_core::test_sockets::deadline_accept;
    use onetdns_core::{HttpsOrigin, SnapshotCell};

    use crate::api::admission::request_budget;
    use crate::api::audit::AuditLog;
    use crate::api::auth::Auth;
    use crate::api::caller::{control_caller, HostRejection, ProxyPolicy, Route};
    use crate::api::controls::Controls;
    use crate::api::failures::control_error_count;
    use crate::api::http::SECURE_SESSION_COOKIE;
    use crate::api::testing::{proxied_policy, test_certificate, test_state, TEST_REQUEST_BYTES};
    use crate::metrics::{channel, PersistOpts, RecorderOpts};

    /// Stops a listener the way the server's job group does: sets the flag, then rings the bell.
    fn stop_serving(shutdown: &std::sync::atomic::AtomicBool, bell: SocketAddr) {
        shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
        onetdns_core::poll::ring(bell);
    }

    #[test]
    fn serve_listener_promotes_a_request_only_after_its_header_is_complete() {
        use std::sync::atomic::AtomicBool;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_shutdown = shutdown.clone();
        let bell = Bell::new().unwrap();
        let ring = bell.addr();
        let server = std::thread::spawn(move || {
            let draining =
                serve_listener(listener, test_state("adm", "ro"), server_shutdown, bell).unwrap();
            draining.join().unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        client.write_all(b"G").unwrap();
        let mut byte = [0u8; 1];
        let error = client.read(&mut byte).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));

        let rest = format!("ET /v1/auth HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        client.write_all(rest.as_bytes()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

        stop_serving(&shutdown, ring);
        server.join().unwrap();
    }

    /// `bytes` read so far, paid for by a share of `budget`.
    fn received(budget: &Arc<Budget>, bytes: &[u8]) -> Buffer {
        let mut received = Buffer::new(Share::new(budget.clone()));
        assert!(received.extend(bytes, bytes.len()));
        received
    }

    /// A connection waiting in admission with `received` read, and its client end.
    fn waiting(
        listener: &TcpListener,
        active: &Arc<std::sync::atomic::AtomicUsize>,
        received: Buffer,
        tls: Option<Arc<onetdns_tls::ServerConfig>>,
    ) -> (TcpStream, PendingControlConnection) {
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, peer) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        let pending = PendingControlConnection {
            stream: server,
            peer,
            accepted: Instant::now(),
            deadline: Instant::now() + Duration::from_secs(30),
            received,
            guard: acquire_connection_slot(active).unwrap(),
            awaiting: Awaiting::new(tls),
        };
        (client, pending)
    }

    #[test]
    fn tls_admission_rejects_a_client_hello_longer_than_the_protocol_allows() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hello = received(&request_budget(), &[22, 3, 1, 0, 4, 1, 3, 0, 0]);
        let (_client, mut pending) = waiting(&listener, &active, hello, Some(test_certificate()));
        let mut scratch = [0u8; CONTROL_ADMISSION_READ_BYTES];
        let error = control_admission_state(&mut pending, &mut scratch, TEST_REQUEST_BYTES)
            .err()
            .expect("프로토콜보다 긴 ClientHello를 기다림");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    /// While the memory for requests is overspent, a waiting request that keeps more than its part
    /// is turned away though it sends nothing more, and one within its part stays.
    fn an_overspent_budget_turns_away_the_request_past_its_part() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let budget = Arc::new(Budget::new(64));
        // The first grows into room left. The second, within its part of 32, overspends.
        let large = received(&budget, &[b'G'; 60]);
        let (mut large_client, large) = waiting(&listener, &active, large, None);
        let small = received(&budget, &[b'G'; 30]);
        let (_small_client, small) = waiting(&listener, &active, small, None);
        let small_peer = small.peer;
        let mut pending = vec![large, small];
        promote_control_connections(
            &mut pending,
            |_| false,
            &test_state("adm", "ro"),
            &Arc::new(std::sync::atomic::AtomicBool::new(false)),
            &mut Vec::new(),
            &mut [0u8; CONTROL_ADMISSION_READ_BYTES],
        );
        assert_eq!(
            pending.len(),
            1,
            "몫을 넘게 쥔 요청을 돌려보내지 않았습니다"
        );
        assert_eq!(pending[0].peer, small_peer, "몫 안의 요청을 돌려보냈습니다");
        assert!(budget.used() <= budget.limit());
        let mut response = String::new();
        large_client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        large_client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    }

    fn https_client() -> onetdns_tls::ClientConfig {
        onetdns_tls::ClientConfig {
            server_name: "admin.example.com".to_string(),
            verify_name: true,
            roots: None,
            insecure_verifier: Some(
                onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
            ),
            ..Default::default()
        }
    }

    /// A TLS client of the HTTPS listener at `addr`; returns the whole response.
    fn https_exchange(addr: SocketAddr, request: &str) -> String {
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let conn =
            onetdns_tls::client_handshake(&mut tcp, &https_client()).expect("TLS 핸드셰이크");
        let mut tls = onetdns_tls::TlsStream::new(conn, tcp);
        tls.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        tls.read_to_string(&mut response)
            .expect("응답 끝에 close_notify가 와야 합니다");
        response
    }

    /// How many TLS records carry the response to `request`.
    fn https_response_records(addr: SocketAddr, request: &str) -> usize {
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut conn =
            onetdns_tls::client_handshake(&mut tcp, &https_client()).expect("TLS 핸드셰이크");
        conn.write_app(&mut tcp, request.as_bytes()).unwrap();
        let mut received = Vec::new();
        let _ = tcp.read_to_end(&mut received);
        let mut records = onetdns_tls::RecordReader::new();
        records.feed(&received);
        let mut carrying = 0;
        while let Ok(Some(record)) = records.next_record() {
            if let Ok(Some(_)) = conn.open_app_record(record, &mut std::io::sink()) {
                carrying += 1;
            }
        }
        carrying
    }

    #[test]
    fn the_https_listener_answers_over_tls_at_a_public_origin() {
        use std::sync::atomic::AtomicBool;

        let config = test_certificate();
        let certificate: CertificateSource = Arc::new(move || Some(config.clone()));
        let state = test_state("adm", "ro");
        state.proxy.store(Arc::new(ProxyPolicy {
            trusted: Vec::new(),
            origins: vec![HttpsOrigin::parse("https://admin.example.com").unwrap()],
            allow: Vec::new(),
        }));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_shutdown = shutdown.clone();
        let bell = Bell::new().unwrap();
        let ring = bell.addr();
        let server = std::thread::spawn(move || {
            let draining =
                serve_https_listener(listener, state, server_shutdown, bell, certificate).unwrap();
            draining.join().unwrap();
        });

        let response = https_exchange(
            addr,
            "GET /v1/auth HTTP/1.1\r\nHost: admin.example.com\r\n\r\n",
        );
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("\"route\":\"https\""), "{response}");
        assert_eq!(
            https_response_records(
                addr,
                "GET /v1/auth HTTP/1.1\r\nHost: admin.example.com\r\n\r\n"
            ),
            1,
            "짧은 응답의 헤더와 본문이 TLS 레코드 하나에 담기지 않음"
        );
        let page_request = "GET / HTTP/1.1\r\nHost: admin.example.com\r\n\r\n";
        let page = https_exchange(addr, page_request);
        assert!(page.starts_with("HTTP/1.1 200 OK"), "{}", &page[..64]);
        assert_eq!(
            https_response_records(addr, page_request),
            page.len().div_ceil(onetdns_tls::MAX_FRAGMENT),
            "긴 응답이 한 번에 쓴 것과 다른 레코드로 나뉨"
        );

        let response = https_exchange(
            addr,
            &format!("GET /v1/auth HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
        );
        assert!(
            response.starts_with("HTTP/1.1 421 "),
            "HTTPS 리스너가 루프백 Host에 답함: {response}"
        );

        let mut plain = TcpStream::connect(addr).unwrap();
        plain
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        plain
            .write_all(format!("GET /v1/auth HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .unwrap();
        let mut answer = Vec::new();
        let _ = plain.read_to_end(&mut answer);
        assert!(
            answer.is_empty(),
            "평문 요청에 응답함: {:?}",
            String::from_utf8_lossy(&answer)
        );

        let failures = control_error_count("tls_handshake");
        let mut broken = TcpStream::connect(addr).unwrap();
        broken
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        // Framed as a whole ClientHello, so it passes admission and fails in the handshake.
        broken
            .write_all(&[22, 3, 1, 0, 8, 1, 0, 0, 4, 0, 0, 0, 0])
            .unwrap();
        let _ = broken.read_to_end(&mut Vec::new());
        let deadline = Instant::now() + Duration::from_secs(5);
        while control_error_count("tls_handshake") == failures {
            assert!(Instant::now() < deadline, "핸드셰이크 실패가 집계되지 않음");
            std::thread::sleep(Duration::from_millis(5));
        }

        stop_serving(&shutdown, ring);
        server.join().unwrap();
    }

    /// A shared management server for admin.example.com.
    fn shared_web() -> (Arc<SharedWeb>, Arc<std::sync::atomic::AtomicBool>) {
        let state = test_state("adm", "ro");
        state.proxy.store(Arc::new(ProxyPolicy {
            trusted: Vec::new(),
            origins: vec![HttpsOrigin::parse("https://admin.example.com").unwrap()],
            allow: vec!["127.0.0.0/8".parse().unwrap()],
        }));
        let retired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        (Arc::new(SharedWeb::new(state, retired.clone())), retired)
    }

    /// Acts as DoH: TLS handshake, read the first request bytes, hand over.
    fn hand_over_one_connection(
        web: Arc<SharedWeb>,
        drain: Arc<std::sync::atomic::AtomicBool>,
    ) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let config = test_certificate();
        let server = std::thread::spawn(move || {
            let mut tcp = deadline_accept(&listener);
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let conn = onetdns_tls::server_handshake(&mut tcp, &config).expect("TLS 핸드셰이크");
            let mut tls = onetdns_tls::TlsStream::new(conn, tcp);
            let mut first = [0u8; 4];
            tls.read_exact(&mut first).unwrap();
            let (conn, tcp, unread) = tls.into_parts();
            let mut request = first.to_vec();
            request.extend_from_slice(&unread);
            web.serve_connection(
                tcp,
                conn,
                &[],
                request,
                HandoffSignals {
                    drain,
                    stop: Vec::new(),
                },
            );
        });
        (addr, server)
    }

    #[test]
    /// Bytes DoH already read reach the parser first; the response uses DoH's TLS session.
    fn a_connection_doh_hands_over_is_answered_at_the_public_origin() {
        let (web, _) = shared_web();
        let drain = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (addr, server) = hand_over_one_connection(web, drain);
        let response = https_exchange(
            addr,
            "GET /v1/auth HTTP/1.1\r\nHost: admin.example.com\r\n\r\n",
        );
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("\"route\":\"https\""), "{response}");
        server.join().unwrap();
    }

    #[test]
    /// The WebSocket closes with 1001 when the shared server retires.
    fn the_dashboard_stream_closes_when_the_shared_server_retires() {
        let (web, retired) = shared_web();
        let drain = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (addr, server) = hand_over_one_connection(web, drain);
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let client = onetdns_tls::ClientConfig {
            server_name: "admin.example.com".to_string(),
            verify_name: true,
            roots: None,
            insecure_verifier: Some(
                onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
            ),
            ..Default::default()
        };
        let conn = onetdns_tls::client_handshake(&mut tcp, &client).expect("TLS 핸드셰이크");
        let mut tls = onetdns_tls::TlsStream::new(conn, tcp);
        tls.write_all(
            concat!(
                "GET /v1/dashboard/ws HTTP/1.1\r\n",
                "Host: admin.example.com\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                "Sec-WebSocket-Version: 13\r\n",
                "Sec-WebSocket-Protocol: onetdns.v1\r\n",
                "Authorization: Bearer adm\r\n",
                "\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut received = Vec::new();
        let mut chunk = [0u8; 4096];
        while !received.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = tls.read(&mut chunk).expect("WebSocket 응답");
            assert!(read > 0, "업그레이드 응답 전에 연결이 닫힘");
            received.extend_from_slice(&chunk[..read]);
        }
        assert!(
            received.starts_with(b"HTTP/1.1 101 "),
            "{}",
            String::from_utf8_lossy(&received)
        );
        retired.store(true, std::sync::atomic::Ordering::Release);
        let started = Instant::now();
        while let Ok(read @ 1..) = tls.read(&mut chunk) {
            received.extend_from_slice(&chunk[..read]);
        }
        assert!(
            received
                .windows(4)
                .any(|window| window == [0x88, 0x02, 0x03, 0xE9]),
            "1001 닫기 프레임이 오지 않음"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "스트림이 늦게 닫힘"
        );
        server.join().unwrap();
    }

    #[test]
    /// HTTP/2 requests get the HTTPS listener's checks: public origin and control_allow. Their
    /// memory goes back once they are answered.
    fn a_relayed_request_gets_the_https_listeners_answer() {
        let (web, _) = shared_web();
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let ask = |host: &str, peer: &str| {
            let request = format!("GET /v1/auth HTTP/1.1\r\nhost: {host}\r\n\r\n");
            let request = received(web.requests(), request.as_bytes());
            String::from_utf8(web.answer(request, peer.parse().unwrap(), local)).unwrap()
        };
        let answered = ask("admin.example.com", "127.0.0.9:50000");
        assert!(answered.starts_with("HTTP/1.1 200 OK"), "{answered}");
        assert!(answered.contains("\"route\":\"https\""), "{answered}");
        let loopback = ask("127.0.0.1:443", "127.0.0.9:50000");
        assert!(loopback.starts_with("HTTP/1.1 421 "), "{loopback}");
        let outside = ask("admin.example.com", "203.0.113.5:50000");
        assert!(outside.starts_with("HTTP/1.1 403 "), "{outside}");
        assert_eq!(
            web.requests().used(),
            0,
            "답한 요청의 메모리를 놓지 않았습니다"
        );
    }

    #[test]
    /// An HTTP/2 request DoH could not hold is answered and recorded as an HTTP/1.1 request turned
    /// away for the same reason.
    fn a_relayed_refusal_is_recorded_as_on_the_https_listener() {
        let (web, _) = shared_web();
        let peer: SocketAddr = "127.0.0.9:50000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let too_large = control_error_count("body_too_large");
        let overloaded = control_error_count("request_budget");

        let response = String::from_utf8(web.too_large(1 << 20, peer, local)).unwrap();
        assert!(response.starts_with("HTTP/1.1 413 "), "{response}");
        assert!(
            control_error_count("body_too_large") > too_large,
            "너무 큰 요청을 기록하지 않았습니다"
        );
        let response = String::from_utf8(web.overloaded(peer, local)).unwrap();
        assert!(response.starts_with("HTTP/1.1 503 "), "{response}");
        assert!(response.contains("Retry-After: 1\r\n"), "{response}");
        assert!(
            control_error_count("request_budget") > overloaded,
            "메모리가 모자라 거절한 요청을 기록하지 않았습니다"
        );
    }

    #[test]
    /// The listener stops accepting at once, while the request in flight is still answered.
    fn generation_shutdown_lets_inflight_request_finish() {
        use std::io::{Read as _, Write as _};
        use std::sync::atomic::AtomicBool;

        let (_rec, stats) = channel(8, 100, 0, RecorderOpts::default(), PersistOpts::default());
        let mut controls = Controls::noop();
        controls.net_adapters = Box::new(|| {
            std::thread::sleep(Duration::from_millis(1000));
            Ok("{\"platform\":\"test\",\"adapters\":[]}".to_string())
        });
        let state = AppState {
            stats,
            auth: Arc::new(Auth::single_admin("tok".into())),
            audit: AuditLog::new(100),
            controls: Arc::new(controls),
            readiness: Arc::new(AtomicBool::new(true)),
            proxy: Arc::new(SnapshotCell::from_pointee(ProxyPolicy::default())),
            requests: Arc::new(Budget::new(TEST_REQUEST_BYTES)),
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let sd = shutdown.clone();
        let bell = Bell::new().unwrap();
        let ring = bell.addr();
        let (returned, stopped_accepting) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let draining = serve_listener(listener, state, sd, bell).unwrap();
            returned.send(()).unwrap();
            draining.join().unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req = format!(
            "GET /v1/system/network-adapters HTTP/1.1\r\nHost: {addr}\r\n\
             Authorization: Bearer tok\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).unwrap();

        std::thread::sleep(Duration::from_millis(120));
        stop_serving(&shutdown, ring);
        stopped_accepting
            .recv_timeout(Duration::from_millis(500))
            .expect("the listener waited for the request in flight");

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "진행 중 요청이 리셋되지 않고 완료돼야 함: {:?}",
            &text[..text.len().min(60)]
        );
        assert!(text.contains("\"adapters\""), "어댑터 본문 포함돼야 함");

        server.join().unwrap();
    }

    /// Serves `listener` until the returned function is called; the receiver hears when it stops
    /// accepting.
    fn serve_until_stopped(
        listener: TcpListener,
    ) -> (
        impl Fn(),
        std::sync::mpsc::Receiver<()>,
        std::thread::JoinHandle<()>,
    ) {
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = shutdown.clone();
        let bell = Bell::new().unwrap();
        let ring = bell.addr();
        let (returned, stopped_accepting) = std::sync::mpsc::channel();
        let state = test_state("adm", "ro");
        let server = std::thread::spawn(move || {
            let draining = serve_listener(listener, state, flag, bell).unwrap();
            returned.send(()).unwrap();
            draining.join().unwrap();
        });
        (
            move || stop_serving(&shutdown, ring),
            stopped_accepting,
            server,
        )
    }

    #[test]
    /// Without the ring the loop would see a stop only when its wait runs out, at a random point
    /// of `MAX_WAIT`; three stops all seen within half of it would then happen one time in eight.
    fn a_stop_ends_the_wait_at_once() {
        for _ in 0..3 {
            let (stop, stopped_accepting, server) =
                serve_until_stopped(TcpListener::bind("127.0.0.1:0").unwrap());
            std::thread::sleep(Duration::from_millis(50));
            let stopped = Instant::now();
            stop();
            stopped_accepting
                .recv_timeout(Duration::from_secs(2))
                .expect("멈춘 뒤 수락을 그만두지 않음");
            assert!(
                stopped.elapsed() < MAX_WAIT / 2,
                "벨을 울려도 대기가 끝나지 않음: {:?}",
                stopped.elapsed()
            );
            server.join().unwrap();
        }
    }

    #[test]
    /// A wait reports pending connections by their place in the list, and handing one over moves
    /// another into its place. Each must still be read, whichever completes first.
    fn pending_requests_are_answered_whichever_completes_first() {
        use std::io::{Read as _, Write as _};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, _stopped_accepting, server) = serve_until_stopped(listener);
        let mut clients: Vec<TcpStream> = (0..3)
            .map(|_| {
                let mut client = TcpStream::connect(addr).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                client.write_all(b"G").unwrap();
                client
            })
            .collect();
        std::thread::sleep(Duration::from_millis(100));

        let rest = b"ET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        for order in [[0, 2].as_slice(), &[1]] {
            for &i in order {
                clients[i].write_all(rest).unwrap();
            }
            for &i in order {
                let mut response = String::new();
                clients[i].read_to_string(&mut response).unwrap();
                assert!(
                    response.starts_with("HTTP/1.1 200"),
                    "연결 {i} 이 답을 받지 못함: {response}"
                );
            }
        }
        stop();
        server.join().unwrap();
    }

    #[test]
    /// The next handle on the socket cannot take a connection this listener already accepted, so
    /// a request that arrives on it after the stop is still answered here.
    fn stopping_answers_a_request_that_arrives_after_the_accept() {
        use std::io::{Read as _, Write as _};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped_accepting, server) = serve_until_stopped(listener);
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        std::thread::sleep(Duration::from_millis(120));
        stop();
        stopped_accepting
            .recv_timeout(Duration::from_secs(2))
            .expect("멈춘 뒤 수락을 그만두지 않음");

        client
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = Vec::new();
        let _ = client.read_to_end(&mut response);
        let text = String::from_utf8_lossy(&response);
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "멈춘 뒤 도착한 요청이 답을 받지 못함: {:?}",
            &text[..text.len().min(60)]
        );
        server.join().unwrap();
    }

    #[test]
    /// An accepted connection that never sends a request does not hold the drain until its grace
    /// runs out.
    fn stopping_closes_an_accepted_connection_that_stays_silent() {
        use std::io::Read as _;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped_accepting, server) = serve_until_stopped(listener);
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(CONTROL_DRAIN_GRACE_SECS + 5)))
            .unwrap();
        std::thread::sleep(Duration::from_millis(120));
        let stopped = Instant::now();
        stop();
        stopped_accepting
            .recv_timeout(Duration::from_secs(2))
            .expect("멈춘 뒤 수락을 그만두지 않음");

        let mut byte = [0u8; 1];
        let read = client.read(&mut byte);
        assert!(
            matches!(read, Ok(0)) || read.is_err(),
            "말이 없는 연결에 무언가 보냄: {read:?}"
        );
        server.join().unwrap();
        assert!(
            stopped.elapsed() < Duration::from_secs(CONTROL_DRAIN_GRACE_SECS),
            "말이 없는 연결이 유예 시간이 끝날 때까지 남음: {:?}",
            stopped.elapsed()
        );
    }

    #[test]
    /// A request that started arriving gets the drain grace to finish, and no more.
    fn stopping_cuts_a_stalled_request_when_the_grace_ends() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_shutdown = shutdown.clone();
        let bell = Bell::new().unwrap();
        let ring = bell.addr();
        let server = std::thread::spawn(move || {
            let draining =
                serve_listener(listener, test_state("adm", "ro"), server_shutdown, bell).unwrap();
            draining.join().unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(b"G").unwrap();
        std::thread::sleep(Duration::from_millis(150));
        let started = Instant::now();
        stop_serving(&shutdown, ring);
        server.join().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(CONTROL_DRAIN_GRACE_SECS + 2),
            "다 오지 않은 요청을 유예 시간이 지나도 기다림: {:?}",
            started.elapsed()
        );
    }

    #[test]
    /// A reload that moves the management address runs on a connection of the listener it stops;
    /// its answer is written even when the apply outlasts the grace.
    fn stopping_answers_a_request_whose_work_outlasts_the_grace() {
        use std::io::{Read as _, Write as _};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut state = test_state("adm", "ro");
        let stop = shutdown.clone();
        let bell = Bell::new().unwrap();
        let ring = bell.addr();
        Arc::get_mut(&mut state.controls).unwrap().config_reload = Box::new(move || {
            stop_serving(&stop, ring);
            std::thread::sleep(Duration::from_secs(CONTROL_DRAIN_GRACE_SECS + 1));
            Ok("{\"accepted\":true}".to_string())
        });
        let server_shutdown = shutdown.clone();
        let server = std::thread::spawn(move || {
            let draining = serve_listener(listener, state, server_shutdown, bell).unwrap();
            draining.join().unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(CONTROL_DRAIN_GRACE_SECS + 10)))
            .unwrap();
        client
            .write_all(
                concat!(
                    "POST /v1/config/reload HTTP/1.1\r\n",
                    "Host: localhost\r\n",
                    "Authorization: Bearer adm\r\n",
                    "Content-Length: 0\r\n",
                    "Connection: close\r\n",
                    "\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let mut response = String::new();
        let _ = client.read_to_string(&mut response);
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "유예 시간이 지나도록 일한 요청이 응답 없이 끊김: {:?}",
            &response[..response.len().min(60)]
        );
        server.join().unwrap();
    }

    #[test]
    /// The HTTPS listener answers only at a public origin, from any peer, and counts sign-in
    /// failures per client network without reading X-Forwarded-For.
    fn the_https_listener_answers_only_at_a_public_origin() {
        let policy = proxied_policy();
        let remote: SocketAddr = "203.0.113.9:50000".parse().unwrap();
        let host = "admin.example.com";
        let origin = Some("https://admin.example.com");

        let caller = control_caller(
            &policy,
            Some(remote),
            8554,
            host,
            origin,
            "198.51.100.7",
            true,
        )
        .expect("HTTPS 리스너가 공개 출처를 거절함");
        assert!(matches!(caller.route, Route::Https));
        assert_eq!(
            caller.login_source(),
            "203.0.113.9",
            "X-Forwarded-For를 읽음"
        );
        assert_eq!(caller.session_cookie(), SECURE_SESSION_COOKIE);
        assert!(caller.public(), "HTTPS 요청을 공개 경로로 보지 않음");

        assert_eq!(
            control_caller(
                &policy,
                Some(remote),
                8554,
                "127.0.0.1:8554",
                None,
                "",
                true
            )
            .err(),
            Some(HostRejection::Misdirected),
            "HTTPS 리스너가 루프백 Host를 받음"
        );
        assert_eq!(
            control_caller(&policy, Some(remote), 8554, "evil.example", None, "", true).err(),
            Some(HostRejection::Misdirected),
            "HTTPS 리스너가 공개 출처가 아닌 Host를 받음"
        );
        assert_eq!(
            control_caller(
                &policy,
                Some(remote),
                8554,
                host,
                Some("https://evil.example"),
                "",
                true
            )
            .err(),
            Some(HostRejection::CrossOrigin)
        );
        assert_eq!(
            control_caller(
                &ProxyPolicy::default(),
                Some(remote),
                8554,
                host,
                origin,
                "",
                true
            )
            .err(),
            Some(HostRejection::Misdirected),
            "공개 출처 설정 없이 HTTPS 요청을 받음"
        );

        let mapped: SocketAddr = "[::ffff:127.0.0.2]:50000".parse().unwrap();
        let local = control_caller(&policy, Some(mapped), 8554, host, origin, "", true).unwrap();
        assert_eq!(
            local.login_source(),
            "local",
            "루프백 주소를 바꿔 가며 로그인 실패 한도를 피할 수 있음"
        );
    }
}
