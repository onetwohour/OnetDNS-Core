//! The connection table and receive loop shared by the DoQ and DoH3 listeners. Admission,
//! Retry, path checks, timers, idle eviction, the memory budget and worker completions are
//! common; a `QuicService` decides how requests are dispatched and answers sent.

mod table;

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use onetdns_core::tcp::DRAIN_LIMIT;
use onetdns_core::udp::RecvWait;
use onetdns_proto::Message;
use onetdns_quic::params::TransportParams;
use onetdns_quic::reset::ResetKey;
use onetdns_quic::retry::{build_retry, parse_initial_header, InitialHeader, RetryKey};
use onetdns_quic::{packet, ClosePeriod, Connection, H3Connection, QuicDiagnostic, QuicError};
use onetdns_tls::ServerConfig;

use crate::native::NativeServer;
use crate::quic_memory::{QuicMemoryBudget, QuicMemoryLease, QuicRunControl};
use crate::qworker::{self, QueryDone, QueryJob, WorkerPool, MAX_INFLIGHT_PER_CONN};
use crate::transport_observe;
use table::{ConnEntry, ConnState, ConnTable};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONNECTIONS: usize = 2048;
const MAX_CONNECTIONS_PER_IP: usize = 64;
/// RFC 9000 minimum. Opening on smaller datagrams would let a small request draw a larger reply.
const MIN_INITIAL_DATAGRAM: usize = 1200;
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const TIMER_INTERVAL: Duration = Duration::from_millis(100);
/// Length of the connection IDs this server issues; short header packets do not carry it.
const LOCAL_CID_LEN: usize = 8;

/// The only connection ID this server gives a connection; it sends no NEW_CONNECTION_ID.
pub(crate) type ConnKey = [u8; LOCAL_CID_LEN];

/// DoQ uses the QUIC connection as is; DoH3 adds HTTP/3 on top.
pub(crate) trait ServerConn {
    fn from_quic(conn: Connection) -> Self;
    fn set_now(&mut self, now_ms: u64);
    fn on_timeout(&mut self, now_ms: u64);
    /// After an error the connection is unusable.
    fn recv_datagram(&mut self, datagram: &[u8]) -> Result<(), QuicError>;
    fn next_datagram(&mut self) -> Option<Vec<u8>>;
    fn is_closed(&self) -> bool;
    /// Keeps only the state the closing or draining period needs. `None` for an open connection or
    /// a period already over.
    fn into_close_period(self) -> Option<ClosePeriod>;
    /// What the connection holds against the global memory budget.
    fn retained_payload_bytes(&self) -> usize;
    /// For logging only.
    fn take_diagnostic(&mut self) -> Option<QuicDiagnostic>;
}

impl ServerConn for Connection {
    fn from_quic(conn: Connection) -> Self {
        conn
    }
    fn set_now(&mut self, now_ms: u64) {
        Connection::set_now(self, now_ms);
    }
    fn on_timeout(&mut self, now_ms: u64) {
        Connection::on_timeout(self, now_ms);
    }
    fn recv_datagram(&mut self, datagram: &[u8]) -> Result<(), QuicError> {
        Connection::recv_datagram(self, datagram)
    }
    fn next_datagram(&mut self) -> Option<Vec<u8>> {
        Connection::next_datagram(self)
    }
    fn is_closed(&self) -> bool {
        Connection::is_closed(self)
    }
    fn into_close_period(self) -> Option<ClosePeriod> {
        Connection::into_close_period(self)
    }
    fn retained_payload_bytes(&self) -> usize {
        Connection::retained_payload_bytes(self)
    }
    fn take_diagnostic(&mut self) -> Option<QuicDiagnostic> {
        Connection::take_diagnostic(self)
    }
}

impl ServerConn for H3Connection {
    fn from_quic(conn: Connection) -> Self {
        H3Connection::new(conn)
    }
    fn set_now(&mut self, now_ms: u64) {
        H3Connection::set_now(self, now_ms);
    }
    fn on_timeout(&mut self, now_ms: u64) {
        H3Connection::on_timeout(self, now_ms);
    }
    fn recv_datagram(&mut self, datagram: &[u8]) -> Result<(), QuicError> {
        H3Connection::recv_datagram(self, datagram)
    }
    fn next_datagram(&mut self) -> Option<Vec<u8>> {
        H3Connection::next_datagram(self)
    }
    fn is_closed(&self) -> bool {
        H3Connection::is_closed(self)
    }
    fn into_close_period(self) -> Option<ClosePeriod> {
        H3Connection::into_close_period(self)
    }
    fn retained_payload_bytes(&self) -> usize {
        H3Connection::retained_payload_bytes(self)
    }
    fn take_diagnostic(&mut self) -> Option<QuicDiagnostic> {
        self.conn_mut().take_diagnostic()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Why the listener closes a connection on its own; each transport maps it to its RFC error code.
pub(crate) enum Abandon {
    Shutdown,
    Internal,
    /// The memory budget or send buffer ran out.
    ExcessiveLoad,
}

/// What differs between DoQ and DoH3 listeners.
pub(crate) trait QuicService: Send + 'static {
    type Conn: ServerConn;
    const NAME: &'static str;
    /// Checks requests `recv_datagram` completed and hands them to workers or answers at once.
    /// Called on open connections only; a connection that becomes unusable is closed here, and the
    /// listener keeps it until its closing period ends.
    fn dispatch(&self, conn: &mut Self::Conn, intake: &mut Intake<'_>);
    /// Called on open connections only. `max_age` is ignored by transports without HTTP.
    fn send_answer(
        conn: &mut Self::Conn,
        stream_id: u64,
        wire: Vec<u8>,
        max_age: u32,
    ) -> Result<(), QuicError>;
    /// Keeps the first reason on a connection already closed. Dropping without notice would leave
    /// the peer waiting for its own idle timeout.
    fn abandon(conn: &mut Self::Conn, why: Abandon);
    /// Tells the peer that new requests will not be processed. DoQ has no such message.
    fn go_away(_conn: &mut Self::Conn) -> Result<(), QuicError> {
        Ok(())
    }
}

/// Whether the connection stays usable after a failed send, closing it if not. A stream the peer
/// stopped or that already ended loses only that answer; dropping the connection would lose the
/// other answers on it. A full send buffer means the peer sends queries without reading answers,
/// so it is reported as excessive load.
pub(crate) fn connection_survives<S: QuicService>(
    conn: &mut S::Conn,
    peer: SocketAddr,
    sent: Result<(), QuicError>,
) -> bool {
    let error = match sent {
        Ok(()) | Err(QuicError::StreamClosed) => return true,
        Err(error) => error,
    };
    let why = if error == QuicError::FlowControl {
        Abandon::ExcessiveLoad
    } else {
        Abandon::Internal
    };
    transport_observe::record_error(S::NAME, "send_response", Some(peer), &error);
    S::abandon(conn, why);
    false
}

/// Hands requests from one connection to workers, tagged with the connection key and epoch so a
/// late answer for a finished connection can be dropped.
pub(crate) struct Intake<'a> {
    key: ConnKey,
    /// The validated peer address.
    peer: SocketAddr,
    epoch: u64,
    inflight: &'a mut usize,
    pool: &'a WorkerPool,
}

impl Intake<'_> {
    pub(crate) fn key(&self) -> ConnKey {
        self.key
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Answers SERVFAIL at once when no worker takes the query. False when the connection can no
    /// longer be used.
    pub(crate) fn submit<S: QuicService>(
        &mut self,
        conn: &mut S::Conn,
        req: &Message,
        job: QueryJob,
    ) -> bool {
        let stream_id = job.stream_id;
        if *self.inflight >= MAX_INFLIGHT_PER_CONN {
            transport_observe::record_error(
                S::NAME,
                "inflight_limit",
                Some(self.peer),
                "connection has too many queries in flight",
            );
        } else if self.pool.submit(job).is_ok() {
            *self.inflight += 1;
            return true;
        } else {
            transport_observe::record_error(
                S::NAME,
                "worker_queue_full",
                Some(self.peer),
                "query worker queue is saturated",
            );
        }
        let sent = S::send_answer(conn, stream_id, qworker::servfail_wire(req), 0);
        connection_survives::<S>(conn, self.peer, sent)
    }
}

/// Stops and joins the receive loop on drop.
pub(crate) struct QuicListener {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    /// Kept so `socket` can hand it on; closed when the listener stops reading.
    socket: Option<UdpSocket>,
}

impl QuicListener {
    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// A duplicate of the listening socket, which stays open after this listener stops.
    pub(crate) fn socket(&self) -> io::Result<UdpSocket> {
        match &self.socket {
            Some(socket) => socket.try_clone(),
            None => Err(io::Error::other("the listener has stopped reading")),
        }
    }

    /// Starts what `stop_reading` waits for, so several listeners drain at once.
    pub(crate) fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// Ends the connections, answering the queries in flight for at most DRAIN_LIMIT first, and
    /// closes this listener's handles to the socket. Connection state lives in the receive loop, so
    /// nothing is left to serve afterwards.
    pub(crate) fn stop_reading(&mut self) {
        self.signal_stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.socket = None;
    }
}

impl Drop for QuicListener {
    fn drop(&mut self) {
        self.stop_reading();
    }
}

/// Serves on `socket`, already bound.
pub(crate) fn serve<S: QuicService>(
    service: S,
    socket: UdpSocket,
    tls: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    handler: Arc<NativeServer>,
    shutdown: Arc<AtomicBool>,
    memory_budget: Arc<QuicMemoryBudget>,
    reset_key: ResetKey,
) -> io::Result<QuicListener> {
    let kept = socket.try_clone()?;
    let bound = socket.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let listener_stop = stop.clone();
    let wait = RecvWait::new(TIMER_INTERVAL);
    wait.install(&socket)?;
    let workers = qworker::default_worker_count();
    let (done_notify, wake_source) = qworker::udp_completion_notifier(bound)?;
    let pool = WorkerPool::new(
        qworker::handler_resolver(handler.clone()),
        workers,
        workers * 64,
        Some(done_notify),
    )?;
    let thread = thread::Builder::new()
        .name(format!("{}-listener", S::NAME))
        .spawn(move || {
            Listener {
                service,
                socket,
                tls,
                pool,
                wake_source,
                drops: Box::new(move |source| handler.drops_source(source)),
                control: QuicRunControl::new(shutdown, listener_stop, memory_budget),
                table: ConnTable::new(),
                base_tp: TransportParams::server_defaults(),
                retry_key: RetryKey::generate(),
                reset_key,
                next_epoch: 0,
                clock: Instant::now(),
                last_timer: Instant::now(),
                last_sweep: Instant::now(),
                draining_until: None,
            }
            .run(wait)
        })?;
    Ok(QuicListener {
        addr: bound,
        stop,
        thread: Some(thread),
        socket: Some(kept),
    })
}

/// Must be unpredictable.
pub(crate) fn random_cid() -> ConnKey {
    let mut cid = [0u8; LOCAL_CID_LEN];
    onetdns_tls::sys::fill_random(&mut cid);
    cid
}

/// The datagram must meet the RFC minimum and the total and per-client limits must have room.
fn initial_connection_allowed(datagram_len: usize, total: usize, client_has_room: bool) -> bool {
    datagram_len >= MIN_INITIAL_DATAGRAM && total < MAX_CONNECTIONS && client_has_room
}

/// Taking packets from another address would let a spoofed migration aim this server's traffic
/// at someone else.
fn same_validated_path(existing: SocketAddr, incoming: SocketAddr) -> bool {
    existing == incoming
}

/// QUIC recovers from a lost datagram, so a failed send is only recorded.
fn send_datagram(
    socket: &UdpSocket,
    datagram: &[u8],
    peer: SocketAddr,
    name: &'static str,
    stage: &'static str,
) {
    if let Err(error) = socket.send_to(datagram, peer) {
        transport_observe::record_error(name, stage, Some(peer), error);
    }
}

struct Listener<S: QuicService> {
    service: S,
    socket: UdpSocket,
    tls: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    pool: WorkerPool,
    /// Source of the datagram a worker sends to wake the loop.
    wake_source: SocketAddr,
    /// Datagrams from these addresses are dropped without any reply.
    drops: Box<dyn Fn(IpAddr) -> bool + Send>,
    control: QuicRunControl,
    table: ConnTable<S>,
    /// Transport parameters every new connection starts from.
    base_tp: TransportParams,
    retry_key: RetryKey,
    reset_key: ResetKey,
    next_epoch: u64,
    /// Origin of the connection clock.
    clock: Instant,
    last_timer: Instant,
    last_sweep: Instant,
    /// Set when the listener stops: no connection is taken after that, and the open ones close by
    /// this time at the latest.
    draining_until: Option<Instant>,
}

impl<S: QuicService> Listener<S> {
    fn now_ms(&self) -> u64 {
        self.clock.elapsed().as_millis().min(u64::MAX as u128) as u64
    }

    fn run(mut self, wait: RecvWait) {
        let mut buf = [0u8; onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize];
        let mut done: Vec<QueryDone> = Vec::new();
        while !self.control.aborted() {
            let drain_starts = self.draining_until.is_none() && self.control.should_stop();
            if drain_starts {
                self.draining_until = Some(Instant::now() + DRAIN_LIMIT);
            }
            let maintenance =
                onetdns_core::isolation::catch_request(|| self.maintain(drain_starts, &mut done));
            let serving = maintenance.unwrap_or_else(|_| {
                self.table.clear();
                done.clear();
                self.draining_until.is_none()
            });
            if !serving
                || self
                    .draining_until
                    .is_some_and(|until| Instant::now() >= until)
            {
                break;
            }
            let (n, peer) = match wait.recv_from(&self.socket, &mut buf) {
                Ok(received) => received,
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(error) => {
                    transport_observe::record_error(S::NAME, "recv_datagram", None, error);
                    continue;
                }
            };
            let mut panic_key = None;
            let packet = onetdns_core::isolation::catch_request(|| {
                self.on_datagram(&buf[..n], peer, &mut panic_key)
            });
            if packet.is_err() {
                if let Some(key) = panic_key {
                    self.table.remove(key);
                }
            }
        }
        let now_ms = self.now_ms();
        // Workers must stop even if sending the closes panics; remaining connections go with this
        // function.
        let _ = onetdns_core::isolation::catch_request(|| {
            self.table.close_all(&self.socket, now_ms);
        });
        self.pool
            .shutdown_by(self.draining_until.unwrap_or_else(Instant::now));
    }

    /// Starts the drain, hands worker answers to their connections, runs due timeouts and sweeps
    /// idle connections. Returns whether to keep serving, which a draining listener does while a
    /// connection is still open.
    fn maintain(&mut self, drain_starts: bool, done: &mut Vec<QueryDone>) -> bool {
        if drain_starts {
            let now_ms = self.now_ms();
            self.table.go_away(&self.socket, now_ms);
        }
        // Draining once per datagram is what bounds `done` (transports.md).
        self.pool.drain_done(done);
        if !done.is_empty() {
            let now_ms = self.now_ms();
            self.table.apply_completions(&self.socket, done, now_ms);
        }
        if self.last_timer.elapsed() >= TIMER_INTERVAL {
            let now_ms = self.now_ms();
            self.table.drive_timeouts(&self.socket, now_ms);
            self.last_timer = Instant::now();
        }
        if self.last_sweep.elapsed() >= SWEEP_INTERVAL {
            self.table.evict_idle();
            self.last_sweep = Instant::now();
        }
        if self.draining_until.is_none() {
            return true;
        }
        let now_ms = self.now_ms();
        self.table.close_finished(&self.socket, now_ms)
    }

    /// `panic_key` is set to the connection being handled, so a panic drops only that one.
    fn on_datagram(&mut self, bytes: &[u8], peer: SocketAddr, panic_key: &mut Option<ConnKey>) {
        if qworker::is_completion_wake(peer, self.wake_source, bytes) {
            return;
        }
        let dcid = packet::destination_connection_id(bytes, LOCAL_CID_LEN);
        // No Retry and no ACK for a dropped address.
        if (self.drops)(peer.ip()) {
            self.forget_dropped(dcid, peer);
            return;
        }
        let Some(dcid) = dcid else {
            transport_observe::record_error(
                S::NAME,
                "packet_header",
                Some(peer),
                "missing destination connection id",
            );
            return;
        };
        let now = Instant::now();
        let known = ConnKey::try_from(dcid)
            .ok()
            .filter(|key| self.table.conns.contains_key(key));
        let key = match known {
            Some(key) => key,
            // A stopping listener takes no connection; the client resends its Initial to the next.
            None if self.draining_until.is_some() => return,
            None => match self.accept(bytes, peer, dcid, now) {
                Some(key) => key,
                None => return,
            },
        };
        *panic_key = Some(key);
        self.receive(key, bytes, peer, now);
    }

    /// Removes the connection a dropped address opened before the drop rule applied, which stops
    /// its retransmissions.
    fn forget_dropped(&mut self, dcid: Option<&[u8]>, peer: SocketAddr) {
        let Some(key) = dcid.and_then(|dcid| ConnKey::try_from(dcid).ok()) else {
            return;
        };
        if self
            .table
            .conns
            .get(&key)
            .is_some_and(|entry| same_validated_path(entry.peer, peer))
        {
            self.table.remove(key);
        }
    }

    /// Hands the datagram to connection `key` and dispatches the requests it completed.
    fn receive(&mut self, key: ConnKey, bytes: &[u8], peer: SocketAddr, now: Instant) {
        let now_ms = self.now_ms();
        let Some(entry) = self.table.conns.get_mut(&key) else {
            return;
        };
        if !same_validated_path(entry.peer, peer) {
            transport_observe::record_error(
                S::NAME,
                "connection_migration",
                Some(peer),
                "connection migration requires path validation",
            );
            return;
        }
        entry.last = now;
        let conn = match &mut entry.state {
            ConnState::Open(conn) => conn,
            // A closing connection only repeats its close; its packets are not decoded, so requests
            // in them are not dispatched.
            ConnState::Closing(period) => {
                if let Some(datagram) = period.answer(bytes.len()) {
                    send_datagram(
                        &self.socket,
                        &datagram,
                        entry.peer,
                        S::NAME,
                        "send_datagram",
                    );
                }
                return;
            }
        };
        conn.set_now(now_ms);
        let received = conn.recv_datagram(bytes);
        if let Some(diagnostic) = conn.take_diagnostic() {
            transport_observe::record_quic_diagnostic(S::NAME, Some(entry.peer), diagnostic);
        }
        match received {
            Err(error) => {
                transport_observe::record_error(
                    S::NAME,
                    "quic_connection",
                    Some(entry.peer),
                    error,
                );
            }
            // Closed: nothing can answer requests in this datagram.
            Ok(()) if conn.is_closed() => {}
            Ok(()) => {
                let mut intake = Intake {
                    key,
                    peer: entry.peer,
                    epoch: entry.epoch,
                    inflight: &mut entry.inflight,
                    pool: &self.pool,
                };
                self.service.dispatch(conn, &mut intake);
            }
        }
        if !entry.settle::<S>(&self.socket, "send_datagram") {
            self.table.retire(key);
        }
    }

    /// Answers a tokenless Initial with Retry to validate the address first, and creates state only
    /// for a valid token. Returns the new connection key.
    fn accept(
        &mut self,
        bytes: &[u8],
        peer: SocketAddr,
        dcid: &[u8],
        now: Instant,
    ) -> Option<ConnKey> {
        if !packet::is_initial_packet(bytes) {
            self.reset_unknown(bytes, peer, dcid);
            return None;
        }
        let client_has_room = self.table.clients.allows(peer.ip());
        if !initial_connection_allowed(bytes.len(), self.table.conns.len(), client_has_room) {
            transport_observe::record_error(
                S::NAME,
                "connection_limit",
                Some(peer),
                "initial datagram rejected by size or connection limit",
            );
            return None;
        }
        let header = parse_initial_header(bytes)?;
        if header.token.is_empty() {
            self.send_retry(&header, peer);
            return None;
        }
        let Some(original_dcid) = self.retry_key.validate(
            header.token,
            peer.ip(),
            header.dcid,
            onetdns_core::unix_now(),
        ) else {
            transport_observe::record_error(
                S::NAME,
                "retry_token",
                Some(peer),
                "invalid or expired retry token",
            );
            return None;
        };
        // The token named a Retry connection ID this listener issued, so the length fits.
        let key = ConnKey::try_from(header.dcid).ok()?;
        self.open(key, original_dcid, peer, now).then_some(key)
    }

    /// Records a packet for a connection this listener does not have. A short header packet comes
    /// from a client that still has the connection, for example one this server had before it
    /// restarted, so it gets a stateless reset.
    fn reset_unknown(&self, bytes: &[u8], peer: SocketAddr, dcid: &[u8]) {
        transport_observe::record_error(
            S::NAME,
            "unknown_connection",
            Some(peer),
            "non-initial packet for unknown connection",
        );
        let short_header = bytes.first().is_some_and(|first| first & 0x80 == 0);
        if let Some(reset) = short_header
            .then(|| self.reset_key.reset_for(dcid, bytes.len()))
            .flatten()
        {
            send_datagram(&self.socket, &reset, peer, S::NAME, "send_stateless_reset");
        }
    }

    /// Asks the client to prove its address before any state is kept for it.
    fn send_retry(&self, header: &InitialHeader<'_>, peer: SocketAddr) {
        let retry_cid = self.table.unique_cid();
        let token =
            self.retry_key
                .issue(peer.ip(), header.dcid, &retry_cid, onetdns_core::unix_now());
        let retry = build_retry(header.dcid, header.scid, &retry_cid, &token);
        send_datagram(&self.socket, &retry, peer, S::NAME, "send_retry");
    }

    /// Opens the connection a Retry token admitted. False when the memory budget is full.
    fn open(
        &mut self,
        key: ConnKey,
        original_dcid: Vec<u8>,
        peer: SocketAddr,
        now: Instant,
    ) -> bool {
        let Some(memory) = QuicMemoryLease::try_new(self.control.memory_budget().clone()) else {
            transport_observe::record_error(
                S::NAME,
                "memory_budget",
                Some(peer),
                format!(
                    "Total QUIC connection memory budget is full: {} / {} bytes",
                    self.control.memory_budget().used_bytes(),
                    self.control.memory_budget().limit_bytes()
                ),
            );
            return false;
        };
        let mut transport = self.base_tp.clone();
        transport.original_destination_connection_id = Some(original_dcid);
        transport.retry_source_connection_id = Some(key.to_vec());
        transport.stateless_reset_token = Some(self.reset_key.token(&key));
        let conn =
            Connection::new_server(self.tls.load().as_arc().clone(), key.to_vec(), transport);
        self.table.insert(
            key,
            ConnEntry {
                state: ConnState::Open(S::Conn::from_quic(conn)),
                peer,
                last: now,
                epoch: self.next_epoch,
                inflight: 0,
                memory,
            },
        );
        self.next_epoch = self.next_epoch.wrapping_add(1);
        true
    }
}

#[cfg(test)]
mod tests;
