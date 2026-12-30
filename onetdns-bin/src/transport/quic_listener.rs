//! The connection table and receive loop shared by the DoQ and DoH3 listeners. Admission,
//! Retry, path checks, timers, idle eviction, the memory budget and worker completions are
//! common; a `QuicService` decides how requests are dispatched and answers sent.

mod table;

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use onetdns_core::memory::Budget;
use onetdns_core::tcp::DRAIN_LIMIT;
use onetdns_core::udp::RecvWait;
use onetdns_core::workers::Flow;
use onetdns_quic::params::TransportParams;
use onetdns_quic::reset::ResetKey;
use onetdns_quic::retry::{parse_initial_header, InitialHeader, RetryKey};
use onetdns_quic::{packet, ClosePeriod, Connection, H3Connection, QuicDiagnostic, QuicError};
use onetdns_tls::ServerConfig;

use super::observe;
use super::quic_memory::{QueryCharge, QuicMemoryLease, QuicRunControl};
use super::qworker::{self, QueryDone, QueryJob, WorkerPool};
use crate::native::NativeServer;
use table::{ConnEntry, ConnState, ConnTable, Largest};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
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
    /// See [`Connection::recv_datagram`]. `room` is what the connection may grow by, which only
    /// DoH3 needs: header compression lets a request take more room than its bytes. After an error
    /// the connection is unusable.
    fn recv_datagram(&mut self, datagram: &mut [u8], room: usize) -> Result<(), QuicError>;
    /// See [`Connection::next_datagram`].
    fn next_datagram(&mut self, out: &mut Vec<u8>) -> bool;
    fn is_closed(&self) -> bool;
    /// See [`Connection::is_delivered`].
    fn is_delivered(&self) -> bool;
    /// See [`Connection::take_close_period`].
    fn take_close_period(&mut self) -> Option<ClosePeriod>;
    /// What the connection holds against the global memory budget.
    fn retained_payload_bytes(&self) -> usize;
    /// What a stream the peer opens makes the connection keep at the least.
    const PEER_STREAM_BYTES: usize;
    /// Stream data for one request with the largest DNS message; for DoH3 the message alone, since
    /// its headers have no bound.
    const REQUEST_BYTES: usize;
    /// The unidirectional streams the peer may have open.
    const PEER_UNI_STREAMS: u64;
    /// See [`Connection::allow_peer_streams`].
    fn allow_peer_streams(&mut self, open: u64);
    /// See [`Connection::allow_peer_data`].
    fn allow_peer_data(&mut self, window: u64);
    /// See [`Connection::untaken_stream_bytes`].
    fn untaken_stream_bytes(&self) -> u64;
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
    fn recv_datagram(&mut self, datagram: &mut [u8], _room: usize) -> Result<(), QuicError> {
        Connection::recv_datagram(self, datagram)
    }
    fn next_datagram(&mut self, out: &mut Vec<u8>) -> bool {
        Connection::next_datagram(self, out)
    }
    fn is_closed(&self) -> bool {
        Connection::is_closed(self)
    }
    fn is_delivered(&self) -> bool {
        Connection::is_delivered(self)
    }
    fn take_close_period(&mut self) -> Option<ClosePeriod> {
        Connection::take_close_period(self)
    }
    fn retained_payload_bytes(&self) -> usize {
        Connection::retained_payload_bytes(self)
    }
    const PEER_STREAM_BYTES: usize = Connection::PEER_STREAM_BYTES;
    const REQUEST_BYTES: usize = onetdns_quic::doq::MAX_STREAM_BYTES;
    const PEER_UNI_STREAMS: u64 = onetdns_quic::doq::PEER_UNI_STREAMS;
    fn allow_peer_streams(&mut self, open: u64) {
        Connection::allow_peer_streams(self, open);
    }
    fn allow_peer_data(&mut self, window: u64) {
        Connection::allow_peer_data(self, window);
    }
    fn untaken_stream_bytes(&self) -> u64 {
        Connection::untaken_stream_bytes(self)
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
    fn recv_datagram(&mut self, datagram: &mut [u8], room: usize) -> Result<(), QuicError> {
        H3Connection::recv_datagram(self, datagram, room)
    }
    fn next_datagram(&mut self, out: &mut Vec<u8>) -> bool {
        H3Connection::next_datagram(self, out)
    }
    fn is_closed(&self) -> bool {
        H3Connection::is_closed(self)
    }
    fn is_delivered(&self) -> bool {
        H3Connection::is_delivered(self)
    }
    fn take_close_period(&mut self) -> Option<ClosePeriod> {
        H3Connection::take_close_period(self)
    }
    fn retained_payload_bytes(&self) -> usize {
        H3Connection::retained_payload_bytes(self)
    }
    const PEER_STREAM_BYTES: usize = H3Connection::PEER_STREAM_BYTES;
    const REQUEST_BYTES: usize = onetdns_http2::server::MAX_DNS_MESSAGE;
    const PEER_UNI_STREAMS: u64 = onetdns_quic::h3::PEER_UNI_STREAMS;
    fn allow_peer_streams(&mut self, open: u64) {
        self.conn_mut().allow_peer_streams(open);
    }
    fn allow_peer_data(&mut self, window: u64) {
        H3Connection::allow_peer_data(self, window);
    }
    fn untaken_stream_bytes(&self) -> u64 {
        H3Connection::untaken_stream_bytes(self)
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
    /// The memory budget ran out.
    ExcessiveLoad,
}

/// What differs between DoQ and DoH3 listeners. Workers read queries and frame answers by the
/// service's [`qworker::Codec`].
pub(crate) trait QuicService: qworker::Codec + Send + Sized + 'static {
    type Conn: ServerConn;
    const NAME: &'static str;
    /// Checks requests `recv_datagram` completed and hands them to workers or answers at once.
    /// Called on open connections only; a connection that becomes unusable is closed here, and the
    /// listener keeps it until its closing period ends.
    fn dispatch(&self, conn: &mut Self::Conn, intake: &mut Intake<'_, Self>);
    /// Sends what a worker framed. Called on open connections only.
    fn send_answer(conn: &mut Self::Conn, stream_id: u64, answer: Vec<u8>)
        -> Result<(), QuicError>;
    /// Refuses a query that broke the transport's rules, telling the peer `reason`. Called on open
    /// connections only.
    fn refuse(conn: &mut Self::Conn, stream_id: u64, reason: &'static str)
        -> Result<(), QuicError>;
    /// Ends a request that gets no answer, which frees its stream for the peer's next query.
    /// Called on open connections only.
    fn cancel(conn: &mut Self::Conn, stream_id: u64) -> Result<(), QuicError>;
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
/// other answers on it.
pub(crate) fn connection_survives<S: QuicService>(
    conn: &mut S::Conn,
    peer: SocketAddr,
    sent: Result<(), QuicError>,
) -> bool {
    let error = match sent {
        Ok(()) | Err(QuicError::StreamClosed) => return true,
        Err(error) => error,
    };
    observe::record_error(S::NAME, "send_response", Some(peer), &error);
    S::abandon(conn, Abandon::Internal);
    false
}

/// Hands requests from one connection to workers, tagged with the connection key and epoch so a
/// late answer for a finished connection can be dropped.
pub(crate) struct Intake<'a, S: QuicService> {
    key: ConnKey,
    /// The validated peer address.
    peer: SocketAddr,
    epoch: u64,
    inflight: &'a mut usize,
    flow: &'a mut Flow,
    lease: &'a Arc<QuicMemoryLease>,
    largest: &'a mut Largest,
    pool: &'a WorkerPool<S>,
}

impl<S: QuicService> Intake<'_, S> {
    pub(crate) fn key(&self) -> ConnKey {
        self.key
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Charges nothing until [`Intake::submit`] sizes it.
    pub(crate) fn charge(&self) -> QueryCharge {
        QueryCharge::new(self.lease.clone())
    }

    /// False when the connection would hold more than its share of a full budget; it is then
    /// closed and the query dropped. Streams are allowed by the room their queries and answers take
    /// at the largest the connection has had ([`ConnEntry::settle`]), so this happens when a query
    /// or an answer is larger than any before it, or when the budget filled after the streams were
    /// allowed. The query has left the connection, so the connection is charged what it holds
    /// without it first.
    pub(crate) fn submit(&mut self, conn: &mut S::Conn, mut job: QueryJob) -> bool {
        if !self.lease.refresh(ConnEntry::<S::Conn>::holds(conn)) || !job.charge.set(job.held()) {
            observe::record_error(
                S::NAME,
                "memory_budget",
                Some(self.peer),
                "QUIC connection holds more than its share of the full memory budget",
            );
            S::abandon(conn, Abandon::ExcessiveLoad);
            return false;
        }
        self.largest.query = self.largest.query.max(job.query.capacity());
        *self.inflight += 1;
        self.pool.submit(job, self.flow);
        true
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

    /// Lets the listener go once its connections end: the socket stays with them until then. QUIC
    /// carries no admin request, so none of them waits on this.
    pub(crate) fn retire(mut self) {
        self.stop_reading();
    }
}

impl Drop for QuicListener {
    fn drop(&mut self) {
        self.stop_reading();
    }
}

/// What the process gives each of its QUIC listeners alike.
pub(crate) struct QuicCommon {
    /// One budget for all of them, so their count does not multiply it.
    pub(crate) memory: Arc<Budget>,
    pub(crate) reset_key: ResetKey,
    /// Workers in each listener's pool.
    pub(crate) workers: usize,
}

/// Serves on `socket`, already bound.
pub(crate) fn serve<S: QuicService>(
    service: S,
    socket: UdpSocket,
    tls: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    handler: Arc<NativeServer>,
    shutdown: Arc<AtomicBool>,
    common: QuicCommon,
) -> io::Result<QuicListener> {
    let kept = socket.try_clone()?;
    let bound = socket.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let listener_stop = stop.clone();
    let wait = RecvWait::new(TIMER_INTERVAL);
    wait.install(&socket)?;
    let (done_notify, wake_source) = qworker::udp_completion_notifier(bound)?;
    let pool = WorkerPool::new(handler.clone(), common.workers, Some(done_notify))?;
    let thread = thread::Builder::new()
        .name(format!("{}-listener", S::NAME))
        .spawn(move || {
            Listener {
                service,
                socket: Socket::new(socket),
                tls,
                pool,
                wake_source,
                drops: Box::new(move |source| handler.drops_source(source)),
                control: QuicRunControl::new(shutdown, listener_stop, common.memory),
                table: ConnTable::new(),
                base_tp: TransportParams::server_defaults(),
                retry_key: RetryKey::generate(),
                reset_key: common.reset_key,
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
        observe::record_error(name, stage, Some(peer), error);
    }
}

/// The listening socket, with the one buffer every connection's datagrams are built in.
pub(super) struct Socket {
    pub(super) udp: UdpSocket,
    datagram: Vec<u8>,
}

impl Socket {
    fn new(udp: UdpSocket) -> Self {
        Self {
            udp,
            datagram: Vec::new(),
        }
    }

    /// Sends everything `conn` has to send to `peer`.
    pub(super) fn flush<C: ServerConn>(
        &mut self,
        conn: &mut C,
        peer: SocketAddr,
        name: &'static str,
        stage: &'static str,
    ) {
        while conn.next_datagram(&mut self.datagram) {
            send_datagram(&self.udp, &self.datagram, peer, name, stage);
        }
    }
}

struct Listener<S: QuicService> {
    service: S,
    socket: Socket,
    tls: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    pool: WorkerPool<S>,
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
        let mut done = VecDeque::new();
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
            let (n, peer) = match wait.recv_from(&self.socket.udp, &mut buf) {
                Ok(received) => received,
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        || onetdns_core::udp::dropped_whole(e) =>
                {
                    continue;
                }
                Err(error) => {
                    observe::record_error(S::NAME, "recv_datagram", None, error);
                    continue;
                }
            };
            let mut panic_key = None;
            let packet = onetdns_core::isolation::catch_request(|| {
                self.on_datagram(&mut buf[..n], peer, &mut panic_key)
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
            self.table.close_all(&mut self.socket, now_ms);
        });
        self.pool
            .shutdown_by(self.draining_until.unwrap_or_else(Instant::now));
    }

    /// Starts the drain, hands worker answers to their connections, runs due timeouts and sweeps
    /// idle connections. Returns whether to keep serving, which a draining listener does while a
    /// connection is still open.
    fn maintain(&mut self, drain_starts: bool, done: &mut VecDeque<QueryDone>) -> bool {
        if drain_starts {
            let now_ms = self.now_ms();
            self.table.go_away(&mut self.socket, now_ms);
        }
        // Draining once per datagram is what bounds `done` (transports.md).
        self.pool.drain_done(done);
        if !done.is_empty() {
            let now_ms = self.now_ms();
            self.table.apply_completions(&mut self.socket, done, now_ms);
        }
        if self.last_timer.elapsed() >= TIMER_INTERVAL {
            let now_ms = self.now_ms();
            self.table.drive_timeouts(&mut self.socket, now_ms);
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
        self.table.close_finished(&mut self.socket, now_ms)
    }

    /// `panic_key` is set to the connection being handled, so a panic drops only that one. The
    /// connection opens its packets in `bytes`.
    fn on_datagram(&mut self, bytes: &mut [u8], peer: SocketAddr, panic_key: &mut Option<ConnKey>) {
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
            observe::record_error(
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
    fn receive(&mut self, key: ConnKey, bytes: &mut [u8], peer: SocketAddr, now: Instant) {
        let now_ms = self.now_ms();
        let Some(entry) = self.table.conns.get_mut(&key) else {
            return;
        };
        if !same_validated_path(entry.peer, peer) {
            observe::record_error(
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
                        &self.socket.udp,
                        datagram,
                        entry.peer,
                        S::NAME,
                        "send_datagram",
                    );
                }
                return;
            }
        };
        conn.set_now(now_ms);
        let room = entry.memory.room_with(ConnEntry::<S::Conn>::holds(conn));
        let received = conn.recv_datagram(bytes, room);
        if let Some(diagnostic) = conn.take_diagnostic() {
            observe::record_quic_diagnostic(S::NAME, Some(entry.peer), diagnostic);
        }
        match received {
            Err(error) => {
                observe::record_error(S::NAME, "quic_connection", Some(entry.peer), error);
            }
            // Closed: nothing can answer requests in this datagram.
            Ok(()) if conn.is_closed() => {}
            Ok(()) => {
                let mut intake = Intake {
                    key,
                    peer: entry.peer,
                    epoch: entry.epoch,
                    inflight: &mut entry.inflight,
                    flow: &mut entry.flow,
                    lease: &entry.memory,
                    largest: &mut entry.largest,
                    pool: &self.pool,
                };
                self.service.dispatch(conn, &mut intake);
            }
        }
        if !entry.settle::<S>(&mut self.socket, "send_datagram") {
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
        if bytes.len() < onetdns_quic::MIN_INITIAL_DATAGRAM {
            observe::record_error(
                S::NAME,
                "initial_size",
                Some(peer),
                "initial datagram below the RFC 9000 minimum",
            );
            return None;
        }
        let header = parse_initial_header(bytes)?;
        if header.token.is_empty() {
            self.send_retry(&header, peer);
            return None;
        }
        // A token lasts as long as a connection that hears nothing is kept.
        let oldest = self
            .now_ms()
            .saturating_sub(IDLE_TIMEOUT.as_millis() as u64);
        let Some(original_dcid) =
            self.retry_key
                .validate(header.token, peer.ip(), header.dcid, oldest)
        else {
            observe::record_error(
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
    fn reset_unknown(&mut self, bytes: &[u8], peer: SocketAddr, dcid: &[u8]) {
        observe::record_error(
            S::NAME,
            "unknown_connection",
            Some(peer),
            "non-initial packet for unknown connection",
        );
        let short_header = bytes.first().is_some_and(|first| first & 0x80 == 0);
        let reset = &mut self.socket.datagram;
        if short_header && self.reset_key.reset_for(dcid, bytes.len(), reset) {
            send_datagram(
                &self.socket.udp,
                reset,
                peer,
                S::NAME,
                "send_stateless_reset",
            );
        }
    }

    /// Asks the client to prove its address before any state is kept for it.
    fn send_retry(&mut self, header: &InitialHeader<'_>, peer: SocketAddr) {
        let retry_cid = self.table.unique_cid();
        let now = self.now_ms();
        let retry = &mut self.socket.datagram;
        self.retry_key
            .write_retry(retry, header, peer.ip(), &retry_cid, now);
        send_datagram(&self.socket.udp, retry, peer, S::NAME, "send_retry");
    }

    /// Opens the connection a Retry token admitted, with as many streams and as much data as its
    /// lease has room for, and at least one stream: until the connection has had a query, a stream
    /// is sized for the largest DNS messages. False when the memory budget cannot hold it with what
    /// a stream holds besides its query and answer.
    fn open(
        &mut self,
        key: ConnKey,
        original_dcid: Vec<u8>,
        peer: SocketAddr,
        now: Instant,
    ) -> bool {
        let Some(memory) = QuicMemoryLease::try_new(
            self.control.memory_budget().clone(),
            ConnEntry::<S::Conn>::OPENING,
        )
        .filter(|lease| lease.room() >= ConnEntry::<S::Conn>::STREAM) else {
            observe::record_error(
                S::NAME,
                "memory_budget",
                Some(peer),
                format!(
                    "Total QUIC connection memory budget is full: {} / {} bytes",
                    self.control.memory_budget().used(),
                    self.control.memory_budget().limit()
                ),
            );
            return false;
        };
        let mut transport = self.base_tp.clone();
        let open = ConnEntry::<S::Conn>::streams_room(memory.room(), Largest::default()).max(1);
        transport.initial_max_streams_bidi = open;
        transport.initial_max_streams_uni = S::Conn::PEER_UNI_STREAMS;
        transport.initial_max_data = ConnEntry::<S::Conn>::data_room(open, Largest::default(), 0);
        transport.original_destination_connection_id = Some(original_dcid);
        transport.retry_source_connection_id = Some(key.to_vec());
        transport.stateless_reset_token = Some(self.reset_key.token(&key));
        let conn =
            Connection::new_server(self.tls.load().as_arc().clone(), key.to_vec(), transport);
        self.table.insert(
            key,
            ConnEntry {
                state: ConnState::Open(Box::new(S::Conn::from_quic(conn))),
                peer,
                last: now,
                epoch: self.next_epoch,
                inflight: 0,
                flow: Flow::default(),
                memory,
                largest: Largest::default(),
            },
        );
        self.next_epoch = self.next_epoch.wrapping_add(1);
        true
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/quic_listener/mod.rs"]
mod tests;
