//! DoQ (RFC 9250) and DoH3 (RFC 9114) to a server: a connection that gives each query a stream of
//! its own, driven by the datagrams its socket receives and by its timers. The reactor, the
//! blocking path and opportunistic encryption all ask over it. The blocking path is `exchange`,
//! which keeps one connection to each server per thread.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::{poll, udp, upstream, MutexExt};
use onetdns_proto::Message;
use onetdns_quic::params::TransportParams;
use onetdns_quic::{
    doq, h3, Connection, DoqClient, DoqResponse, H3Client, H3Error, H3Response, QuicError,
    MAX_RECV_UDP_PAYLOAD,
};
use onetdns_tls::{ClientConfig, TlsSession, TrustStore};

use crate::connect::{outgoing_bind, SourcedPool};
use crate::deadline::deadline_after;
use crate::reply::Reply;
use crate::trust::{tls_cache_scope, Clearance, TlsCacheScope};
use crate::{note_upstream_connect_failure, ForwardError, Lost};

/// Reads from a non-blocking socket per call, so a flood cannot hold the caller; poll reports the
/// socket again while more waits.
const READS_PER_PUMP: usize = 64;

thread_local! {
    static POOL: RefCell<SourcedPool<Key, QuicConn>> = RefCell::default();
}

/// Shared by the threads.
static SESSIONS: LazyLock<Mutex<HashMap<Key, TlsSession>>> = LazyLock::new(Mutex::default);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Protocol {
    Doq,
    Doh3,
}

impl Protocol {
    fn alpn(self) -> &'static [u8] {
        match self {
            Protocol::Doq => b"doq",
            Protocol::Doh3 => b"h3",
        }
    }

    /// The transport as logs name it.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Protocol::Doq => "doq",
            Protocol::Doh3 => "doh3",
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Protocol::Doq => "DoQ",
            Protocol::Doh3 => "DoH3",
        }
    }

    /// The unidirectional streams the protocol lets the server open.
    fn server_uni_streams(self) -> u64 {
        match self {
            Protocol::Doq => doq::PEER_UNI_STREAMS,
            Protocol::Doh3 => h3::PEER_UNI_STREAMS,
        }
    }
}

/// What kept connections and tickets are found by: where a connection goes and the policy it is
/// made under. A resumed connection presents no certificate, so a ticket from one made under
/// another policy would skip that policy's checks.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    pub(crate) addr: SocketAddr,
    pub(crate) name: String,
    pub(crate) protocol: Protocol,
    pub(crate) scope: TlsCacheScope,
}

/// A server as the blocking path asks it.
#[derive(Clone, Copy)]
pub(crate) struct Server<'a> {
    addr: SocketAddr,
    name: &'a str,
    /// Where DoH3 requests go; empty for DoQ.
    path: &'a str,
    protocol: Protocol,
}

impl<'a> Server<'a> {
    pub(crate) fn doq(addr: SocketAddr, name: &'a str) -> Self {
        Server {
            addr,
            name,
            path: "",
            protocol: Protocol::Doq,
        }
    }

    pub(crate) fn doh3(addr: SocketAddr, name: &'a str, path: &'a str) -> Self {
        Server {
            addr,
            name,
            path,
            protocol: Protocol::Doh3,
        }
    }
}

/// Asks `server` and waits for the answer. A connection that loses the query is not kept, and the
/// query is asked once more on a new one if [`Lost::asks_again`]. A query that fails alone, on an
/// error status for one, is not: 429 and 503 also ask clients not to retry at once.
pub(crate) fn exchange(
    server: Server<'_>,
    wire: &[u8],
    request: &Message,
    timeout: Duration,
    trust: &Arc<TrustStore>,
) -> Result<Message, ForwardError> {
    let deadline = deadline_after(timeout);
    let key = Key {
        addr: server.addr,
        name: server.name.to_string(),
        protocol: server.protocol,
        scope: tls_cache_scope(trust),
    };
    let mut kept = POOL.with_borrow_mut(|pool| {
        pool.retire_moved();
        pool.remove(&key)
    });
    kept.take_if(|conn| !conn.still_open(Instant::now()));
    let mut retried = false;
    loop {
        let reused = kept.is_some();
        let mut conn = match kept.take() {
            Some(conn) => conn,
            None => QuicConn::open(key.clone(), trust, Instant::now())?,
        };
        let lost = match conn.ask(server, wire, request, deadline) {
            Ok(answer) => {
                if conn.takes_queries() {
                    POOL.with_borrow_mut(|pool| pool.insert(key, conn));
                }
                return answer;
            }
            Err(lost) => lost,
        };
        let label = server.protocol.label();
        if !conn.is_up() {
            note_upstream_connect_failure(label, server.addr, server.name, &lost.error);
        }
        if retried || !lost.asks_again(reused) || Instant::now() >= deadline {
            return Err(lost.error);
        }
        retried = true;
        onetdns_core::debug!(event = "forward.conn_retry",
            transport = label,
            addr = %server.addr,
            reason = ?lost.error,
            "Could not reuse the existing connection; retrying on a new one"
        );
    }
}

/// Why this side closes a connection.
#[derive(Clone, Copy)]
enum Close {
    /// No query needs it any more.
    NoError,
    /// The server broke the protocol.
    Protocol,
    /// A query could not be queued on it.
    Internal,
}

enum Client {
    Doq(Box<DoqClient>),
    Doh3(Box<H3Client>),
}

impl Client {
    fn new(protocol: Protocol, cfg: ClientConfig) -> Result<Self, ForwardError> {
        let transport = TransportParams {
            initial_max_streams_uni: protocol.server_uni_streams(),
            ..TransportParams::client_defaults()
        };
        let conn = Connection::new_client(cfg, &random_cid(), &random_cid(), transport)
            .map_err(|error| ForwardError::Io(format!("Could not create QUIC client: {error}")))?;
        Ok(match protocol {
            Protocol::Doq => Client::Doq(Box::new(DoqClient::new(conn))),
            Protocol::Doh3 => Client::Doh3(Box::new(H3Client::new(conn))),
        })
    }

    fn protocol(&self) -> Protocol {
        match self {
            Client::Doq(_) => Protocol::Doq,
            Client::Doh3(_) => Protocol::Doh3,
        }
    }

    fn send(&mut self, query: &[u8], name: &str, path: &str) -> Result<u64, QuicError> {
        match self {
            Client::Doq(doq) => doq.send_query(query),
            Client::Doh3(h3) => h3.send_request(name, path, query),
        }
    }

    fn cancel(&mut self, stream: u64) {
        match self {
            Client::Doq(doq) => doq.cancel(stream),
            Client::Doh3(h3) => h3.cancel(stream),
        }
    }

    /// Whether the server asked for no new queries here, with an HTTP/3 GOAWAY.
    fn going_away(&self) -> bool {
        matches!(self, Client::Doh3(h3) if h3.is_going_away())
    }

    fn awaits_answer(&self) -> bool {
        match self {
            Client::Doq(doq) => doq.awaits_answer(),
            Client::Doh3(h3) => h3.awaits_answer(),
        }
    }

    /// Hands each reply that came since the last call to `each`.
    fn replies(&mut self, mut each: impl FnMut(u64, Reply)) {
        match self {
            Client::Doq(doq) => {
                while let Some((stream, response)) = doq.next_response() {
                    let reply = match response {
                        DoqResponse::Dns(message) => Reply::Dns { message, age: 0 },
                        DoqResponse::Unanswered => Reply::Reset,
                    };
                    each(stream, reply);
                }
            }
            Client::Doh3(h3) => {
                while let Some((stream, response)) = h3.next_response() {
                    let reply = match response {
                        H3Response::Dns { body, age } => Reply::Dns { message: body, age },
                        H3Response::NotDns(status) => Reply::Status(status),
                        H3Response::Unprocessed => Reply::Refused,
                        H3Response::Reset => Reply::Reset,
                        H3Response::NoRoom => Reply::NoRoom,
                    };
                    each(stream, reply);
                }
            }
        }
    }

    /// A connection already closed keeps its first reason.
    fn close(&mut self, why: Close) {
        match self {
            Client::Doq(doq) => {
                let (code, reason) = match why {
                    Close::NoError => (doq::NO_ERROR, ""),
                    Close::Protocol => (doq::PROTOCOL_ERROR, "Invalid DNS response"),
                    Close::Internal => (doq::INTERNAL_ERROR, "Could not send the DNS query"),
                };
                doq.conn_mut().close(code, reason);
            }
            Client::Doh3(h3) => h3.close(match why {
                Close::NoError => H3Error::NoError,
                Close::Protocol => H3Error::GeneralProtocol,
                Close::Internal => H3Error::Internal,
            }),
        }
    }

    fn recv_datagram(&mut self, datagram: &mut [u8]) -> Result<(), QuicError> {
        match self {
            Client::Doq(doq) => doq.conn_mut().recv_datagram(datagram),
            Client::Doh3(h3) => h3.recv_datagram(datagram),
        }
    }

    fn conn(&self) -> &Connection {
        match self {
            Client::Doq(doq) => doq.conn(),
            Client::Doh3(h3) => h3.conn(),
        }
    }

    fn conn_mut(&mut self) -> &mut Connection {
        match self {
            Client::Doq(doq) => doq.conn_mut(),
            Client::Doh3(h3) => h3.conn_mut(),
        }
    }
}

pub(crate) struct QuicConn {
    sock: upstream::Socket<UdpSocket>,
    /// Each datagram sent is built here.
    out: Vec<u8>,
    client: Client,
    /// The zero of the connection's clock.
    created: Instant,
    /// PINGs that checked on the server since it was last heard from, and when the latest was
    /// queued, on that clock. Read through `unanswered_pings`, which knows of what came since.
    pings: (u32, u64),
    /// None where whoever answers will do.
    identity: Option<Identity>,
}

/// Who the server must be.
struct Identity {
    key: Key,
    clearance: Clearance,
}

impl Drop for QuicConn {
    fn drop(&mut self) {
        self.end();
    }
}

impl QuicConn {
    /// To the server `key` names, whose certificate must verify under `trust` and pass the
    /// revocation check in force, if any. Resumes when there is a ticket.
    pub(crate) fn open(
        key: Key,
        trust: &Arc<TrustStore>,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let (addr, protocol) = (key.addr, key.protocol);
        let cfg = client_tls_config(&key, trust);
        let clearance = key.scope.clearance();
        let identity = Identity { key, clearance };
        let bind = outgoing_bind(addr);
        Self::start(bind, addr, protocol, cfg, Some(identity), now)
    }

    /// To whatever DoQ server answers at `addr`, under a `cfg` that verifies no certificate. Its
    /// tickets are left to `take_session`.
    pub(crate) fn open_unauthenticated(
        bind: SocketAddr,
        addr: SocketAddr,
        cfg: ClientConfig,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        Self::start(bind, addr, Protocol::Doq, cfg, None, now)
    }

    /// Ends the connection and starts another as `open_unauthenticated` does, in the place of its
    /// socket.
    pub(crate) fn reconnect(
        &mut self,
        bind: SocketAddr,
        addr: SocketAddr,
        cfg: ClientConfig,
        now: Instant,
    ) -> Result<(), ForwardError> {
        self.end();
        self.sock.reopen(bind)?;
        aim(&self.sock, addr)?;
        self.client = Client::new(Protocol::Doq, cfg)?;
        self.created = now;
        self.pings = (0, 0);
        Ok(())
    }

    fn start(
        bind: SocketAddr,
        addr: SocketAddr,
        protocol: Protocol,
        cfg: ClientConfig,
        identity: Option<Identity>,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let sock = upstream::udp(bind)?;
        aim(&sock, addr)?;
        Ok(QuicConn {
            sock,
            out: Vec::new(),
            client: Client::new(protocol, cfg)?,
            created: now,
            pings: (0, 0),
            identity,
        })
    }

    /// Tells the server the connection is going away; one closed before sends the close frame it
    /// queued then. Without the notice, the server holds the connection until its own idle
    /// deadline. Its socket closes too, so nothing waits out the closing period.
    fn end(&mut self) {
        self.client.close(Close::NoError);
        let _ = self.transmit(Instant::now());
    }

    pub(crate) fn socket(&self) -> &UdpSocket {
        &self.sock
    }

    pub(crate) fn handshaking(&self) -> bool {
        !self.client.conn().is_handshake_complete()
    }

    /// The end of the running revocation check. Until then the connection stands still, its socket
    /// unread: the next packet out would carry the queries.
    pub(crate) fn checking(&self) -> Option<&poll::Pipe> {
        self.identity.as_ref()?.clearance.checking()
    }

    /// Whether the server is verified and queries go out.
    pub(crate) fn is_up(&self) -> bool {
        let identity = self.identity.as_ref();
        !self.handshaking() && identity.is_none_or(|identity| identity.clearance.is_given())
    }

    pub(crate) fn takes_queries(&self) -> bool {
        !self.client.going_away() && !self.client.conn().is_closed()
    }

    pub(crate) fn rtt(&self) -> Duration {
        Duration::from_millis(self.client.conn().srtt_ms())
    }

    /// The ticket that came since the last call.
    pub(crate) fn take_session(&mut self) -> Option<TlsSession> {
        self.client.conn_mut().take_new_session()
    }

    fn clock(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.created).as_millis() as u64
    }

    /// Queues `query` on a new stream and returns the stream. `name` and `path` are where a DoH3
    /// request goes; DoQ takes neither. Unless the connection sends early data, the query waits for
    /// the handshake to verify the server. A connection that cannot queue it closes.
    pub(crate) fn send(
        &mut self,
        query: &[u8],
        name: &str,
        path: &str,
    ) -> Result<u64, ForwardError> {
        self.client.send(query, name, path).map_err(|error| {
            self.client.close(Close::Internal);
            let protocol = self.client.protocol().name();
            ForwardError::Io(format!("Could not send the {protocol} query: {error}"))
        })
    }

    /// Asks the server to stop on `stream`.
    pub(crate) fn cancel(&mut self, stream: u64) {
        self.client.cancel(stream);
    }

    /// Closes the connection over a protocol the server broke.
    pub(crate) fn reject(&mut self) {
        self.client.close(Close::Protocol);
    }

    /// Sends what the connection has queued, unless it waits on the revocation check.
    pub(crate) fn flush(&mut self, now: Instant) -> Result<(), ForwardError> {
        if self.checking().is_some() {
            return Ok(());
        }
        self.transmit(now)
    }

    /// A full send buffer drops the datagram, as the network might; loss recovery sends it again.
    fn transmit(&mut self, now: Instant) -> Result<(), ForwardError> {
        let clock = self.clock(now);
        let conn = self.client.conn_mut();
        conn.set_now(clock);
        while conn.next_datagram(&mut self.out) {
            match self.sock.send(&self.out) {
                Err(error) if error.kind() != ErrorKind::WouldBlock => return Err(error.into()),
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether the connection, unwatched since its last query, still takes one. What its socket
    /// held meanwhile is read before the clock moves on, or a late acknowledgment would count the
    /// time spent idle as a round trip.
    pub(crate) fn still_open(&mut self, now: Instant) -> bool {
        self.read_datagrams().is_ok() && self.drive(now, |_, _| {}).is_ok() && self.takes_queries()
    }

    /// Gives back the buffer datagrams are built in.
    pub(crate) fn rest(&mut self) {
        self.out = Vec::new();
    }

    /// Reads what arrived, runs the timers that are due, checks on the server while a query waits,
    /// and sends what is queued. Hands each reply to `arrived`.
    pub(crate) fn drive(
        &mut self,
        now: Instant,
        arrived: impl FnMut(u64, Reply),
    ) -> Result<(), ForwardError> {
        if self.checking().is_some() && !self.cleared()? {
            return Ok(());
        }
        let read = self.take_datagrams(self.clock(now));
        // A connection that failed needs no check.
        if !self.handshaking() && !self.is_up() && (read.is_err() || !self.cleared()?) {
            return read;
        }
        self.client.replies(arrived);
        read?;
        if let Some(error) = self.down(self.clock(now)) {
            return Err(error);
        }
        self.flush(now)?;
        self.keep_ticket();
        Ok(())
    }

    /// Reads what arrived and runs the timers that are due.
    fn take_datagrams(&mut self, clock: u64) -> Result<(), ForwardError> {
        self.client.conn_mut().set_now(clock);
        self.read_datagrams()?;
        let conn = self.client.conn_mut();
        if conn.next_timeout_ms().is_some_and(|due| clock >= due) {
            conn.on_timeout(clock);
        }
        Ok(())
    }

    /// Takes in what the socket holds, as arriving when the connection's clock was last set.
    fn read_datagrams(&mut self) -> Result<(), ForwardError> {
        let mut buf = [0u8; MAX_RECV_UDP_PAYLOAD as usize];
        for _ in 0..READS_PER_PUMP {
            let len = match self.sock.recv(&mut buf) {
                Ok(len) => len,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error)
                    if error.kind() == ErrorKind::Interrupted || udp::dropped_whole(&error) =>
                {
                    continue
                }
                Err(error) => return Err(error.into()),
            };
            self.client
                .recv_datagram(&mut buf[..len])
                .map_err(|error| {
                    ForwardError::Io(format!("Could not process QUIC datagram: {error}"))
                })?;
        }
        Ok(())
    }

    /// Whether the server, its handshake over, passed the revocation check, if there is one.
    fn cleared(&mut self) -> Result<bool, ForwardError> {
        let Some(Identity { key, clearance }) = &mut self.identity else {
            return Ok(true);
        };
        let conn = self.client.conn_mut();
        clearance
            .settle(conn.is_resumed(), conn.verified_chain(), &key.name)
            .inspect_err(|_| conn.reject_peer_certificate("Certificate revocation check failed"))
    }

    /// Why the connection can carry no more queries, if it cannot: closed, or its server gone while
    /// a query waits.
    fn down(&mut self, clock: u64) -> Option<ForwardError> {
        let name = self.client.protocol().name();
        let why = match self.client.conn().close_detail() {
            Some(detail) if !self.handshaking() => format!("{name} connection closed: {detail}"),
            Some(detail) => format!("QUIC handshake failed: {detail}"),
            None if self.server_gone(clock) => format!("No response on the {name} connection"),
            None => return None,
        };
        Some(ForwardError::Io(why))
    }

    /// While a query waits, tells a server slow to answer from one that is gone. A server silent
    /// for a PTO is sent a PING, which it must acknowledge, and another after the next; after a
    /// third it is gone. RFC 9000 lets no idle timeout be shorter, so that several probes can be
    /// lost first. Each PTO counts from the PING before, so a server gets both chances however late
    /// this side wakes.
    fn server_gone(&mut self, clock: u64) -> bool {
        if self.check_due().is_none_or(|due| clock < due) {
            return false;
        }
        let unanswered = self.unanswered_pings();
        if unanswered == 2 {
            return true;
        }
        self.client.conn_mut().ping();
        self.pings = (unanswered + 1, clock);
        false
    }

    /// When `server_gone` next has something to do, on the connection's clock.
    fn check_due(&self) -> Option<u64> {
        if !(self.is_up() && self.client.awaits_answer()) {
            return None;
        }
        let conn = self.client.conn();
        let (_, pinged) = self.pings;
        let from = conn.last_activity_ms().max(pinged);
        Some(from.saturating_add(conn.base_pto_ms()))
    }

    fn unanswered_pings(&self) -> u32 {
        let (count, pinged) = self.pings;
        let conn = self.client.conn();
        // Nothing in flight means an acknowledgment came in the very millisecond a PING went out.
        if conn.last_activity_ms() > pinged || conn.bytes_in_flight() == 0 {
            0
        } else {
            count
        }
    }

    fn keep_ticket(&mut self) {
        let Some(identity) = &self.identity else {
            return;
        };
        if let Some(session) = self.client.conn_mut().take_new_session() {
            let now_ms = onetdns_core::unix_now_ms();
            let mut sessions = SESSIONS.lock_recover();
            cache_session(&mut sessions, identity.key.clone(), session, now_ms);
        }
    }

    /// When the connection has something to do though no datagram arrives: its timers, which close
    /// an idle one at its idle deadline, and the check on the server while a query waits.
    pub(crate) fn wake_by(&self) -> Option<Instant> {
        if self.checking().is_some() {
            return None;
        }
        let timer = self.client.conn().next_timeout_ms();
        let due = timer.into_iter().chain(self.check_due()).min()?;
        self.created.checked_add(Duration::from_millis(due))
    }

    /// Waits until the connection has something to do, or until `until`.
    pub(crate) fn wait(&self, until: Instant) -> Result<(), ForwardError> {
        let by = self.wake_by().map_or(until, |at| at.min(until));
        let left = by.saturating_duration_since(Instant::now());
        match self.checking() {
            Some(check) => poll::readable(check, left)?,
            None => poll::readable(self.socket(), left)?,
        };
        Ok(())
    }

    /// Drives the connection. Some once the query on `stream` is over: an outer Err means the
    /// connection lost it, an inner one that it alone failed.
    pub(crate) fn poll_answer(
        &mut self,
        stream: u64,
        request: &Message,
        now: Instant,
    ) -> Option<Result<Result<Message, ForwardError>, Lost>> {
        let mut came = None;
        let driven = self.drive(now, |on, reply| {
            if on == stream {
                came = Some(reply);
            }
        });
        let Some(reply) = came else {
            return driven.err().map(|error| Err(error.into()));
        };
        let answer = reply.read(request, Some(0), self.client.protocol().name());
        if matches!(answer, Ok(Err(ForwardError::BadResponse))) {
            self.reject();
        }
        Some(answer)
    }

    /// Asks `request`, encoded in `wire`, and waits for its answer. The results are those of
    /// `poll_answer`.
    fn ask(
        &mut self,
        server: Server<'_>,
        wire: &[u8],
        request: &Message,
        deadline: Instant,
    ) -> Result<Result<Message, ForwardError>, Lost> {
        let stream = self.send(wire, server.name, server.path)?;
        self.flush(Instant::now())?;
        loop {
            self.wait(deadline)?;
            let now = Instant::now();
            if let Some(answer) = self.poll_answer(stream, request, now) {
                return answer;
            }
            if now >= deadline {
                return Err(ForwardError::Timeout.into());
            }
        }
    }
}

fn aim(sock: &UdpSocket, addr: SocketAddr) -> std::io::Result<()> {
    sock.connect(addr)?;
    sock.set_nonblocking(true)
}

/// Resumes when a session ticket exists, only with PSK-DHE, so forward secrecy holds.
///
/// 0-RTT stays off. With it on, DoQ and DoH3 queries would go out as early data without forward
/// secrecy: an on-path attacker could record and replay them, and a ticket key leaked later would
/// reveal which names were asked. DoH3 uses POST, the form RFC 8470 warns about. Opportunistic
/// encryption sends early data over DoQ under its own config; for configured upstreams this value
/// is what keeps it off.
fn client_tls_config(key: &Key, trust: &Arc<TrustStore>) -> ClientConfig {
    ClientConfig {
        server_name: key.name.clone(),
        verify_name: true,
        roots: Some(trust.clone()),
        alpn: vec![key.protocol.alpn().to_vec()],
        session: cached_session(key),
        enable_early_data: false,
        key_exchange: key.scope.key_exchange(),
        ..Default::default()
    }
}

fn cached_session(key: &Key) -> Option<TlsSession> {
    let now_ms = onetdns_core::unix_now_ms();
    let sessions = SESSIONS.lock_recover();
    let session = sessions.get(key)?;
    session.is_fresh(now_ms).then(|| session.clone())
}

/// Drops expired tickets, so those of upstreams a reload removed do not stay.
fn cache_session(
    sessions: &mut HashMap<Key, TlsSession>,
    key: Key,
    session: TlsSession,
    now_ms: u64,
) {
    sessions.retain(|_, cached| cached.is_fresh(now_ms));
    sessions.insert(key, session);
}

/// A predictable connection ID lets an off-path attacker impersonate the connection.
pub(crate) fn random_cid() -> [u8; 8] {
    let mut cid = [0u8; 8];
    onetdns_tls::sys::fill_random(&mut cid);
    cid
}

#[cfg(test)]
#[path = "../tests/unit/quic.rs"]
mod tests;
