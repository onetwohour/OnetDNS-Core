//! What DoQ and DoH3 share: QUIC connections, from the Retry that proves a client's address to the
//! closing period, and the streams that carry queries and their answers.

use std::fmt::Display;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::admission::CONNECTION_BYTES;
use onetdns_core::token::TokenIdentity;
use onetdns_core::SnapshotCell;
use onetdns_http2::server::MAX_DNS_MESSAGE;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_quic::params::TransportParams;
use onetdns_quic::reset::{ResetKey, TOKEN_LEN};
use onetdns_quic::retry::{parse_initial_header, RetryKey};
use onetdns_quic::{doq, h3, packet, ClosePeriod, Connection, H3Connection, QuicError};
use onetdns_runtime::stream::{
    Asked, DatagramService, DatagramSession, Ending, Greeting, Next, Queries, Route, QUERY_BYTES,
};
use onetdns_runtime::{observe, RequestCtx, Transport};
use onetdns_tls::ServerConfig;

use super::doh::auth_identity;
use crate::native::NativeServer;

/// How long a connection that hears nothing is kept.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Length of the connection IDs this server issues; short header packets do not carry it.
const CID_LEN: usize = size_of::<Route>();

/// DoQ uses the QUIC connection as is; DoH3 adds HTTP/3 on top.
pub(super) trait ServerConn: 'static {
    /// What a stream the client opens makes the connection keep at the least.
    const STREAM_BYTES: usize;
    /// Stream data for one request with the largest DNS message; for DoH3 the message alone, since
    /// its headers have no bound.
    const REQUEST_BYTES: usize;
    /// The unidirectional streams the client may have open.
    const UNI_STREAMS: u64;

    fn from_quic(quic: Connection) -> Self;
    fn quic(&self) -> &Connection;
    fn quic_mut(&mut self) -> &mut Connection;

    /// See [`Connection::recv_datagram`]. `room` is what the connection may grow by, which only
    /// DoH3 needs: header compression lets a request take more room than its bytes.
    fn recv_datagram(&mut self, datagram: &mut [u8], room: usize) -> Result<(), QuicError>;
    fn retained_payload_bytes(&self) -> usize;
    fn untaken_stream_bytes(&self) -> u64;
    fn allow_peer_data(&mut self, window: u64);
}

impl ServerConn for Connection {
    const STREAM_BYTES: usize = Connection::PEER_STREAM_BYTES;
    const REQUEST_BYTES: usize = doq::MAX_STREAM_BYTES;
    const UNI_STREAMS: u64 = doq::PEER_UNI_STREAMS;

    fn from_quic(quic: Connection) -> Self {
        quic
    }

    fn quic(&self) -> &Connection {
        self
    }

    fn quic_mut(&mut self) -> &mut Connection {
        self
    }

    fn recv_datagram(&mut self, datagram: &mut [u8], _room: usize) -> Result<(), QuicError> {
        Connection::recv_datagram(self, datagram)
    }

    fn retained_payload_bytes(&self) -> usize {
        Connection::retained_payload_bytes(self)
    }

    fn untaken_stream_bytes(&self) -> u64 {
        Connection::untaken_stream_bytes(self)
    }

    fn allow_peer_data(&mut self, window: u64) {
        Connection::allow_peer_data(self, window);
    }
}

impl ServerConn for H3Connection {
    const STREAM_BYTES: usize = H3Connection::PEER_STREAM_BYTES;
    const REQUEST_BYTES: usize = MAX_DNS_MESSAGE;
    const UNI_STREAMS: u64 = h3::PEER_UNI_STREAMS;

    fn from_quic(quic: Connection) -> Self {
        H3Connection::new(quic)
    }

    fn quic(&self) -> &Connection {
        self.conn()
    }

    fn quic_mut(&mut self) -> &mut Connection {
        self.conn_mut()
    }

    fn recv_datagram(&mut self, datagram: &mut [u8], room: usize) -> Result<(), QuicError> {
        H3Connection::recv_datagram(self, datagram, room)
    }

    fn retained_payload_bytes(&self) -> usize {
        H3Connection::retained_payload_bytes(self)
    }

    fn untaken_stream_bytes(&self) -> u64 {
        H3Connection::untaken_stream_bytes(self)
    }

    fn allow_peer_data(&mut self, window: u64) {
        H3Connection::allow_peer_data(self, window);
    }
}

/// How a transport carries queries and their answers on the streams of a connection.
pub(super) trait Protocol: Send + Sync + 'static {
    type Conn: ServerConn;

    const TRANSPORT: Transport;

    /// The error that ends the stream of a query left without an answer.
    const UNANSWERED: u64;

    /// The next query that has come in whole. One that breaks the transport's rules is refused
    /// here, which may close the connection.
    fn next_query(&self, conn: &mut Self::Conn, client: SocketAddr) -> Option<Query>;

    /// What a query's stream carries back when `wire` answers it.
    fn frame(wire: &[u8]) -> Vec<u8>;

    /// The error code and reason that close a connection.
    fn close(why: Ending) -> (u64, &'static str);

    /// Tells the client that new queries will not be answered. False when there is no way to yet.
    fn go_away(_conn: &mut Self::Conn) -> bool {
        true
    }
}

pub(super) struct Query {
    pub stream: u64,
    pub wire: Vec<u8>,
    /// The identity of a DoH3 path token a client entry lists.
    pub token: Option<TokenIdentity>,
}

pub(super) fn record<P: Protocol>(stage: &'static str, client: SocketAddr, detail: impl Display) {
    observe::record_error(P::TRANSPORT.name(), stage, Some(client), detail);
}

pub(super) struct QuicService<P> {
    protocol: Arc<P>,
    tls: Arc<SnapshotCell<ServerConfig>>,
    handler: Arc<NativeServer>,
    /// What every connection starts from.
    transport: TransportParams,
    retry: RetryKey,
    /// One for each socket.
    resets: Vec<ResetKey>,
    /// Where the clock of the connections and the Retry tokens starts.
    epoch: Instant,
}

impl<P: Protocol> QuicService<P> {
    pub(super) fn new(
        protocol: P,
        tls: Arc<SnapshotCell<ServerConfig>>,
        handler: Arc<NativeServer>,
        reset: &ResetKey,
        sockets: usize,
    ) -> Self {
        let mut transport = TransportParams::server_defaults();
        transport.max_idle_timeout = IDLE_TIMEOUT.as_millis() as u64;
        transport.initial_max_streams_uni = P::Conn::UNI_STREAMS;
        Self {
            protocol: Arc::new(protocol),
            tls,
            handler,
            transport,
            retry: RetryKey::generate(),
            resets: (0..sockets).map(|at| reset.for_socket(at)).collect(),
            epoch: Instant::now(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Answers an Initial without a token with Retry, so state is made only for a client that has
    /// proved its address.
    fn greet_initial(
        &self,
        socket: usize,
        datagram: &[u8],
        client: SocketAddr,
        reply: &mut Vec<u8>,
    ) -> Greeting {
        if datagram.len() < onetdns_quic::MIN_INITIAL_DATAGRAM {
            let detail = "initial datagram below the RFC 9000 minimum";
            record::<P>("initial_size", client, detail);
            return Greeting::Ignore;
        }
        let Some(header) = parse_initial_header(datagram) else {
            return Greeting::Ignore;
        };
        let now = self.now_ms();
        if header.token.is_empty() {
            let mut cid = [0; CID_LEN];
            // It must be unpredictable, as the client that sends it back proves its address by it.
            onetdns_tls::sys::fill_random(&mut cid);
            let retry = &self.retry;
            retry.write_retry(reply, &header, client.ip(), &cid, now);
            return Greeting::Reply;
        }
        // A token lasts as long as a connection that hears nothing.
        let oldest = now.saturating_sub(self.transport.max_idle_timeout);
        let valid = self
            .retry
            .validate(header.token, client.ip(), header.dcid, oldest);
        let (Some(original), Ok(cid)) = (valid, <[u8; CID_LEN]>::try_from(header.dcid)) else {
            record::<P>("retry_token", client, "invalid or expired retry token");
            return Greeting::Ignore;
        };
        let mut ticket = self.resets[socket].token(&cid).to_vec();
        ticket.extend_from_slice(&original);
        Greeting::Open {
            route: Route::from_ne_bytes(cid),
            ticket,
        }
    }
}

impl<P: Protocol> DatagramService for QuicService<P> {
    fn transport(&self) -> Transport {
        P::TRANSPORT
    }

    fn datagram_bytes(&self) -> usize {
        onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize
    }

    fn ignores(&self, source: IpAddr) -> bool {
        self.handler.drops_source(source)
    }

    fn route(&self, datagram: &[u8]) -> Option<Route> {
        let cid = packet::destination_connection_id(datagram, CID_LEN)?;
        cid.try_into().ok().map(Route::from_ne_bytes)
    }

    fn greet(
        &self,
        socket: usize,
        datagram: &[u8],
        client: SocketAddr,
        reply: &mut Vec<u8>,
    ) -> Greeting {
        if packet::is_initial_packet(datagram) {
            return self.greet_initial(socket, datagram, client, reply);
        }
        let Some(cid) = packet::destination_connection_id(datagram, CID_LEN) else {
            let detail = "missing destination connection id";
            record::<P>("packet_header", client, detail);
            return Greeting::Ignore;
        };
        let detail = "non-initial packet for unknown connection";
        record::<P>("unknown_connection", client, detail);
        // A client that sends a short header still has the connection, for example one this server
        // had before it restarted.
        let short_header = datagram[0] & 0x80 == 0;
        if short_header && self.resets[socket].reset_for(cid, datagram.len(), reply) {
            return Greeting::Reply;
        }
        Greeting::Ignore
    }

    /// Allows at least one stream: until the connection has had a query, a stream is sized for the
    /// largest DNS messages.
    fn open(
        &self,
        route: Route,
        mut ticket: Vec<u8>,
        client: SocketAddr,
        room: usize,
        _now: Instant,
    ) -> Box<dyn DatagramSession> {
        let cid = route.to_ne_bytes().to_vec();
        let room = room + QuicSession::<P>::SPARE;
        let largest = Largest::default();
        let streams = largest.streams::<P::Conn>(room).max(1);
        let original = ticket.split_off(TOKEN_LEN);
        let transport = TransportParams {
            initial_max_streams_bidi: streams,
            initial_max_data: largest.data::<P::Conn>(streams, 0),
            original_destination_connection_id: Some(original),
            retry_source_connection_id: Some(cid.clone()),
            stateless_reset_token: ticket.try_into().ok(),
            ..self.transport.clone()
        };
        let mut quic = Connection::new_server(self.tls.load().as_arc().clone(), cid, transport);
        quic.hold_hellos();
        Box::new(QuicSession {
            state: State::Open(Box::new(P::Conn::from_quic(quic))),
            protocol: self.protocol.clone(),
            client,
            epoch: self.epoch,
            room,
            largest,
            waiting: None,
        })
    }
}

/// The capacity of the largest query and answer a connection has had, 0 until it has had one.
/// Until then, one is taken to hold as much as a DNS message can be.
#[derive(Clone, Copy, Default)]
struct Largest {
    query: usize,
    answer: usize,
}

fn or_most(largest: usize) -> usize {
    if largest == 0 {
        MAX_DNS_WIRE_LEN
    } else {
        largest
    }
}

impl Largest {
    /// The streams the client may have open at once in `room`, each holding its state, a query and
    /// an answer as large as these, and the packets that carry the answer.
    fn streams<C: ServerConn>(self, room: usize) -> u64 {
        let answer = or_most(self.answer);
        let messages = or_most(self.query) + answer + Connection::sent_packets_bytes(answer);
        (room / (C::STREAM_BYTES + QUERY_BYTES + messages)) as u64
    }

    /// The stream data the client may have sent that the connection has not taken: a query as large
    /// as these on each of `streams`, and never less than one request more on top of the
    /// `unfinished` ones. The room a request holds comes back only once it is whole, so requests
    /// that each sent part of themselves could otherwise fill the window and none of them finish.
    fn data<C: ServerConn>(self, streams: u64, unfinished: u64) -> u64 {
        streams
            .saturating_mul(or_most(self.query) as u64)
            .max(unfinished.saturating_add(C::REQUEST_BYTES as u64))
    }

    /// An empty `wire` ends the stream without an answer. A client that gave up on the stream needs
    /// neither.
    fn reply<P: Protocol>(&mut self, conn: &mut P::Conn, stream: u64, wire: &[u8]) {
        let quic = conn.quic_mut();
        if wire.is_empty() {
            let _ = quic.reset_stream(stream, P::UNANSWERED);
            return;
        }
        let framed = P::frame(wire);
        self.answer = self.answer.max(framed.capacity());
        let _ = quic.send_stream_owned(stream, framed, true);
    }
}

enum State<C> {
    /// Boxed, so a closed connection holds none of it.
    Open(Box<C>),
    /// Until the time given, late packets draw the close again. RFC 9000 does not let a server that
    /// goes on accepting connections cut the period short.
    Closing(ClosePeriod, Instant),
    Over,
}

struct QuicSession<P: Protocol> {
    state: State<P::Conn>,
    protocol: Arc<P>,
    client: SocketAddr,
    epoch: Instant,
    /// How many bytes more the connection may come to hold.
    room: usize,
    largest: Largest,
    /// Has yet to find room in the lane.
    waiting: Option<Query>,
}

impl<P: Protocol> QuicSession<P> {
    /// What every connection may hold, less what one holds before it keeps any buffer.
    const SPARE: usize = CONNECTION_BYTES - size_of::<Self>() - size_of::<P::Conn>();

    fn clock(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_millis() as u64
    }

    /// What it holds in buffers.
    fn kept(&self) -> usize {
        let waiting = self.waiting.as_ref();
        match &self.state {
            State::Open(conn) => {
                conn.retained_payload_bytes() + waiting.map_or(0, |query| query.wire.capacity())
            }
            State::Closing(period, _) => period.retained_bytes(),
            State::Over => 0,
        }
    }

    fn go_on(&mut self, queries: &mut Queries<'_>) -> Next {
        let next = self.ask(queries);
        self.retire(queries.now());
        next
    }

    fn ask(&mut self, queries: &mut Queries<'_>) -> Next {
        let State::Open(conn) = &mut self.state else {
            return Next::Input;
        };
        if conn.quic().has_hello() {
            if !queries.handshake() {
                return Next::Handshake;
            }
            let answered = conn.quic_mut().answer_hello();
            report::<P>(conn.quic_mut(), self.client, answered);
        }
        let next = |conn: &mut _| self.protocol.next_query(conn, self.client);
        while let Some(query) = self.waiting.take().or_else(|| next(conn)) {
            self.largest.query = self.largest.query.max(query.wire.capacity());
            let certificate = conn.quic().client_auth_identity();
            let ctx = RequestCtx {
                src: self.client,
                transport: P::TRANSPORT,
                raw: Some(&query.wire),
                auth_identity: auth_identity(certificate, query.token.as_ref()),
            };
            // The low bits tell the stream apart from the others that may still be open.
            let wire = match queries.ask((query.stream >> 2) as u32, &query.wire, &ctx) {
                Asked::Answer(wire) => wire,
                Asked::Silent => &[],
                Asked::Later => continue,
                Asked::Full => {
                    self.waiting = Some(query);
                    return Next::Room;
                }
            };
            self.largest.reply::<P>(conn, query.stream, wire);
        }
        Next::Input
    }

    /// Keeps only the closing period of a connection that has closed. What the client says of the
    /// round trip cannot make it longer than an idle connection is kept.
    fn retire(&mut self, now: Instant) {
        let State::Open(conn) = &mut self.state else {
            return;
        };
        if !conn.quic().is_closed() {
            return;
        }
        self.state = match conn.quic_mut().take_close_period() {
            Some(period) => {
                let over = self.epoch + Duration::from_millis(period.until_ms());
                State::Closing(period, over.min(now + IDLE_TIMEOUT))
            }
            None => State::Over,
        };
        self.waiting = None;
    }
}

fn report<P: Protocol>(quic: &mut Connection, client: SocketAddr, outcome: Result<(), QuicError>) {
    if let Some(diagnostic) = quic.take_diagnostic() {
        record::<P>(diagnostic.stage(), client, diagnostic);
    }
    if let Err(error) = outcome {
        record::<P>("quic_connection", client, error);
    }
}

impl<P: Protocol> DatagramSession for QuicSession<P> {
    fn receive(&mut self, datagram: &mut [u8], queries: &mut Queries<'_>) -> Next {
        let now = self.clock(queries.now());
        match &mut self.state {
            State::Open(conn) => {
                conn.quic_mut().set_now(now);
                let received = conn.recv_datagram(datagram, self.room);
                report::<P>(conn.quic_mut(), self.client, received);
                self.go_on(queries)
            }
            State::Closing(period, _) => {
                period.answer(datagram.len());
                Next::Input
            }
            State::Over => Next::Input,
        }
    }

    fn resume(&mut self, queries: &mut Queries<'_>) -> Next {
        let now = self.clock(queries.now());
        if let State::Open(conn) = &mut self.state {
            conn.quic_mut().set_now(now);
        }
        self.go_on(queries)
    }

    fn answer(&mut self, stream: u32, wire: &[u8]) {
        if let State::Open(conn) = &mut self.state {
            let stream = conn.quic().recent_stream(stream);
            self.largest.reply::<P>(conn, stream, wire);
        }
    }

    fn allow(&mut self, room: usize) {
        self.room = room + Self::SPARE.saturating_sub(self.kept());
        if let State::Open(conn) = &mut self.state {
            // Nothing would tell an idle client of room that comes later, so it may ask once.
            let least = u64::from(conn.quic().is_delivered());
            let streams = self.largest.streams::<P::Conn>(self.room).max(least);
            conn.quic_mut().allow_peer_streams(streams);
            let unfinished = conn.untaken_stream_bytes();
            conn.allow_peer_data(self.largest.data::<P::Conn>(streams, unfinished));
        }
    }

    fn transmit(&mut self, now: Instant, out: &mut Vec<u8>) -> bool {
        let now = self.clock(now);
        match &mut self.state {
            State::Open(conn) => {
                conn.quic_mut().set_now(now);
                conn.quic_mut().next_datagram(out)
            }
            State::Closing(period, _) => period.next_datagram(out),
            State::Over => false,
        }
    }

    fn due(&self) -> Option<Instant> {
        match &self.state {
            State::Open(conn) => {
                let due = conn.quic().next_timeout_ms()?;
                Some(self.epoch + Duration::from_millis(due))
            }
            State::Closing(_, over) => Some(*over),
            State::Over => None,
        }
    }

    fn on_timeout(&mut self, now: Instant) {
        let clock = self.clock(now);
        match &mut self.state {
            State::Open(conn) => {
                conn.quic_mut().on_timeout(clock);
                self.retire(now);
            }
            State::Closing(_, over) if *over <= now => self.state = State::Over,
            State::Closing(..) | State::Over => {}
        }
    }

    fn held(&self) -> usize {
        self.kept().saturating_sub(Self::SPARE)
    }

    fn is_delivered(&self) -> bool {
        match &self.state {
            State::Open(conn) => self.waiting.is_none() && conn.quic().is_delivered(),
            State::Closing(..) | State::Over => true,
        }
    }

    fn stop(&mut self, now: Instant) {
        let State::Open(conn) = &mut self.state else {
            return;
        };
        if !P::go_away(conn) {
            self.close(Ending::Stopped, now);
        }
    }

    fn close(&mut self, why: Ending, now: Instant) {
        let clock = self.clock(now);
        if let State::Open(conn) = &mut self.state {
            conn.quic_mut().set_now(clock);
            let (code, reason) = P::close(why);
            conn.quic_mut().close(code, reason);
            self.retire(now);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/quic.rs"]
mod tests;
