use std::fmt::Display;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::admission::CONNECTION_BYTES;
use onetdns_core::places::{Place, Places};
use onetdns_core::SnapshotCell;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_quic::params::TransportParams;
use onetdns_quic::reset::ResetKey;
use onetdns_quic::retry::{parse_initial_header, RetryKey};
use onetdns_quic::{packet, version, Cid, ClosePeriod, Connection, QuicError};
use onetdns_runtime::stream::{
    DatagramService, DatagramSession, Ending, Greeting, Next, Queries, Route,
};
use onetdns_runtime::{observe, Transport};
use onetdns_server::NativeServer;
use onetdns_tls::ServerConfig;

/// By RFC 9000, most middleboxes forget a UDP flow idle for longer.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Short header packets do not carry it.
const CID_LEN: usize = size_of::<Route>();

/// As many hellos as a loop answers in a round trip, which is what a Retry costs.
const UNVALIDATED_PER_SOCKET: usize = 64;

static UNVALIDATED: Places = Places::new();

pub(super) trait ServerConn: 'static {
    const STREAM_BYTES: usize;
    /// For DoH3 the message alone, since its headers have no bound.
    const REQUEST_BYTES: usize;
    const UNI_STREAMS: u64;

    fn from_quic(quic: Connection) -> Self;
    fn quic(&self) -> &Connection;
    fn quic_mut(&mut self) -> &mut Connection;

    fn is_waiting(&self) -> bool;

    fn retained_payload_bytes(&self) -> usize;

    fn untaken_stream_bytes(&self) -> u64 {
        self.quic().untaken_stream_bytes()
    }

    fn allow_peer_data(&mut self, window: u64) {
        self.quic_mut().allow_peer_data(window);
    }
}

pub(super) trait Protocol: Send + Sync + 'static {
    type Conn: ServerConn;

    const TRANSPORT: Transport;

    fn ask(&self, conn: &mut Self::Conn, turn: Turn<'_, '_>) -> Next;

    fn answer(
        &self,
        conn: &mut Self::Conn,
        stream: u32,
        wire: &[u8],
        client: SocketAddr,
        largest: &mut Largest,
    );

    fn close(why: Ending) -> (u64, &'static str);

    /// False when there is no way to yet.
    fn go_away(_conn: &mut Self::Conn) -> bool {
        true
    }
}

pub(super) struct Turn<'a, 'q> {
    pub queries: &'a mut Queries<'q>,
    pub client: SocketAddr,
    pub largest: &'a mut Largest,
}

/// The low bits tell a stream apart from the others that may still be open.
pub(super) fn low_bits(stream: u64) -> u32 {
    (stream >> 2) as u32
}

pub(super) fn record<P: Protocol>(stage: &'static str, client: SocketAddr, detail: impl Display) {
    observe::record_error(P::TRANSPORT.name(), stage, Some(client), detail);
}

pub(super) struct QuicService<P> {
    protocol: Arc<P>,
    tls: Arc<SnapshotCell<ServerConfig>>,
    handler: Arc<NativeServer>,
    transport: TransportParams,
    first_routes: RandomState,
    unvalidated: &'static Places,
    retry: RetryKey,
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
            first_routes: RandomState::new(),
            unvalidated: &UNVALIDATED,
            retry: RetryKey::generate(),
            resets: (0..sockets).map(|at| reset.for_socket(at)).collect(),
            epoch: Instant::now(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn first_route(&self, client: SocketAddr, dcid: &[u8]) -> Route {
        self.first_routes.hash_one((client, dcid))
    }

    fn greet_initial(
        &self,
        datagram: &[u8],
        client: SocketAddr,
        full: bool,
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
        let (retry, now) = (&self.retry, self.now_ms());
        let oldest = now.saturating_sub(self.transport.max_idle_timeout);
        let original = retry.validate(header.token, client.ip(), header.dcid, oldest);
        if let (Some(original), Ok(cid)) = (original, header.dcid.try_into()) {
            return Greeting::Open {
                route: Route::from_ne_bytes(cid),
                ticket: original.to_vec(),
            };
        }
        let most = UNVALIDATED_PER_SOCKET * self.resets.len();
        if !full && self.unvalidated.left(most) > 0 {
            return Greeting::Open {
                route: self.first_route(client, header.dcid),
                ticket: Vec::new(),
            };
        }
        let mut cid = [0; CID_LEN];
        // Unpredictable, as the client proves its address by sending it back.
        onetdns_tls::sys::fill_random(&mut cid);
        retry.write_retry(reply, &header, client.ip(), &cid, now);
        Greeting::Reply
    }
}

impl<P: Protocol> DatagramService for QuicService<P> {
    fn name(&self) -> &'static str {
        P::TRANSPORT.name()
    }

    fn datagram_bytes(&self) -> usize {
        onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize
    }

    fn ignores(&self, source: IpAddr) -> bool {
        self.handler.drops_source(source)
    }

    fn routes(&self, datagram: &[u8], client: SocketAddr) -> [Option<Route>; 2] {
        let Some(cid) = packet::destination_connection_id(datagram, CID_LEN) else {
            return [None; 2];
        };
        let ours = cid.try_into().ok().map(Route::from_ne_bytes);
        let initial = packet::is_initial_packet(datagram);
        [ours, initial.then(|| self.first_route(client, cid))]
    }

    fn greet(
        &self,
        socket: usize,
        datagram: &[u8],
        client: SocketAddr,
        full: bool,
        reply: &mut Vec<u8>,
    ) -> Greeting {
        if packet::is_initial_packet(datagram) {
            return self.greet_initial(datagram, client, full, reply);
        }
        if let Some(version) = version::negotiate(datagram, reply) {
            let stage = "unsupported_version";
            record::<P>(stage, client, format_args!("QUIC version {version:#010x}"));
            return Greeting::Reply;
        }
        let Some(cid) = packet::destination_connection_id(datagram, CID_LEN) else {
            let detail = "missing destination connection id";
            record::<P>("packet_header", client, detail);
            return Greeting::Ignore;
        };
        let detail = "non-initial packet for unknown connection";
        record::<P>("unknown_connection", client, detail);
        // A client that sends a short header still has a connection, perhaps from before a restart.
        let short_header = datagram[0] & 0x80 == 0;
        if short_header && self.resets[socket].reset_for(cid, datagram.len(), reply) {
            return Greeting::Reply;
        }
        Greeting::Ignore
    }

    fn open(
        &self,
        socket: usize,
        route: Route,
        ticket: Vec<u8>,
        client: SocketAddr,
        room: usize,
        _now: Instant,
    ) -> Box<dyn DatagramSession> {
        let cid = route.to_ne_bytes();
        let largest = Largest::default();
        let room = room + QuicSession::<P>::SPARE;
        let streams = largest.streams::<P::Conn>(room).max(1);
        let original = Cid::new(&ticket).filter(|original| !original.is_empty());
        let transport = TransportParams {
            initial_max_streams_bidi: streams,
            initial_max_data: largest.data::<P::Conn>(streams, 0),
            original_destination_connection_id: original,
            retry_source_connection_id: original.and_then(|_| Cid::new(&cid)),
            stateless_reset_token: Some(self.resets[socket].token(&cid)),
            ..self.transport.clone()
        };
        let unvalidated = match original {
            Some(_) => None,
            None => self.unvalidated.take(usize::MAX),
        };
        let tls = self.tls.load().as_arc().clone();
        let mut quic = Connection::new_server(tls, &cid, transport);
        quic.hold_hellos();
        Box::new(QuicSession {
            state: State::Open(Box::new(P::Conn::from_quic(quic))),
            protocol: self.protocol.clone(),
            client,
            epoch: self.epoch,
            largest,
            unvalidated,
        })
    }
}

/// 0 until it has had one, which then counts as the largest there can be.
#[derive(Clone, Copy, Default)]
pub(super) struct Largest {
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
    pub(super) fn asked(&mut self, bytes: usize) {
        self.query = self.query.max(bytes);
    }

    pub(super) fn answered(&mut self, bytes: usize) {
        self.answer = self.answer.max(bytes);
    }

    fn streams<C: ServerConn>(self, room: usize) -> u64 {
        let answer = or_most(self.answer);
        let messages = or_most(self.query) + answer + Connection::sent_packets_bytes(answer);
        (room / (C::STREAM_BYTES + messages)) as u64
    }

    /// Room for one request more, or unfinished ones could fill the window for good.
    fn data<C: ServerConn>(self, streams: u64, unfinished: u64) -> u64 {
        streams
            .saturating_mul(or_most(self.query) as u64)
            .max(unfinished.saturating_add(C::REQUEST_BYTES as u64))
    }
}

enum State<C> {
    Open(Box<C>),
    /// RFC 9000 does not let a server that goes on accepting cut this period short.
    Closing(ClosePeriod, Instant),
    Over,
}

struct QuicSession<P: Protocol> {
    state: State<P::Conn>,
    protocol: Arc<P>,
    client: SocketAddr,
    epoch: Instant,
    largest: Largest,
    unvalidated: Option<Place<'static>>,
}

impl<P: Protocol> QuicSession<P> {
    const SPARE: usize = CONNECTION_BYTES - size_of::<Self>() - size_of::<P::Conn>();

    fn clock(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_millis() as u64
    }

    fn kept(&self) -> usize {
        match &self.state {
            State::Open(conn) => conn.retained_payload_bytes(),
            State::Closing(period, _) => period.retained_bytes(),
            State::Over => 0,
        }
    }

    fn go_on(&mut self, queries: &mut Queries<'_>) -> Next {
        let next = self.ask(queries);
        self.retire(queries.now());
        if matches!(&self.state, State::Open(conn) if conn.quic().is_address_validated()) {
            self.unvalidated = None;
        }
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
        let turn = Turn {
            queries,
            client: self.client,
            largest: &mut self.largest,
        };
        self.protocol.ask(conn, turn)
    }

    /// The client's word on the round trip cannot keep it longer than an idle one.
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
                let received = conn.quic_mut().recv_datagram(datagram);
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
            let largest = &mut self.largest;
            self.protocol
                .answer(conn, stream, wire, self.client, largest);
        }
    }

    fn allow(&mut self, room: usize) {
        let room = room + Self::SPARE.saturating_sub(self.kept());
        if let State::Open(conn) = &mut self.state {
            // Nothing would tell an idle client of room that comes later, so it may ask once.
            let least = u64::from(conn.quic().is_delivered());
            let streams = self.largest.streams::<P::Conn>(room);
            let streams = streams.max(least);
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
            State::Open(conn) => !conn.is_waiting() && conn.quic().is_delivered(),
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
