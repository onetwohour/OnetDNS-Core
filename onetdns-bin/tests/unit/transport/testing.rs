//! A listener for one encrypted protocol, and clients for it.

use std::borrow::Borrow;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use onetdns_core::poll::{readable, Poller};
use onetdns_core::tcp::DeadlineTcp;
use onetdns_core::{test_alloc, udp, upstream, BlockResponse, MutexExt, SnapshotCell};
use onetdns_filter::{build_from_str, SharedFilter};
use onetdns_forward::Forwarder;
use onetdns_proto::{Message, Name, RecordType, Writer};
use onetdns_quic::params::TransportParams;
use onetdns_quic::reset::ResetKey;
use onetdns_quic::{h3, qpack, Connection};
use onetdns_runtime::stream::{
    PlainDns, Service, StreamConfig, StreamListener, Streams, TestSession,
};
use onetdns_runtime::{Handler, Lane, LaneDisposition, Now, RequestCtx, Tag};
use onetdns_security::IpAcl;
use onetdns_tls::{
    client_handshake, ClientConfig, InsecureVerifier, ServerConfig, TlsConnection, TlsError,
};

use super::quic::{self, QuicService};
use super::tls::{Protocol, TlsService};
use crate::native::{NativeBackend, NativeServer};
use crate::testing::{upstream_answering, WAIT};

pub(super) const ANSWER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(9, 9, 9, 9);

/// Held by each test that causes or counts errors of an open connection: every listener of the
/// process counts them together.
pub(super) fn counting() -> MutexGuard<'static, ()> {
    static COUNTING: Mutex<()> = Mutex::new(());
    COUNTING.lock_recover()
}

/// Blocks `blocked.test` and forwards the rest to `upstream`.
pub(super) fn handler_with(acl: IpAcl, upstream: SocketAddr) -> Arc<NativeServer> {
    let engine = build_from_str("||blocked.test^\n", "", BlockResponse::NxDomain);
    Arc::new(NativeServer::new(
        Arc::new(SharedFilter::from_pointee(engine)),
        Arc::new(acl),
        vec![],
        Arc::new(NativeBackend::forward(Forwarder::new(
            vec![upstream],
            Duration::from_secs(2),
        ))),
        60,
    ))
}

pub(super) fn handler() -> Arc<NativeServer> {
    handler_with(IpAcl::allow_all(), upstream_answering(ANSWER))
}

pub(super) fn certificate() -> ServerConfig {
    let (certs, key) = onetdns_transport::self_signed_material("dns.test").unwrap();
    ServerConfig::from_pkcs8(certs[0].clone(), &key).unwrap()
}

pub(super) fn listen_with<P: Protocol>(
    tls: ServerConfig,
    protocol: impl FnOnce(Arc<NativeServer>) -> P,
    handler: Arc<NativeServer>,
) -> StreamListener {
    listen_to(tls_service(tls, protocol, handler.clone()), handler)
}

pub(super) fn tls_service<P: Protocol>(
    tls: ServerConfig,
    protocol: impl FnOnce(Arc<NativeServer>) -> P,
    handler: Arc<NativeServer>,
) -> TlsService<P> {
    let tls = Arc::new(SnapshotCell::new(Arc::new(tls)));
    TlsService::new(tls, protocol(handler))
}

/// Takes as many queries as it has room for, and answers each with the query itself unless the
/// answer is to come later.
#[derive(Default)]
pub(super) struct Taking {
    pub room: AtomicUsize,
    pub later: bool,
}

impl Handler for Taking {
    fn handle(&self, _: &Message, _: &RequestCtx<'_>) -> Option<Message> {
        None
    }

    fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
        Box::new(TakingLane(self))
    }
}

struct TakingLane<'a>(&'a Taking);

impl Lane for TakingLane<'_> {
    fn submit(
        &mut self,
        packet: &[u8],
        _: &RequestCtx<'_>,
        _: Tag,
        _: Instant,
        _: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        let room = self.0.room.load(Ordering::Relaxed);
        if room == 0 {
            return LaneDisposition::Full;
        }
        self.0.room.store(room - 1, Ordering::Relaxed);
        if self.0.later {
            return LaneDisposition::Submitted;
        }
        out.buf.extend_from_slice(packet);
        LaneDisposition::Respond
    }
}

/// A session of `protocol` whose queries go to `lane`.
pub(super) fn session_with<P: Protocol>(
    tls: ServerConfig,
    protocol: impl FnOnce(Arc<NativeServer>) -> P,
    lane: Arc<dyn Handler>,
) -> TestSession {
    TestSession::open(&tls_service(tls, protocol, handler()), lane).unwrap()
}

/// Answers as its lane does, and tells what the loop holds whenever a round ends.
struct Weighed {
    lane: Taking,
    held: Arc<AtomicIsize>,
}

impl Handler for Weighed {
    fn handle(&self, query: &Message, ctx: &RequestCtx<'_>) -> Option<Message> {
        self.lane.handle(query, ctx)
    }

    fn lane<'a>(&'a self, poller: &'a Poller) -> Box<dyn Lane + 'a> {
        self.lane.lane(poller)
    }

    fn end_round(&self) {
        self.held.store(test_alloc::held(), Ordering::Relaxed);
    }
}

/// The memory a loop holds for each connection to `service` that `rest` has left with nothing to
/// do.
pub(super) fn memory_per_connection<C>(
    service: impl Service,
    rest: impl Fn(TcpStream) -> C,
) -> usize {
    let held = Arc::new(AtomicIsize::default());
    let lane = Taking {
        room: usize::MAX.into(),
        later: false,
    };
    let handler = Weighed {
        lane,
        held: held.clone(),
    };
    let streams = one_loop(Arc::new(handler));
    let socket = || vec![TcpListener::bind("127.0.0.1:0").unwrap()];
    let asked = streams.listen(socket(), PlainDns::new(None)).unwrap();
    let weighed = streams.listen(socket(), service).unwrap();

    let mut asking = connect(asked.addr());
    let query = framed(1, "a.test", RecordType::A);
    let mut weigh = || {
        held.store(isize::MIN, Ordering::Relaxed);
        while held.load(Ordering::Relaxed) == isize::MIN {
            asking.write_all(&query).unwrap();
            asking.read_exact(&mut vec![0; query.len()]).unwrap();
        }
        held.load(Ordering::Relaxed)
    };
    let client = |host: u8| {
        // macOS has only the first.
        let host = if cfg!(target_os = "macos") { 1 } else { host };
        let source = ([127, 0, 0, host], 0).into();
        let stream = upstream::start_connect(weighed.addr(), source).unwrap();
        let connected = DeadlineTcp::connecting(stream, Instant::now() + WAIT).unwrap();
        let stream: &TcpStream = connected.get_ref().borrow();
        stream.set_nonblocking(false).unwrap();
        rest(patient(stream.try_clone().unwrap()))
    };
    let _first = client(1);
    let before = weigh();
    // Seventeen are open then, and a table that doubles has room for 32.
    let clients: Vec<C> = (2..17).map(client).collect();
    (weigh() - before) as usize / clients.len()
}

/// What the traffic secrets of a suite with SHA-384 take over those with SHA-256, which these
/// clients come to use.
pub(super) const LONGER_SECRETS: usize = 2 * (48 - 32);

pub(super) fn listen_to(service: impl Service, handler: Arc<dyn Handler>) -> StreamListener {
    listen_on(TcpListener::bind("127.0.0.1:0").unwrap(), service, handler)
}

fn one_loop(handler: Arc<dyn Handler>) -> Streams {
    let config = StreamConfig {
        loops: 1,
        pin_cores: false,
        ..Default::default()
    };
    Streams::start(handler, &config).unwrap()
}

pub(super) fn listen_on(
    socket: TcpListener,
    service: impl Service,
    handler: Arc<dyn Handler>,
) -> StreamListener {
    one_loop(handler).listen(vec![socket], service).unwrap()
}

pub(super) fn quic_service<P: quic::Protocol>(
    protocol: P,
    tls: ServerConfig,
    handler: Arc<NativeServer>,
    reset: &ResetKey,
    sockets: usize,
) -> QuicService<P> {
    let tls = Arc::new(SnapshotCell::new(Arc::new(tls)));
    QuicService::new(protocol, tls, handler, reset, sockets)
}

pub(super) fn listen_quic(
    protocol: impl quic::Protocol,
    tls: ServerConfig,
    handler: Arc<NativeServer>,
) -> StreamListener<UdpSocket> {
    let socket = udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let service = quic_service(protocol, tls, handler.clone(), &ResetKey::generate(), 1);
    one_loop(handler).listen_udp(vec![socket], service).unwrap()
}

/// Has sent nothing yet.
pub(super) fn quic_client(alpn: &[u8], cid: &[u8], config: ClientConfig) -> Connection {
    let config = ClientConfig {
        alpn: vec![alpn.to_vec()],
        ..config
    };
    let transport = TransportParams {
        initial_max_streams_uni: h3::PEER_UNI_STREAMS,
        ..TransportParams::server_defaults()
    };
    Connection::new_client(config, b"SERVERID", cid, transport).unwrap()
}

/// What a stream carries to POST `query` to `path`.
pub(super) fn h3_post(path: &str, query: &[u8]) -> Vec<u8> {
    let length = query.len().to_string();
    let headers: [(&[u8], &[u8]); 6] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", path.as_bytes()),
        (b"content-type", b"application/dns-message"),
        (b"content-length", length.as_bytes()),
    ];
    let mut section = Vec::new();
    qpack::encode_field_section(&mut section, &headers);
    let mut request = Vec::new();
    h3::encode_frame(&mut request, h3::FRAME_HEADERS, &section);
    h3::encode_frame(&mut request, h3::FRAME_DATA, query);
    request
}

/// The `:status` and the DNS answer of a whole response stream.
pub(super) fn h3_response(stream: &[u8]) -> (String, Option<Message>) {
    let mut status = String::new();
    let mut answer = None;
    let frames = h3::parse_frames(stream).expect("응답이 온전한 HTTP/3 프레임이 아닙니다");
    for (kind, payload) in frames {
        match kind {
            h3::FRAME_HEADERS => {
                let mut fields = onetdns_http2::Fields::default();
                qpack::decode(payload, &mut fields, |_| true).expect("응답 헤더를 읽지 못했습니다");
                if let Some(value) = fields.get(b":status") {
                    status = String::from_utf8_lossy(value).into_owned();
                }
            }
            h3::FRAME_DATA if !payload.is_empty() => {
                answer = Some(Message::parse(payload).unwrap())
            }
            _ => {}
        }
    }
    (status, answer)
}

/// A connection and its socket.
pub(super) struct QuicClient {
    pub conn: Connection,
    socket: UdpSocket,
    start: Instant,
}

impl QuicClient {
    pub(super) fn new(server: SocketAddr, conn: Connection) -> Self {
        Self {
            conn,
            socket: udp::connect(server).unwrap(),
            start: Instant::now(),
        }
    }

    /// Sends what there is to send, and takes the next datagram that comes within `wait`.
    pub(super) fn hears(&mut self, wait: Duration) -> bool {
        let now = self.start.elapsed().as_millis() as u64;
        self.conn.set_now(now);
        self.conn.on_timeout(now);
        let mut datagram = Vec::new();
        while self.conn.next_datagram(&mut datagram) {
            // A server that has stopped may have closed its socket.
            let _ = self.socket.send(&datagram);
        }
        // A socket receive timeout on Windows can drop a datagram that arrives as it fires.
        if !readable(&self.socket, wait).unwrap() {
            return false;
        }
        let mut datagram = [0; 2048];
        let received = self.socket.recv(&mut datagram);
        if let Ok(len) = received {
            self.conn.recv_datagram(&mut datagram[..len]).unwrap();
        }
        received.is_ok()
    }

    /// Goes on until `find` finds something.
    pub(super) fn until<T>(&mut self, mut find: impl FnMut(&mut Connection) -> Option<T>) -> T {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(found) = find(&mut self.conn) {
                return found;
            }
            assert!(Instant::now() < deadline, "기다린 것이 오지 않았습니다");
            self.hears(Duration::from_millis(50));
        }
    }

    pub(super) fn met(server: SocketAddr, conn: Connection) -> Self {
        let mut client = Self::new(server, conn);
        client.until(|conn| conn.is_handshake_complete().then_some(()));
        client
    }
}

pub(super) fn listen<P: Protocol>(
    protocol: impl FnOnce(Arc<NativeServer>) -> P,
    handler: Arc<NativeServer>,
) -> StreamListener {
    listen_with(certificate(), protocol, handler)
}

/// Skips certificate verification.
pub(super) fn client_config() -> ClientConfig {
    ClientConfig {
        server_name: "dns.test".into(),
        verify_name: false,
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        alpn: vec![],
        ..Default::default()
    }
}

pub(super) fn connect(addr: SocketAddr) -> TcpStream {
    patient(TcpStream::connect(addr).unwrap())
}

fn patient(stream: TcpStream) -> TcpStream {
    let timeout = Some(Duration::from_secs(10));
    stream.set_read_timeout(timeout).unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

pub(super) struct TlsClient {
    pub stream: TcpStream,
    pub tls: TlsConnection,
    received: Vec<u8>,
}

impl TlsClient {
    pub(super) fn of(listener: &StreamListener) -> Self {
        Self::with(listener.addr(), client_config())
    }

    pub(super) fn with(addr: SocketAddr, config: ClientConfig) -> Self {
        Self::over(connect(addr), config)
    }

    pub(super) fn over(mut stream: TcpStream, config: ClientConfig) -> Self {
        let tls = client_handshake(&mut stream, config).unwrap();
        Self {
            stream,
            tls,
            received: Vec::new(),
        }
    }

    pub(super) fn send(&mut self, data: &[u8]) {
        self.tls.write_app(&mut self.stream, data).unwrap();
    }

    pub(super) fn take(&mut self, count: usize) -> Result<Vec<u8>, TlsError> {
        while self.received.len() < count {
            let data = self.tls.read_app(&mut self.stream)?;
            self.received.extend_from_slice(&data);
        }
        Ok(self.received.drain(..count).collect())
    }

    /// The next message behind its length.
    pub(super) fn message(&mut self) -> Result<Message, TlsError> {
        let len = self.take(2)?;
        let wire = self.take(usize::from(u16::from_be_bytes([len[0], len[1]])))?;
        Ok(Message::parse(&wire).unwrap())
    }

    pub(super) fn ask(&mut self, id: u16, name: &str) -> Message {
        self.send(&framed(id, name, RecordType::A));
        let answer = self.message().unwrap();
        assert_eq!(answer.header.id, id);
        answer
    }

    /// The records that carry `data`, for the test to send in its own way.
    pub(super) fn sealed(&mut self, data: &[u8]) -> Vec<u8> {
        let mut records = Vec::new();
        self.tls.seal(data, &mut records).unwrap();
        records
    }

    pub(super) fn send_raw(&mut self, records: &[u8]) {
        self.stream.write_all(records).unwrap();
    }

    /// Nothing more came before the server closed, and it said so first.
    pub(super) fn assert_closed_with_notice(&mut self) {
        assert_eq!(
            self.take(self.received.len() + 1),
            Err(TlsError::CloseNotify),
            "close_notify 없이 연결을 닫았습니다"
        );
    }
}

pub(super) fn framed(id: u16, name: &str, qtype: RecordType) -> Vec<u8> {
    let query = Message::query(id, Name::from_str(name).unwrap(), qtype);
    let wire = query.try_encode().unwrap();
    [&(wire.len() as u16).to_be_bytes()[..], &wire].concat()
}
