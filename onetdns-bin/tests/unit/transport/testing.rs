use std::borrow::Borrow;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use onetdns_core::poll::{readable, Poller};
use onetdns_core::tcp::DeadlineTcp;
use onetdns_core::{test_alloc, udp, upstream, BlockResponse, MutexExt, SnapshotCell};
use onetdns_filter::build_from_str;
use onetdns_forward::ohttp::PendingRequest;
use onetdns_forward::Forwarder;
use onetdns_http2::bhttp::{Control, Message as Bhttp};
use onetdns_http2::Fields;
use onetdns_proto::{Message, Name, RecordType, Writer};
use onetdns_quic::params::TransportParams;
use onetdns_quic::reset::ResetKey;
use onetdns_quic::{h3, qpack, varint, Connection};
use onetdns_runtime::stream::{
    PlainDns, QueryService, Service, StreamConfig, StreamListener, Streams, TestSession,
};
use onetdns_runtime::{Handler, Lane, LaneDisposition, Now, Relay, RequestCtx, Tag};
use onetdns_security::IpAcl;
use onetdns_tls::{
    client_handshake, ClientConfig, InsecureVerifier, ServerConfig, TlsConnection, TlsError,
    TrustStore,
};

use super::http::HttpService;
use super::oblivious::ObliviousDoh;
use super::quic::{self, QuicService};
use super::tls::{Protocol, TlsService};
use crate::native::{Base, NativeServer};
use crate::testing::{upstream_answering, WAIT};

pub(super) const ANSWER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(9, 9, 9, 9);

/// Every listener of the process counts these errors together.
pub(super) fn counting() -> MutexGuard<'static, ()> {
    static COUNTING: Mutex<()> = Mutex::new(());
    COUNTING.lock_recover()
}

pub(super) fn handler_with(acl: IpAcl, upstream: SocketAddr) -> Arc<NativeServer> {
    let engine = build_from_str("||blocked.test^\n", "", BlockResponse::NxDomain);
    Arc::new(
        NativeServer::over(
            Arc::new(SnapshotCell::from_pointee(engine)),
            Base::from(Forwarder::new(vec![upstream], Duration::from_secs(2))),
            60,
        )
        .behind(acl),
    )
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

#[derive(Default)]
pub(super) struct Taking {
    pub room: AtomicUsize,
    pub later: bool,
}

impl Handler for Taking {
    fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
        Box::new(TakingLane(self))
    }
}

struct TakingLane<'a>(&'a Taking);

impl TakingLane<'_> {
    fn take(&self, message: &[u8], out: &mut Writer) -> LaneDisposition {
        let room = self.0.room.load(Ordering::Relaxed);
        if room == 0 {
            return LaneDisposition::Full;
        }
        self.0.room.store(room - 1, Ordering::Relaxed);
        if self.0.later {
            return LaneDisposition::Submitted;
        }
        out.buf.extend_from_slice(message);
        LaneDisposition::Respond
    }
}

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
        self.take(packet, out)
    }

    fn relay(
        &mut self,
        relay: Relay<'_>,
        _: &RequestCtx<'_>,
        _: Tag,
        _: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        self.take(relay.message, out)
    }
}

pub(super) fn session_with<P: Protocol>(
    tls: ServerConfig,
    protocol: impl FnOnce(Arc<NativeServer>) -> P,
    lane: Arc<dyn Handler>,
) -> TestSession {
    TestSession::open(&tls_service(tls, protocol, handler()), lane).unwrap()
}

struct Weighed {
    lane: Taking,
    held: Arc<AtomicIsize>,
}

impl Handler for Weighed {
    fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
        Box::new(WeighedLane(TakingLane(&self.lane), &self.held))
    }
}

struct WeighedLane<'a>(TakingLane<'a>, &'a AtomicIsize);

impl Lane for WeighedLane<'_> {
    fn end_round(&mut self) {
        self.1.store(test_alloc::held(), Ordering::Relaxed);
    }

    fn submit(
        &mut self,
        packet: &[u8],
        ctx: &RequestCtx<'_>,
        tag: Tag,
        received: Instant,
        now: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        self.0.submit(packet, ctx, tag, received, now, out)
    }
}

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

/// What the traffic secrets of a SHA-384 suite take over those with SHA-256.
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

pub(super) fn listen_queries(
    socket: UdpSocket,
    service: impl QueryService,
    handler: Arc<dyn Handler>,
) -> StreamListener<UdpSocket> {
    let streams = one_loop(handler);
    streams.listen_queries(vec![socket], service).unwrap()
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

pub(super) const DNS_MEDIA_TYPE: &str = "application/dns-message";

pub(super) fn h3_request(method: &str, path: &str, media: &str, body: &[u8]) -> Vec<u8> {
    let length = body.len().to_string();
    let mut headers = vec![
        (&b":method"[..], method.as_bytes()),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", path.as_bytes()),
    ];
    if method == "POST" {
        headers.push((b"content-type", media.as_bytes()));
        headers.push((b"content-length", length.as_bytes()));
    }
    let mut section = Vec::new();
    qpack::encode_field_section(&mut section, headers);
    let mut request = Vec::new();
    h3::encode_frame(&mut request, h3::FRAME_HEADERS, &section);
    if method == "POST" {
        h3::encode_frame(&mut request, h3::FRAME_DATA, body);
    }
    request
}

pub(super) fn h3_post(path: &str, query: &[u8]) -> Vec<u8> {
    h3_request("POST", path, DNS_MEDIA_TYPE, query)
}

pub(super) fn self_signed_alpn(alpn: Vec<Vec<u8>>) -> (ServerConfig, Arc<TrustStore>) {
    let (certs, key) = onetdns_transport::self_signed_material("dns.test").unwrap();
    let cert_der = certs[0].clone();
    let key_der = key.clone();
    let trust = Arc::new(TrustStore::from_ders([cert_der.as_slice()]));
    let cfg = ServerConfig::from_pkcs8(cert_der, &key_der)
        .unwrap()
        .with_alpn(alpn);
    (cfg, trust)
}

pub(super) fn http_service(handler: Arc<NativeServer>, oblivious: ObliviousDoh) -> HttpService {
    HttpService {
        handler,
        path: "/dns-query".into(),
        oblivious: Arc::new(oblivious),
    }
}

pub(super) fn doh_in_bhttp<'a>(method: &'a [u8], path: &'a [u8], query: &'a [u8]) -> Bhttp<'a> {
    let dns = (&b"content-type"[..], &b"application/dns-message"[..]);
    Bhttp {
        control: Control::Request {
            method,
            scheme: b"https",
            authority: b"dns.test",
            path,
        },
        fields: (method == b"POST").then_some(dns).into_iter().collect(),
        content: query.into(),
    }
}

pub(super) fn answer_in_bhttp(client: &PendingRequest, sealed: &[u8]) -> (u16, Vec<u8>) {
    let plaintext = client.open_response(sealed).unwrap();
    assert_eq!(plaintext.len() % 468, 0, "답의 크기가 드러납니다");
    let response = Bhttp::decode(&plaintext).unwrap();
    let Control::Response(status) = response.control else {
        panic!("요청이 답으로 왔습니다");
    };
    (status, response.content.into_owned())
}

pub(super) fn h3_frames(mut stream: &[u8]) -> Vec<(u64, &[u8])> {
    let mut frames = Vec::new();
    while !stream.is_empty() {
        let (kind, at) = varint::read(stream).expect("프레임 종류가 없습니다");
        let (len, more) = varint::read(&stream[at..]).expect("프레임 길이가 없습니다");
        let (payload, rest) = stream[at + more..].split_at(len as usize);
        frames.push((kind, payload));
        stream = rest;
    }
    frames
}

pub(super) fn h3_parts(stream: &[u8]) -> (Fields, Vec<u8>) {
    let mut fields = Fields::default();
    let mut body = Vec::new();
    for (kind, payload) in h3_frames(stream) {
        match kind {
            h3::FRAME_HEADERS => {
                qpack::decode(payload, &mut fields, |_| true).expect("응답 헤더를 읽지 못했습니다");
            }
            h3::FRAME_DATA => body.extend_from_slice(payload),
            _ => {}
        }
    }
    (fields, body)
}

pub(super) fn h3_response(stream: &[u8]) -> (String, Option<Message>) {
    let (fields, body) = h3_parts(stream);
    let status = fields.get(b":status").unwrap_or_default();
    let status = String::from_utf8_lossy(status).into_owned();
    let answer = (!body.is_empty()).then(|| Message::parse(&body).unwrap());
    (status, answer)
}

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

    pub(super) fn hears(&mut self, wait: Duration) -> bool {
        let now = self.start.elapsed().as_millis() as u64;
        self.conn.set_now(now);
        self.conn.on_timeout(now);
        let mut datagram = Vec::new();
        while self.conn.next_datagram(&mut datagram) {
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

    pub(super) fn sealed(&mut self, data: &[u8]) -> Vec<u8> {
        let mut records = Vec::new();
        self.tls.seal(data, &mut records).unwrap();
        records
    }

    pub(super) fn send_raw(&mut self, records: &[u8]) {
        self.stream.write_all(records).unwrap();
    }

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
