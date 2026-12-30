//! A listener for one TLS protocol, and clients for it.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use onetdns_core::memory::{Budget, Holder};
use onetdns_core::poll::Poller;
use onetdns_core::{test_alloc, upstream, BlockResponse, MutexExt, SnapshotCell};
use onetdns_filter::{build_from_str, SharedFilter};
use onetdns_forward::Forwarder;
use onetdns_proto::{Message, Name, RecordType, Writer};
use onetdns_runtime::stream::{
    PlainDns, Service, StreamConfig, StreamListener, Streams, TestSession,
};
use onetdns_runtime::{Handler, Lane, LaneDisposition, Now, RequestCtx, Tag};
use onetdns_security::IpAcl;
use onetdns_tls::aead::{Aead, AeadKey};
use onetdns_tls::{
    client_handshake, ClientConfig, InsecureVerifier, ServerConfig, TlsConnection, TlsError,
};

use super::tls::{Protocol, TlsService};
use crate::native::{NativeBackend, NativeServer};
use crate::testing::upstream_answering;

pub(super) const ANSWER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(9, 9, 9, 9);

/// As large as the listeners share, for one test alone.
pub(super) fn quic_budget() -> Arc<Budget> {
    Arc::new(Budget::new(Holder::QuicConnections.bytes()))
}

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

pub(super) fn listen_with(
    tls: ServerConfig,
    protocol: impl Protocol,
    handler: Arc<NativeServer>,
) -> StreamListener {
    listen_to(tls_service(tls, protocol, handler.clone()), handler)
}

pub(super) fn tls_service<P: Protocol>(
    tls: ServerConfig,
    protocol: P,
    handler: Arc<NativeServer>,
) -> TlsService<P> {
    TlsService {
        tls: Arc::new(SnapshotCell::new(Arc::new(tls))),
        handler,
        protocol: Arc::new(protocol),
    }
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
pub(super) fn session_with(
    tls: ServerConfig,
    protocol: impl Protocol,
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
    let config = StreamConfig {
        loops: 1,
        pin_cores: false,
        ..Default::default()
    };
    let streams = Streams::start(Arc::new(handler), &config).unwrap();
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
        let stream = upstream::connect(weighed.addr(), source, Duration::from_secs(10)).unwrap();
        rest(patient(stream.try_clone().unwrap()))
    };
    let _first = client(1);
    let before = weigh();
    // Seventeen are open then, and a table that doubles has room for 32.
    let clients: Vec<C> = (2..17).map(client).collect();
    (weigh() - before) as usize / clients.len()
}

/// What keys for AES-256 take over those for AES-128, which these clients come to use, with
/// secrets as long as SHA-384.
pub(super) fn larger_keys() -> usize {
    let key = |aead, bytes| AeadKey::new(aead, bytes).unwrap().heap_bytes();
    let larger = key(Aead::Aes256Gcm, &[0; 32]) - key(Aead::Aes128Gcm, &[0; 16]);
    2 * (larger + 16)
}

pub(super) fn listen_to(service: impl Service, handler: Arc<dyn Handler>) -> StreamListener {
    listen_on(TcpListener::bind("127.0.0.1:0").unwrap(), service, handler)
}

pub(super) fn listen_on(
    socket: TcpListener,
    service: impl Service,
    handler: Arc<dyn Handler>,
) -> StreamListener {
    let config = StreamConfig {
        loops: 1,
        pin_cores: false,
        ..Default::default()
    };
    let streams = Streams::start(handler, &config).unwrap();
    streams.listen(vec![socket], service).unwrap()
}

pub(super) fn listen(protocol: impl Protocol, handler: Arc<NativeServer>) -> StreamListener {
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
