//! Servers, queries and zones that the tests of several modules share.

use super::*;
use crate::native::response::base_response;
use onetdns_core::{BlockResponse, RateDecision};
use onetdns_filter::BlockEngine;
use onetdns_proto::{Edns, RData as ApRData, RecordType, ResponseCode};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};
use onetdns_security::IpAcl;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

pub(super) fn mock_upstream() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let mut m = base_response(&req);
                m.header.rcode = ResponseCode::NoError.0;
                if let Some(q) = req.questions.first() {
                    m.answers.push(ApRecord::new(
                        q.name.clone(),
                        60,
                        ApRData::A(Ipv4Addr::new(7, 7, 7, 7)),
                    ));
                }
                let _ = sock.send_to(&m.try_encode().unwrap(), from);
            }
        }
    });
    addr
}

pub(super) fn server(block_list: &str) -> NativeServer {
    server_with_chain(block_list, |base| base)
}

/// Includes the local-only cut that sits right before the upstream, as in real assembly; without it
/// the test would measure something else.
pub(super) fn server_with_chain(
    block_list: &str,
    wrap: impl FnOnce(Arc<dyn Resolver>) -> Arc<dyn Resolver>,
) -> NativeServer {
    let engine = onetdns_filter::build_from_str(block_list, "", BlockResponse::NxDomain);
    let base: Arc<dyn Resolver> = Arc::new(NativeBackend::forward(Forwarder::new(
        vec![mock_upstream()],
        Duration::from_secs(2),
    )));
    NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        wrap(base),
        60,
    )
    .with_features(recursive())
}

/// The features of a server that resolves names outside its zones.
pub(super) fn recursive() -> NativeFeatures {
    NativeFeatures {
        recursion_offered: true,
        ..NativeFeatures::default()
    }
}

impl NativeServer {
    pub(super) fn with_notify_secondaries(
        mut self,
        secondaries: Vec<(ApName, std::net::IpAddr, Option<ApName>)>,
        kick: Arc<NotifyKick>,
    ) -> Self {
        self.edit_authority(|a| a.notify = NotifySources::new(secondaries, []));
        self.notify_kick = kick;
        self
    }

    /// When required, unsigned requests are rejected.
    pub(super) fn with_tsig(
        self,
        keys: Vec<onetdns_dnssec::tsig::TsigKey>,
        required: bool,
    ) -> Self {
        self.edit_authority(|a| {
            a.tsig_keys = keys.into_iter().collect();
            a.xfr_tsig_required = required;
        });
        self
    }
}

pub(super) fn update_features(server: &NativeServer, update: impl FnOnce(&mut NativeFeatures)) {
    let mut features = (*server.features.load()).clone();
    update(&mut features);
    server.features.store(Arc::new(features));
}

pub(super) fn shared_filter(filter: SnapshotCell<BlockEngine>) -> Arc<SharedFilter> {
    Arc::new(SharedFilter::new(filter.load_full()))
}

pub(super) fn ctx<'a>() -> RequestCtx<'a> {
    RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    }
}

/// A lane driven as its UDP worker drives it, keeping what comes out.
#[cfg(unix)]
pub(super) struct TestLane<'a> {
    pub(super) lane: crate::native::lane::ServerLane<'a>,
    poller: &'a onetdns_core::poll::Poller,
    pub(super) out: Outbox,
}

/// What the clients got, and the queries handed to the spare workers.
#[cfg(unix)]
#[derive(Default)]
pub(super) struct Outbox {
    pub(super) sent: Vec<Message>,
    pub(super) held: Vec<(SocketAddr, Box<[u8]>, Instant)>,
}

#[cfg(unix)]
impl onetdns_runtime::LaneSink for Outbox {
    fn answer(&mut self, _client: SocketAddr, wire: &[u8]) {
        self.sent
            .push(Message::parse(wire).expect("레인이 보낸 답"));
    }

    fn hold(&mut self, client: SocketAddr, packet: Box<[u8]>, received: Instant) {
        self.held.push((client, packet, received));
    }
}

#[cfg(unix)]
impl<'a> TestLane<'a> {
    pub(super) fn new(server: &'a NativeServer, poller: &'a onetdns_core::poll::Poller) -> Self {
        TestLane {
            lane: crate::native::lane::ServerLane::new(server, poller),
            poller,
            out: Outbox::default(),
        }
    }

    pub(super) fn submit(&mut self, request: &Message) -> onetdns_runtime::LaneDisposition {
        use onetdns_runtime::{Lane, LaneDisposition, LaneSink, Now, SERVER_UDP_MAX};
        let packet = request.try_encode().unwrap();
        let mut writer = onetdns_proto::Writer::with_limit(SERVER_UDP_MAX);
        let now = Now::read();
        let disposition = self
            .lane
            .submit(&packet, &ctx(), now.instant, now, &mut writer);
        if disposition == LaneDisposition::Respond && !writer.buf.is_empty() {
            self.out.answer(ctx().src, &writer.buf);
        }
        disposition
    }

    /// Runs the lane until nothing is in flight.
    pub(super) fn finish(&mut self) {
        use onetdns_runtime::Lane;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut ready = Vec::new();
        loop {
            let now = Instant::now();
            self.lane.advance(&ready, now, &mut self.out);
            if !self.lane.busy() {
                return;
            }
            assert!(now < deadline, "레인이 5초 안에 질의를 끝내지 않았습니다");
            let wake = self.lane.next_wake().unwrap_or(deadline).min(deadline);
            let timeout = wake.saturating_duration_since(now);
            self.poller.wait(&mut ready, Some(timeout)).unwrap();
        }
    }
}

pub(super) fn q(name: &str) -> Message {
    Message::query(0x1234, ApName::from_str(name).unwrap(), RecordType::A)
}

pub(super) fn negative_soa_ttl(message: &Message) -> u32 {
    message
        .authorities
        .iter()
        .find(|record| record.rtype == RecordType::SOA)
        .expect("합성 부정 응답 SOA")
        .ttl
}

pub(super) struct ShapedAnswer;

impl Resolver for ShapedAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let q = request.questions.first()?;
        let mut response = base_response(request);
        match q.name.to_ascii_lower().as_str() {
            "nodata.example" => response.authorities.push(ApRecord::new(
                ApName::from_str("example.").unwrap(),
                60,
                ApRData::soa(onetdns_proto::Soa {
                    mname: ApName::from_str("ns.example.").unwrap(),
                    rname: ApName::from_str("hostmaster.example.").unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86_400,
                    minimum: 60,
                }),
            )),
            "multi.example" => {
                for last in [10u8, 11, 12] {
                    response.answers.push(ApRecord::new(
                        q.name.clone(),
                        60,
                        ApRData::A(Ipv4Addr::new(192, 0, 2, last)),
                    ));
                }
            }
            "alias.example" => {
                let target = ApName::from_str("target.example.").unwrap();
                response.answers.push(ApRecord::new(
                    q.name.clone(),
                    60,
                    ApRData::Cname(target.clone()),
                ));
                response.answers.push(ApRecord::new(
                    target,
                    60,
                    ApRData::A(Ipv4Addr::new(192, 0, 2, 20)),
                ));
            }
            _ => response.answers.push(ApRecord::new(
                q.name.clone(),
                60,
                ApRData::A(Ipv4Addr::new(192, 0, 2, 1)),
            )),
        }
        Some(response)
    }
}

pub(super) fn shaped_server(with_wire: bool) -> NativeServer {
    let layer = crate::cache::CacheLayer::new(Arc::new(ShapedAnswer), 64, 1, 0, 86_400, 0, 86_400);
    let cache = layer.handle();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(layer),
        60,
    );
    if with_wire {
        server.with_wire_fast_path(Some((
            crate::cache::wire::WireEntryFactory::new(0, 86_400),
            cache,
        )))
    } else {
        server
    }
}

pub(super) fn big_zone_store(n: usize) -> Arc<SnapshotCell<onetdns_authority::ZoneStore>> {
    let mut zone_text = String::from(
        "$ORIGIN big.test.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n",
    );
    for i in 0..n {
        zone_text.push_str(&format!(
            "host-{i:05}-with-a-rather-long-owner-label IN A 10.{}.{}.{}\n",
            (i >> 16) & 0xff,
            (i >> 8) & 0xff,
            i & 0xff
        ));
    }
    let zone = onetdns_authority::parse_zone(&zone_text, "big.test").unwrap();
    let zs = onetdns_authority::ZoneStore::from_iter([zone]);
    Arc::new(SnapshotCell::new(Arc::new(zs)))
}

/// Answers every name authoritatively. The few names it answers otherwise give the shapes of answer
/// the reactor lane must give as the synchronous path does.
pub(super) fn spawn_parity_authority() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let request = Message::parse(&buf[..n]).ok();
            if let Some(answer) = request.as_ref().and_then(parity_answer) {
                let _ = sock.send_to(&answer.try_encode().unwrap(), from);
            }
        }
    });
    addr
}

/// None for the name the authority is silent on, and for a query with options, which end at the
/// server under test.
fn parity_answer(request: &Message) -> Option<Message> {
    let question = request.questions.first()?;
    let options = |opt| Edns::options_in(opt).next().is_some();
    if request.opt().is_some_and(options) {
        return None;
    }
    let asked = question.name.to_ascii_lower();
    let mut response = base_response(request);
    response.header.authoritative = true;

    let name = |name: &str| ApName::from_str(name).unwrap();
    let own = |ttl, rdata| ApRecord::new(question.name.clone(), ttl, rdata);
    let address = |last| ApRData::A(Ipv4Addr::new(192, 0, 2, last));
    let foreign = |last| ApRData::A(Ipv4Addr::new(198, 51, 100, last));
    let soa = ApRData::soa(onetdns_proto::Soa {
        mname: name("ns."),
        rname: name("hostmaster."),
        serial: 1,
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 60,
    });
    let soa = ApRecord::new(ApName::root(), 60, soa);

    match asked.as_str() {
        "dead" => return None,
        "alias" => response.answers.push(own(60, ApRData::Cname(name("ok.")))),
        "alias2" => response
            .answers
            .push(own(60, ApRData::Cname(name("alias.")))),
        "nodata" => response.authorities.push(soa),
        "nx" => {
            response.header.rcode = ResponseCode::NXDomain.0;
            response.authorities.push(soa);
        }
        "servfail" | "refused" => {
            response.header.rcode = match asked.as_str() {
                "refused" => ResponseCode::Refused.0,
                _ => ResponseCode::ServFail.0,
            };
            let mut edns = Edns::default();
            let reason = [&22u16.to_be_bytes(), "reason".as_bytes()].concat();
            edns.options.push((onetdns_proto::EDE_OPTION, reason));
            response.additionals.push(edns.try_to_record().unwrap());
        }
        "extra" => {
            let bank = ApRecord::new(name("bank."), 60, foreign(66));
            response.answers.extend([own(60, address(1)), bank]);
            let server = ApRData::Ns(name("ns.evil."));
            let unrelated = ApRecord::new(name("unrelated."), 60, server);
            response.authorities.push(unrelated);
            let glue = ApRecord::new(name("ns.evil."), 60, foreign(67));
            response.additionals.push(glue);
        }
        "forgedad" => {
            response.header.authentic_data = true;
            response.answers.push(own(60, address(1)));
        }
        // One RRset whose records differ in TTL, which RFC 2181 forbids sending on.
        "mixedttl" => response
            .answers
            .extend([own(300, address(7)), own(60, address(8))]),
        _ => response.answers.push(own(60, address(1))),
    }
    Some(response)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// How the parity server resolves a miss: by recursion from the parity authority, or by forwarding
/// to it.
pub(super) enum Parity {
    Recurse,
    #[cfg_attr(not(unix), allow(dead_code))]
    Forward,
}

pub(super) fn parity_server_with(
    authority: std::net::SocketAddr,
    parity: Parity,
    with_lane: bool,
    recorder: Option<onetdns_control::Recorder>,
) -> NativeServer {
    let timeout = std::time::Duration::from_millis(800);
    let (backend, lane) = match parity {
        Parity::Recurse => {
            let recursor = Arc::new(
                onetdns_recurse::Recursor::new(vec![authority], timeout)
                    .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
            );
            let backend = NativeBackend::Recurse {
                recursor: recursor.clone(),
                ns_rpz: None,
                block_ttl: Arc::new(AtomicU32::new(60)),
                local_ttl: Arc::new(AtomicU32::new(60)),
            };
            (backend, LaneResolver::Recurse(recursor))
        }
        Parity::Forward => {
            let forwarder = Arc::new(Forwarder::new(vec![authority], timeout));
            (
                NativeBackend::Forward(forwarder.clone()),
                LaneResolver::Forward(forwarder),
            )
        }
    };
    let layer = crate::cache::CacheLayer::new(Arc::new(backend), 64, 1, 0, 86_400, 0, 86_400)
        .with_recorder(recorder);
    let cache = layer.handle();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(layer),
        60,
    );
    if with_lane {
        server.with_reactor_lane_runtime(Some(lane), cache)
    } else {
        server
    }
}

pub(super) fn parity_server_recording(
    authority: std::net::SocketAddr,
    parity: Parity,
    with_lane: bool,
) -> (NativeServer, onetdns_control::Stats) {
    let (recorder, stats) = querylog_recorder();
    let server = parity_server_with(authority, parity, with_lane, Some(recorder.clone()));
    (server.with_recorder(Some(recorder)), stats)
}

/// The tokens held: a check takes one and a refund gives it back.
pub(super) struct CountingLimiter(pub(super) AtomicUsize);

impl RateLimiter for CountingLimiter {
    fn check(&self, _client: &ClientInfo) -> RateDecision {
        self.0.fetch_add(1, Ordering::Relaxed);
        RateDecision::Permit
    }

    fn refund(&self, _client: &ClientInfo) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) struct AlwaysThrottle;

impl RateLimiter for AlwaysThrottle {
    fn check(&self, _client: &ClientInfo) -> RateDecision {
        RateDecision::Throttle
    }

    fn refund(&self, _client: &ClientInfo) {}
}

pub(super) struct FixedAnswer;

impl Resolver for FixedAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let mut response = base_response(request);
        let name = request.questions.first().unwrap().name.clone();
        response.answers.push(ApRecord::new(
            name,
            300,
            ApRData::A(Ipv4Addr::new(1, 2, 3, 4)),
        ));
        Some(response)
    }
}

pub(super) fn fixed_answer_cache() -> (Arc<dyn Resolver>, crate::cache::CacheHandle) {
    let layer = crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 64, 1, 0, 86_400, 0, 86_400);
    let handle = layer.handle();
    (Arc::new(layer), handle)
}

pub(super) fn querylog_recorder() -> (onetdns_control::Recorder, onetdns_control::Stats) {
    onetdns_control::channel(
        64,
        64,
        3600,
        onetdns_control::RecorderOpts {
            querylog: true,
            anonymize: None,
            ignored: vec![],
            stats_retention_secs: 3600,
        },
        onetdns_control::PersistOpts::default(),
    )
}

/// Events are collected on another thread.
pub(super) fn wait_for_event(
    stats: &onetdns_control::Stats,
    name: &str,
) -> onetdns_control::QueryEvent {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let found = stats
            .recent(8)
            .into_iter()
            .find(|event| event.name.as_ref().map(ApName::to_string).as_deref() == Some(name));
        if let Some(event) = found {
            return event;
        }
        assert!(Instant::now() < deadline, "{name} 의 질의 기록이 없습니다");
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn video_names() -> Arc<crate::resolver::layers::TrackedDomains> {
    Arc::new(crate::resolver::layers::TrackedDomains::new(&["video.example".to_string()]).unwrap())
}

pub(super) fn lan_lease_scope() -> crate::resolver::layers::LeaseNameScope {
    crate::resolver::layers::LeaseNameScope::new(
        "lan",
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    )
    .unwrap()
}
