use super::*;
use crate::native::handler::asks_transfer;
use crate::native::net::LaneNet;
use crate::native::observe::QueryLog;
use crate::native::response::base_response;
use crate::resolver::chain::Chain;
use crate::resolver::testing::{over, zone_layer, ClientRoute, Over, Resolver};
use crate::testing::upstream_answering;
use onetdns_config::Config;
use onetdns_core::test_sockets::udp_server;
use onetdns_core::{BlockResponse, ClientInfo, RateDecision, RateLimiter};
use onetdns_filter::BlockEngine;
use onetdns_forward::Forwarder;
use onetdns_proto::Record as ApRecord;
use onetdns_proto::{Edns, RData as ApRData, RecordType, ResponseCode, Writer};
use onetdns_recurse::Recursor;
use onetdns_runtime::{
    Asker, LaneDisposition, LaneSink, Now, Relay, RequestCtx, Tag, Transport as RtTransport,
};
use onetdns_security::IpAcl;
use onetdns_tls::TrustStore;
use std::net::{Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

pub(super) fn mock_upstream() -> SocketAddr {
    upstream_answering(Ipv4Addr::new(7, 7, 7, 7))
}

pub(super) fn server(block_list: &str) -> NativeServer {
    server_over(block_list, forwarding_to(mock_upstream()))
}

pub(crate) fn server_over(block_list: &str, chains: impl Into<Chains>) -> NativeServer {
    let engine = onetdns_filter::build_from_str(block_list, "", BlockResponse::NxDomain);
    NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(engine)),
        chains,
        60,
    )
    .with_features(recursive())
}

pub(crate) fn forwarding_to(upstream: SocketAddr) -> Base {
    Forwarder::new(vec![upstream], Duration::from_secs(2)).into()
}

pub(super) fn client_route(
    nets: Vec<IpNet>,
    ids: Vec<String>,
    chain: impl Into<Chain>,
) -> ClientRoute {
    ClientRoute {
        nets,
        ids,
        chain: Some(chain.into()),
    }
}

pub(super) fn decide(server: &NativeServer, action: onetdns_policy::Action) {
    let rules = vec![onetdns_policy::Rule::new(action)];
    let rules = onetdns_policy::RuleEngine::new(rules).unwrap();
    let engine = onetdns_policy::PolicyEngine::new(rules, vec![]);
    server.policy.store(Arc::new(engine));
}

pub(super) fn recursive() -> NativeFeatures {
    NativeFeatures {
        recursion_offered: true,
        ..NativeFeatures::default()
    }
}

impl NativeServer {
    pub(crate) fn over(
        filter: Arc<SnapshotCell<BlockEngine>>,
        chains: impl Into<Chains>,
        block_ttl: u32,
    ) -> Self {
        let features = NativeFeatures {
            admission: Admission {
                acl: Arc::new(IpAcl::allow_all()),
                limiters: vec![],
            },
            chains: Arc::new(chains.into()),
            ..NativeFeatures::default()
        };
        Self::new(filter, features, block_ttl)
    }

    pub(crate) fn set_acl(&self, acl: IpAcl) {
        update_features(self, |features| features.admission.acl = Arc::new(acl));
    }

    pub(crate) fn set_limiters(&self, limiters: Vec<Arc<dyn RateLimiter>>) {
        update_features(self, |features| features.admission.limiters = limiters);
    }

    pub(crate) fn relay_to(&self, cfg: &Config, trust: &Arc<TrustStore>) {
        let relays = Relays::new(cfg, || trust);
        update_features(self, |features| features.relays = Arc::new(relays));
    }

    pub(crate) fn behind(self, acl: IpAcl) -> Self {
        self.set_acl(acl);
        self
    }

    pub(crate) fn limited_by(self, limiters: Vec<Arc<dyn RateLimiter>>) -> Self {
        self.set_limiters(limiters);
        self
    }

    pub(crate) fn with_features(self, features: NativeFeatures) -> Self {
        update_features(&self, |now| {
            *now = NativeFeatures {
                admission: now.admission.clone(),
                chains: now.chains.clone(),
                ..features
            };
        });
        self
    }

    pub(super) fn with_notify_secondaries(
        mut self,
        secondaries: Vec<(ApName, std::net::IpAddr, Option<ApName>)>,
        kick: Arc<NotifyKick>,
    ) -> Self {
        self.edit_authority(|a| a.notify = NotifySources::new(secondaries, []));
        self.notify_kick = kick;
        self
    }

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WireDisposition {
    Respond,
    Fallback,
}

impl NativeServer {
    pub(crate) fn handle(&self, request: &Message, ctx: &RequestCtx) -> Option<Message> {
        if !ctx.transport.supports_xfr() || !asks_transfer(request) {
            return self.ask(request, ctx).unwrap();
        }
        let mut first = None;
        self.send_transfer(request, ctx, &mut |wire| {
            first = Message::parse(wire).ok();
            false
        });
        first
    }

    pub(crate) fn handle_wire(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut Writer,
        now: Now,
    ) -> WireDisposition {
        match self.answer_wire(&self.conditions(), packet, ctx, now, out) {
            Ok(()) => WireDisposition::Respond,
            Err(_) => WireDisposition::Fallback,
        }
    }

    pub(super) fn answer_packet(
        &self,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut Writer,
        now: Now,
    ) {
        let under = self.conditions();
        let Err(passed) = self.answer_wire(&under, packet, ctx, now, out) else {
            return;
        };
        let request = Message::parse(packet).unwrap();
        let log = QueryLog::until_sent(self.events(), now.instant);
        let reply = alone(&self.blocking, async |net| {
            let cx = Cx { net, log: &log };
            self.answer(&cx, &under, passed, &request, ctx).await
        });
        let reply = reply.unwrap().expect("답을 받을 클라이언트의 질의");
        log.sent(self.write_reply(&request, ctx.transport, &reply, under.tag(), out));
    }

    pub(super) fn send_transfer(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> bool {
        let packet = request.try_encode().unwrap();
        let mut out = Writer::new();
        onetdns_runtime::Handler::transfer(self, &packet, ctx, Instant::now(), &mut out, emit)
    }

    pub(super) fn handle_multi(&self, request: &Message, ctx: &RequestCtx) -> Option<Vec<Message>> {
        if !asks_transfer(request) {
            return Some(vec![self.handle(request, ctx)?]);
        }
        let mut sent = Vec::new();
        let whole = self.send_transfer(request, ctx, &mut |wire| {
            sent.push(Message::parse(wire).unwrap());
            true
        });
        whole.then_some(sent)
    }

    pub(super) fn handle_unparsable(&self, packet: &[u8], ctx: &RequestCtx) -> Option<Message> {
        let error = Message::parse(packet).expect_err("해석되지 않을 질의");
        let mut out = Writer::with_limit(onetdns_runtime::NON_EDNS_UDP_MAX);
        self.refuse_unreadable(packet, ctx, &error, &mut out);
        let answered = !out.buf.is_empty();
        answered.then(|| Message::parse(&out.buf).unwrap())
    }
}

pub(super) fn update_features(server: &NativeServer, update: impl FnOnce(&mut NativeFeatures)) {
    let mut features = (*server.features.load()).clone();
    update(&mut features);
    server.features.store(Arc::new(features));
}

pub(super) fn shared_filter(filter: SnapshotCell<BlockEngine>) -> Arc<SnapshotCell<BlockEngine>> {
    Arc::new(filter)
}

pub(super) fn ctx<'a>() -> RequestCtx<'a> {
    RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    }
}

pub(super) fn tcp_ctx<'a>() -> RequestCtx<'a> {
    RequestCtx {
        transport: RtTransport::Do53Tcp,
        ..ctx()
    }
}

pub(crate) struct TestLane<'a> {
    pub(super) lane: Box<dyn onetdns_runtime::Lane + 'a>,
    pub(crate) net: Rc<LaneNet<'a>>,
    poller: &'a onetdns_core::poll::Poller,
    pub(super) writer: Writer,
    pub(crate) out: Outbox,
}

#[derive(Default)]
pub(crate) struct Outbox {
    pub(crate) sent: Vec<Message>,
    pub(super) relayed: Vec<String>,
    pub(super) silent: usize,
    pub(super) waiting: usize,
}

impl LaneSink for Outbox {
    fn answer(&mut self, _: &Asker, wire: &mut Vec<u8>) {
        self.waiting -= 1;
        self.keep(wire);
    }
}

impl Outbox {
    fn keep(&mut self, wire: &[u8]) {
        if wire.is_empty() {
            self.silent += 1;
        } else if wire.starts_with(b"HTTP/1.1 ") {
            self.relayed.push(String::from_utf8_lossy(wire).into());
        } else {
            self.sent
                .push(Message::parse(wire).expect("레인이 보낸 답"));
        }
    }
}

impl<'a> TestLane<'a> {
    pub(crate) fn new(server: &'a NativeServer, poller: &'a onetdns_core::poll::Poller) -> Self {
        let net = Rc::new(LaneNet::new(poller, &server.blocking));
        TestLane {
            lane: Box::new(crate::native::lane::open(server, net.clone())),
            net,
            poller,
            writer: Writer::new(),
            out: Outbox::default(),
        }
    }

    pub(crate) fn submit(&mut self, request: &Message) -> LaneDisposition {
        self.submit_from(request, &ctx())
    }

    pub(super) fn submit_from(&mut self, request: &Message, ctx: &RequestCtx) -> LaneDisposition {
        self.submit_packet(&request.try_encode().unwrap(), ctx)
    }

    pub(super) fn submit_packet(&mut self, packet: &[u8], ctx: &RequestCtx) -> LaneDisposition {
        let (now, tag) = (Now::read(), Tag::default());
        self.round(|lane, out| lane.submit(packet, ctx, tag, now.instant, now, out))
    }

    pub(super) fn relay(&mut self, relay: Relay<'_>, ctx: &RequestCtx) -> LaneDisposition {
        let (now, tag) = (Now::read(), Tag::default());
        self.round(|lane, out| lane.relay(relay, ctx, tag, now, out))
    }

    fn round(
        &mut self,
        ask: impl FnOnce(&mut dyn onetdns_runtime::Lane, &mut Writer) -> LaneDisposition,
    ) -> LaneDisposition {
        self.writer.clear();
        self.lane.begin_round();
        let disposition = ask(&mut *self.lane, &mut self.writer);
        self.lane.end_round();
        match disposition {
            LaneDisposition::Respond => self.out.keep(&self.writer.buf),
            LaneDisposition::Submitted => self.out.waiting += 1,
            LaneDisposition::Full | LaneDisposition::Transfer => {}
        }
        disposition
    }

    pub(crate) fn finish(&mut self) {
        self.run_until(|lane| lane.out.waiting == 0);
    }

    pub(crate) fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut ready = Vec::new();
        loop {
            let now = Now::read();
            self.lane
                .advance(&ready, now, &mut self.writer, &mut self.out);
            if done(self) {
                return;
            }
            let now = now.instant;
            assert!(now < deadline, "레인이 5초 안에 질의를 끝내지 않았습니다");
            let wake = self.lane.next_wake().unwrap_or(deadline).min(deadline);
            let timeout = wake.saturating_duration_since(now);
            self.poller.wait(&mut ready, Some(timeout)).unwrap();
        }
    }
}

pub(crate) fn q(name: &str) -> Message {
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
    let layer = over(
        Arc::new(ShapedAnswer),
        crate::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
    );
    let server = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        layer,
        60,
    );
    update_features(&server, |features| features.wire.lanes.wire = with_wire);
    server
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

pub(crate) fn spawn_parity_authority() -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), parity_answer)
}

pub(super) fn parity_answer(request: &Message) -> Option<Message> {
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
        "v4only" if question.qtype == RecordType::AAAA => response.authorities.push(soa),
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
pub(super) enum Parity {
    Recurse,
    Forward,
}

pub(crate) fn recursion(
    recursor: Recursor,
    ns_rpz: Option<Arc<SnapshotCell<BlockEngine>>>,
) -> Arc<Recursion> {
    Arc::new(Recursion {
        recursor,
        ns_rpz,
        block_ttl: Arc::new(AtomicU32::new(60)),
        local_ttl: Arc::new(AtomicU32::new(60)),
    })
}

pub(crate) fn ruled(answer: impl Fn(&Message) -> Message + Send + 'static) -> Base {
    let name_server = udp_server(([127, 0, 0, 1], 0), move |request| {
        let mut answer = answer(request);
        answer.header.authoritative = true;
        answer
    });
    let mut parts = onetdns_filter::EngineParts::default();
    onetdns_filter::parse_rpz_text("32.1.0.0.127.rpz-nsip CNAME rpz-drop.", &mut parts);
    let engine = BlockEngine::new(parts, BlockResponse::NxDomain);
    let recursor = Recursor::new(vec![name_server], Duration::from_secs(2))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let rules = shared_filter(SnapshotCell::from_pointee(engine));
    Base::Recurse(recursion(recursor, Some(rules)))
}

pub(super) fn parity_server_with(authority: SocketAddr, parity: Parity) -> NativeServer {
    let timeout = Duration::from_millis(800);
    let base = match parity {
        Parity::Recurse => {
            let recursor = Recursor::new(vec![authority], timeout)
                .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
            Base::Recurse(recursion(recursor, None))
        }
        Parity::Forward => Forwarder::new(vec![authority], timeout).into(),
    };
    NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(BlockEngine::empty(
            BlockResponse::NxDomain,
        ))),
        over(
            base,
            crate::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
        ),
        60,
    )
}

pub(super) fn parity_server_recording(
    authority: SocketAddr,
    parity: Parity,
) -> (NativeServer, onetdns_control::Stats) {
    let (recorder, stats) = querylog_recorder();
    let server = parity_server_with(authority, parity);
    (server.with_recorder(Some(recorder)), stats)
}

#[derive(Default)]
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

pub(crate) struct AlwaysThrottle;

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

pub(super) fn zone_server(origin: &str, text: &str) -> NativeServer {
    let zone = onetdns_authority::parse_zone(text, origin);
    server_over("", over(Arc::new(FixedAnswer), zone_layer(zone)))
}

pub(super) fn fixed_answer_cache() -> Over<crate::cache::CacheLayer> {
    let layer = crate::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400);
    over(Arc::new(FixedAnswer), layer)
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

pub(super) fn video_names() -> Arc<onetdns_proto::suffix_map::SuffixSet> {
    Arc::new(crate::resolver::layers::tracked_domains(&["video.example".to_string()]).unwrap())
}

pub(super) fn lan_lease_scope() -> crate::resolver::layers::LeaseNameScope {
    crate::resolver::layers::LeaseNameScope::new(
        "lan",
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    )
    .unwrap()
}

pub(super) fn configured(extra: &str) -> crate::generation::testing::QueryHandler {
    let upstream = udp_server(([127, 0, 0, 1], 0), |request| {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let answer = match request.questions[0].qtype {
            ApRt::AAAA => ApRData::Aaaa(address.to_ipv6_mapped()),
            _ => ApRData::A(address),
        };
        crate::testing::answer_for(request, answer)
    });
    let text = format!(
        "listen = [\"127.0.0.1:1\"]\n\
         upstream_urls = [\"udp://{upstream}\"]\n\
         release_check = false\n\
         control_listen = \"127.0.0.1:2\"\n\
         block_rules = [\"||blocked.test^\"]\n\
         {extra}"
    );
    crate::generation::testing::QueryHandler::build(
        onetdns_config::Config::from_toml_str(&text).unwrap(),
    )
}
