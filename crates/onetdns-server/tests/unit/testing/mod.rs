pub mod allocations;

use super::*;

use std::net::{Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use onetdns_config::Config;
use onetdns_core::test_sockets::upstream_answering;
use onetdns_core::test_time::WAIT;
use onetdns_core::{BlockResponse, ClientInfo, IpNet, RateDecision, RateLimiter};
use onetdns_filter::BlockEngine;
use onetdns_forward::Forwarder;
use onetdns_proto::{Name, RData, Record, RecordType, Writer};
use onetdns_resolver::alone::alone;
use onetdns_resolver::answer::base_response;
use onetdns_resolver::backend::Base;
use onetdns_resolver::chain::Chain;
use onetdns_resolver::net::LaneNet;
use onetdns_resolver::testing::{
    local_recursor_within, over, zone_layer, ClientRoute, Over, Resolver,
};
use onetdns_runtime::{
    Asker, LaneDisposition, LaneSink, Now, Relay, RequestCtx, Tag, Transport as RtTransport,
};
use onetdns_security::IpAcl;
use onetdns_tls::TrustStore;
use onetdns_zones::secondary::NotifySources;
use onetdns_zones::{AuthoritySettings, NotifyKick};

use crate::authority::asks_transfer;
use crate::edns::parse_request;
use crate::observe::QueryLog;
use crate::wire::{Checked, Conditions};

pub use onetdns_resolver::testing::{
    forwarding_to, parity_answer, q, recursion, spawn_parity_authority,
};

pub fn mock_upstream() -> SocketAddr {
    upstream_answering(Ipv4Addr::new(7, 7, 7, 7))
}

pub fn server(block_list: &str) -> NativeServer {
    server_over(block_list, forwarding_to(mock_upstream()))
}

pub fn server_over(block_list: &str, chains: impl Into<Chains>) -> NativeServer {
    let engine = onetdns_filter::build_from_str(block_list, "", BlockResponse::NxDomain);
    NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(engine)),
        chains,
        60,
    )
    .with_features(recursive())
}

pub fn client_route(nets: Vec<IpNet>, ids: Vec<String>, chain: impl Into<Chain>) -> ClientRoute {
    ClientRoute {
        nets,
        ids,
        chain: Some(chain.into()),
    }
}

pub fn decide(server: &NativeServer, action: onetdns_policy::Action) {
    let rules = vec![onetdns_policy::Rule::new(action)];
    let rules = onetdns_policy::RuleEngine::new(rules).unwrap();
    let engine = onetdns_policy::PolicyEngine::new(rules, vec![]);
    server.policy.store(Arc::new(engine));
}

pub fn recursive() -> NativeFeatures {
    NativeFeatures {
        recursion_offered: true,
        ..NativeFeatures::default()
    }
}

impl NativeServer {
    pub fn over(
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

    pub fn set_acl(&self, acl: IpAcl) {
        update_features(self, |features| features.admission.acl = Arc::new(acl));
    }

    pub fn set_limiters(&self, limiters: Vec<Arc<dyn RateLimiter>>) {
        update_features(self, |features| features.admission.limiters = limiters);
    }

    pub fn relay_to(&self, cfg: &Config, trust: &Arc<TrustStore>) {
        let relays = Relays::new(cfg, || trust);
        update_features(self, |features| features.relays = Arc::new(relays));
    }

    pub fn behind(self, acl: IpAcl) -> Self {
        self.set_acl(acl);
        self
    }

    pub fn limited_by(self, limiters: Vec<Arc<dyn RateLimiter>>) -> Self {
        self.set_limiters(limiters);
        self
    }

    pub fn with_features(self, features: NativeFeatures) -> Self {
        update_features(&self, |now| {
            *now = NativeFeatures {
                admission: now.admission.clone(),
                chains: now.chains.clone(),
                ..features
            };
        });
        self
    }

    pub fn edit_authority(&self, edit: impl FnOnce(&mut AuthoritySettings)) {
        self.zones.settings.update(|current| {
            let mut next = current.clone();
            edit(&mut next);
            next
        });
    }

    pub fn with_xfr(
        mut self,
        store: Arc<SnapshotCell<onetdns_authority::ZoneStore>>,
        allow: Vec<IpNet>,
    ) -> Self {
        self.zones.store = store;
        self.edit_authority(|a| a.xfr_allow = onetdns_core::NetIndex::new(&allow));
        self
    }

    pub fn with_notify_secondaries(
        mut self,
        secondaries: Vec<(Name, std::net::IpAddr, Option<Name>)>,
        kick: Arc<NotifyKick>,
    ) -> Self {
        self.edit_authority(|a| a.notify = NotifySources::new(secondaries, []));
        self.zones.kick = kick;
        self
    }

    pub fn with_tsig(self, keys: Vec<onetdns_dnssec::tsig::TsigKey>, required: bool) -> Self {
        self.edit_authority(|a| {
            a.tsig_keys = keys.into_iter().collect();
            a.xfr_tsig_required = required;
        });
        self
    }
}

pub fn taken(kick: &NotifyKick) -> std::collections::HashSet<Name> {
    kick.take(&Arc::new(onetdns_core::poll::Waker::new().unwrap()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireDisposition {
    Respond,
    Fallback,
}

impl NativeServer {
    pub fn handle(&self, request: &Message, ctx: &RequestCtx) -> Option<Message> {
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

    pub fn handle_wire(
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

    pub fn answer_packet(&self, packet: &[u8], ctx: &RequestCtx, out: &mut Writer, now: Now) {
        let under = self.conditions();
        if let Err(passed) = self.answer_wire(&under, packet, ctx, now, out) {
            self.answer_parsed(&under, passed, packet, ctx, out, now);
        }
    }

    pub(crate) fn answer_parsed(
        &self,
        under: &Conditions,
        passed: Checked,
        packet: &[u8],
        ctx: &RequestCtx,
        out: &mut Writer,
        now: Now,
    ) {
        let request = parse_request(packet, ctx.transport).unwrap();
        let log = QueryLog::until_sent(self.events(), now.instant);
        let reply = alone(&self.blocking, async |net| {
            let cx = Cx { net, log: &log };
            self.answer(&cx, under, passed, &request, ctx).await
        });
        let reply = reply.unwrap().expect("답을 받을 클라이언트의 질의");
        log.sent(self.write_reply(&request, ctx.transport, &reply, under.tag(), out));
    }

    pub fn send_transfer(
        &self,
        request: &Message,
        ctx: &RequestCtx,
        emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> bool {
        let packet = request.try_encode().unwrap();
        let mut out = Writer::new();
        onetdns_runtime::Handler::transfer(self, &packet, ctx, Instant::now(), &mut out, emit)
    }

    pub fn handle_multi(&self, request: &Message, ctx: &RequestCtx) -> Option<Vec<Message>> {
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

    pub fn handle_unparsable(&self, packet: &[u8], ctx: &RequestCtx) -> Option<Message> {
        let error = Message::parse(packet).expect_err("해석되지 않을 질의");
        let mut out = Writer::with_limit(onetdns_runtime::NON_EDNS_UDP_MAX);
        self.refuse_unreadable(packet, ctx, &error, &mut out);
        let answered = !out.buf.is_empty();
        answered.then(|| Message::parse(&out.buf).unwrap())
    }
}

pub fn update_features(server: &NativeServer, update: impl FnOnce(&mut NativeFeatures)) {
    let mut features = (*server.features.load()).clone();
    update(&mut features);
    server.features.store(Arc::new(features));
}

pub fn shared_filter(filter: SnapshotCell<BlockEngine>) -> Arc<SnapshotCell<BlockEngine>> {
    Arc::new(filter)
}

pub fn ctx<'a>() -> RequestCtx<'a> {
    RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    }
}

pub fn tcp_ctx<'a>() -> RequestCtx<'a> {
    RequestCtx {
        transport: RtTransport::Do53Tcp,
        ..ctx()
    }
}

pub struct TestLane<'a> {
    pub lane: Box<dyn onetdns_runtime::Lane + 'a>,
    pub net: Rc<LaneNet<'a>>,
    poller: &'a onetdns_core::poll::Poller,
    pub writer: Writer,
    pub out: Outbox,
}

#[derive(Default)]
pub struct Outbox {
    pub sent: Vec<Message>,
    pub last: Vec<u8>,
    pub relayed: Vec<String>,
    pub silent: usize,
    pub waiting: usize,
}

impl LaneSink for Outbox {
    fn answer(&mut self, _: &Asker, wire: &mut Vec<u8>) {
        self.waiting -= 1;
        self.keep(wire);
    }
}

impl Outbox {
    fn keep(&mut self, wire: &[u8]) {
        self.last = wire.to_vec();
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
    pub fn new(server: &'a NativeServer, poller: &'a onetdns_core::poll::Poller) -> Self {
        let net = Rc::new(LaneNet::new(poller, &server.blocking));
        TestLane {
            lane: Box::new(crate::lane::open(server, net.clone())),
            net,
            poller,
            writer: Writer::new(),
            out: Outbox::default(),
        }
    }

    pub fn submit(&mut self, request: &Message) -> LaneDisposition {
        self.submit_from(request, &ctx())
    }

    pub fn submit_from(&mut self, request: &Message, ctx: &RequestCtx) -> LaneDisposition {
        self.submit_packet(&request.try_encode().unwrap(), ctx)
    }

    pub fn submit_packet(&mut self, packet: &[u8], ctx: &RequestCtx) -> LaneDisposition {
        let (now, tag) = (Now::read(), Tag::default());
        self.round(|lane, out| lane.submit(packet, ctx, tag, now.instant, now, out))
    }

    pub fn relay(&mut self, relay: Relay<'_>, ctx: &RequestCtx) -> LaneDisposition {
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

    pub fn pass_to(&mut self, instant: Instant) {
        let now = Now {
            instant,
            ..Now::read()
        };
        while self.lane.next_wake().is_some_and(|due| due <= instant) {
            self.lane.advance(&[], now, &mut self.writer, &mut self.out);
        }
    }

    pub fn finish(&mut self) {
        self.run_until(|lane| lane.out.waiting == 0);
    }

    pub fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + WAIT;
        let mut ready = Vec::new();
        loop {
            let now = Now::read();
            self.lane
                .advance(&ready, now, &mut self.writer, &mut self.out);
            if done(self) {
                return;
            }
            let now = now.instant;
            assert!(now < deadline, "레인이 질의를 끝내지 않았습니다");
            let wake = self.lane.next_wake().unwrap_or(deadline).min(deadline);
            let timeout = wake.saturating_duration_since(now);
            self.poller.wait(&mut ready, Some(timeout)).unwrap();
        }
    }
}

pub fn negative_soa_ttl(message: &Message) -> u32 {
    message
        .authorities
        .iter()
        .find(|record| record.rtype == RecordType::SOA)
        .expect("합성 부정 응답 SOA")
        .ttl
}

pub struct ShapedAnswer;

impl Resolver for ShapedAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let q = request.question.as_ref()?;
        let mut response = base_response(request);
        match q.name.to_ascii_lower().as_str() {
            "nodata.example" => response.authorities.push(Record::new(
                Name::from_str("example.").unwrap(),
                60,
                RData::soa(onetdns_proto::Soa {
                    mname: Name::from_str("ns.example.").unwrap(),
                    rname: Name::from_str("hostmaster.example.").unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86_400,
                    minimum: 60,
                }),
            )),
            "multi.example" => {
                for last in [10u8, 11, 12] {
                    response.answers.push(Record::new(
                        q.name.clone(),
                        60,
                        RData::A(Ipv4Addr::new(192, 0, 2, last)),
                    ));
                }
            }
            "alias.example" => {
                let target = Name::from_str("target.example.").unwrap();
                response.answers.push(Record::new(
                    q.name.clone(),
                    60,
                    RData::Cname(target.clone()),
                ));
                response.answers.push(Record::new(
                    target,
                    60,
                    RData::A(Ipv4Addr::new(192, 0, 2, 20)),
                ));
            }
            _ => response.answers.push(Record::new(
                q.name.clone(),
                60,
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            )),
        }
        Some(response)
    }
}

pub fn shaped_server(with_wire: bool) -> NativeServer {
    let layer = over(
        Arc::new(ShapedAnswer),
        onetdns_resolver::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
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

pub fn big_zone_store(n: usize) -> Arc<SnapshotCell<onetdns_authority::ZoneStore>> {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parity {
    Recurse,
    Forward,
}

pub fn parity_server_with(
    authority: SocketAddr,
    parity: Parity,
    timeout: Duration,
) -> NativeServer {
    let base = match parity {
        Parity::Recurse => {
            let recursor = local_recursor_within(authority, timeout);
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
            onetdns_resolver::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
        ),
        60,
    )
}

pub fn parity_server_recording(
    authority: SocketAddr,
    parity: Parity,
    timeout: Duration,
) -> (NativeServer, onetdns_control::Stats) {
    let (recorder, stats) = querylog_recorder();
    let server = parity_server_with(authority, parity, timeout);
    (server.with_recorder(Some(recorder)), stats)
}

#[derive(Default)]
pub struct CountingLimiter(pub AtomicUsize);

impl RateLimiter for CountingLimiter {
    fn check(&self, _client: &ClientInfo) -> RateDecision {
        self.0.fetch_add(1, Ordering::Relaxed);
        RateDecision::Permit
    }

    fn refund(&self, _client: &ClientInfo) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct AlwaysThrottle;

impl RateLimiter for AlwaysThrottle {
    fn check(&self, _client: &ClientInfo) -> RateDecision {
        RateDecision::Throttle
    }

    fn refund(&self, _client: &ClientInfo) {}
}

pub struct FixedAnswer;

impl Resolver for FixedAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let mut response = base_response(request);
        let name = request.asked().name.clone();
        response
            .answers
            .push(Record::new(name, 300, RData::A(Ipv4Addr::new(1, 2, 3, 4))));
        Some(response)
    }
}

pub fn zone_server(origin: &str, text: &str) -> NativeServer {
    let zone = onetdns_authority::parse_zone(text, origin);
    server_over("", over(Arc::new(FixedAnswer), zone_layer(zone)))
}

pub fn fixed_answer_cache() -> Over<onetdns_resolver::cache::CacheLayer> {
    let layer = onetdns_resolver::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400);
    over(Arc::new(FixedAnswer), layer)
}

pub fn querylog_recorder() -> (onetdns_control::Recorder, onetdns_control::Stats) {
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

pub fn wait_for_event(stats: &onetdns_control::Stats, name: &str) -> onetdns_control::QueryEvent {
    let deadline = Instant::now() + WAIT;
    loop {
        let found = stats
            .recent(8)
            .into_iter()
            .find(|event| event.name.as_ref().map(Name::to_string).as_deref() == Some(name));
        if let Some(event) = found {
            return event;
        }
        assert!(Instant::now() < deadline, "{name} 의 질의 기록이 없습니다");
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub fn video_names() -> Arc<onetdns_proto::suffix_map::SuffixSet> {
    Arc::new(onetdns_resolver::layers::tracked_domains(&["video.example".to_string()]).unwrap())
}

pub fn lan_lease_scope() -> onetdns_resolver::layers::LeaseNameScope {
    onetdns_resolver::layers::LeaseNameScope::new(
        "lan",
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    )
    .unwrap()
}
