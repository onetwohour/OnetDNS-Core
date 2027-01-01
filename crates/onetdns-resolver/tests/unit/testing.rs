use std::io::{Read, Write};
use std::marker::PhantomData;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::ops::Deref;
use std::rc::Rc;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use onetdns_authority::{Zone, ZoneStore};
use onetdns_core::test_sockets::udp_server;
use onetdns_core::workers::{Closures, Pool};
use onetdns_core::{BlockResponse, IpNet, MutexExt, SnapshotCell};
use onetdns_filter::BlockEngine;
use onetdns_forward::{Forwarder, Upstream};
use onetdns_proto::{Edns, Message, Name, RData, Record, RecordType, ResponseCode};
use onetdns_recurse::Recursor;

use super::dnssecfwd::ForwardValidateLayer;
use super::layers::{
    AcmeChallengeLayer, AggressiveNsecLayer, AuthorityLayer, BelowNxdomainLayer, CacheDbLayer,
    DdrLayer, DhcpDnsLayer, DynamicRecordLayer, EcsLayer, FallbackLayer, IpsetLayer,
    LocalAddressLayer, LocalOnlyLayer, NameRateLimitLayer, SplitRoutes,
};
use super::RoutePlan;
use crate::alone::alone;
use crate::answer::base_response;
use crate::backend::{Base, ForwardSlot, Recursion};
use crate::cache::CacheLayer;
use crate::chain::StubLayer;
use crate::dnssecfwd::ForwardValidationPolicy;
use crate::net::{Cx, LaneNet};
use crate::outcome::ResolveOutcome;
use crate::trace::Trace;

pub use super::chain::{Backend, Cached, Chain, Chains, Front, Recursive, Renewal, NO_ANSWER};

pub trait Resolver: Send + Sync + 'static {
    fn resolve(&self, request: &Message) -> Option<Message>;
}

impl<R: Resolver> From<Arc<R>> for Base {
    fn from(resolver: Arc<R>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let upstream = Upstream::tcp(listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for connection in listener.incoming().map_while(Result::ok) {
                let resolver = resolver.clone();
                std::thread::spawn(move || answer_with(&resolver, &connection));
            }
        });
        Forwarder::with_upstreams(vec![upstream], Duration::from_secs(30)).into()
    }
}

fn answer_with<R: Resolver>(resolver: &Arc<R>, mut connection: &TcpStream) {
    let answers = Arc::new(Mutex::new(connection.try_clone().unwrap()));
    let mut length = [0; 2];
    while connection.read_exact(&mut length).is_ok() {
        let mut packet = vec![0; u16::from_be_bytes(length).into()];
        connection.read_exact(&mut packet).unwrap();
        let (resolver, answers) = (resolver.clone(), answers.clone());
        std::thread::spawn(move || {
            let request = Message::parse(&packet).unwrap();
            let answer = resolver.resolve(&request);
            let answer = answer.map(|answer| answer.try_encode().unwrap());
            let unreadable = || [&packet[..2], &[0x80; 10]].concat();
            let answer = answer.unwrap_or_else(unreadable);
            let framed = [&(answer.len() as u16).to_be_bytes(), &answer[..]].concat();
            let _ = answers.lock_recover().write_all(&framed);
        });
    }
}

impl<R: Resolver> From<Arc<R>> for Chain {
    fn from(resolver: Arc<R>) -> Self {
        Base::from(resolver).into()
    }
}

impl From<Base> for Chain {
    fn from(base: Base) -> Self {
        match base {
            Base::Recurse(recursion) => Backend::Recurse(recursion.into()).into(),
            base => Backend::One(base).into(),
        }
    }
}

impl From<Backend> for Chain {
    fn from(backend: Backend) -> Self {
        Chain {
            cached: Arc::new(backend.into()),
            ..Chain::default()
        }
    }
}

impl<C: Into<Chain>> From<C> for Chains {
    fn from(default: C) -> Self {
        Chains::new(default.into(), Vec::new(), &[])
    }
}

pub struct ClientRoute {
    pub nets: Vec<IpNet>,
    pub ids: Vec<String>,
    pub chain: Option<Chain>,
}

pub fn routed(default: impl Into<Chain>, routes: Vec<ClientRoute>) -> Chains {
    let mut own = Vec::new();
    let plans: Vec<_> = routes
        .into_iter()
        .map(|route| RoutePlan {
            nets: route.nets,
            ids: route.ids,
            upstreams: route.chain.map(|mut chain| {
                chain.dedicated = true;
                own.push(chain);
                own.len() - 1
            }),
        })
        .collect();
    Chains::new(default.into(), own, &plans)
}

pub fn wait<T>(query: impl AsyncFnOnce(&Rc<LaneNet<'_>>) -> T) -> T {
    static BLOCKING: LazyLock<Arc<Pool<Closures>>> =
        LazyLock::new(|| Pool::new("test-blocking", Closures, usize::MAX));
    alone(&BLOCKING, query).unwrap()
}

impl Chain {
    pub fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        self.resolve_traced(request, &Trace::default())
    }

    pub fn resolve_traced(&self, request: &Message, trace: &Trace) -> ResolveOutcome {
        wait(async |net| self.resolve(&Cx { net, trace }, request).await)
    }

    pub fn resolving(&self) -> usize {
        self.cache_layer().resolving()
    }

    pub fn followed(&self) -> bool {
        self.cache_layer().followed()
    }

    fn cache_layer(&self) -> &CacheLayer {
        let cache = self.cached.cache.as_ref();
        cache.expect("캐시가 있는 체인")
    }
}

impl<L> From<Over<L>> for Chain {
    fn from(over: Over<L>) -> Self {
        over.chain
    }
}

pub struct Over<L> {
    chain: Chain,
    layer: PhantomData<fn() -> L>,
}

pub fn over<L: Placed>(below: impl Into<Chain>, layer: L) -> Over<L> {
    let mut chain = below.into();
    layer.place(&mut chain);
    Over {
        chain,
        layer: PhantomData,
    }
}

pub fn zone_over(base: impl Into<Base>) -> Cached {
    Backend::One(base.into()).into()
}

pub fn zone_layer(zones: impl IntoIterator<Item = Zone>) -> AuthorityLayer {
    let zones = ZoneStore::from_iter(zones);
    AuthorityLayer::new(Arc::new(SnapshotCell::new(Arc::new(zones))))
}

pub fn split_over(
    routes: SplitRoutes,
    forward: impl Into<Base>,
    recurse: impl Into<Base>,
) -> Chain {
    let recursor = recurse.into();
    let recurse = Recursive {
        nsec: None,
        below_nx: None,
        recursor,
    };
    let forward = ForwardSlot::new(forward);
    let split = Backend::Split {
        routes,
        forward,
        recurse,
    };
    split.into()
}

impl<L> Over<L> {
    pub fn resolve(&self, request: &Message) -> Option<Message> {
        self.resolve_outcome(request).into_response()
    }

    pub fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        self.chain.resolve_outcome(request)
    }

    pub fn resolve_traced(&self, request: &Message, trace: &Trace) -> ResolveOutcome {
        self.chain.resolve_traced(request, trace)
    }

    pub fn renew(&self, request: &Message) {
        let lead = self.chain.cache_layer().lead(request);
        let renewal = Renewal::new(self.chain.cached.clone(), request, lead);
        wait(async |net| renewal.run(net.clone()).await);
    }
}

pub struct Recursing<L, R> {
    layer: Over<L>,
    recursor: Arc<R>,
}

pub fn recursing<L: Placed, R: Resolver>(recursor: Arc<R>, layer: L) -> Recursing<L, R> {
    let layer = over(Base::from(Forwarder::new(vec![], Duration::ZERO)), layer);
    Recursing { layer, recursor }
}

impl<L: Placed, R: Resolver> Recursing<L, R> {
    pub fn resolve(&self, request: &Message) -> Option<Message> {
        let found = |request: &Message| self.recursor.resolve(request);
        let ask = |request: &Message| found(request).map_or(NO_ANSWER, ResolveOutcome::Response);
        self.resolve_with(request, ask).into_response()
    }

    pub fn resolve_with(
        &self,
        request: &Message,
        ask: impl FnOnce(&Message) -> ResolveOutcome,
    ) -> ResolveOutcome {
        let layers = recursive_in(&self.layer.chain).expect("재귀 계층");
        layers.resolve_with(request, ask)
    }
}

impl<L: Placed, R> Deref for Recursing<L, R> {
    type Target = L;

    fn deref(&self) -> &L {
        &self.layer
    }
}

impl<L: Placed> Deref for Over<L> {
    type Target = L;

    fn deref(&self) -> &L {
        L::find(&self.chain).expect("체인에 올린 계층")
    }
}

pub trait Placed: Sized {
    fn place(self, chain: &mut Chain);

    fn find(chain: &Chain) -> Option<&Self>;
}

fn front(chain: &mut Chain) -> &mut Front {
    Arc::get_mut(&mut chain.front).expect("아직 나누지 않은 체인")
}

fn cached(chain: &mut Chain) -> &mut Cached {
    Arc::get_mut(&mut chain.cached).expect("아직 나누지 않은 체인")
}

fn recursive(chain: &mut Chain) -> &mut Recursive {
    let backend = &mut cached(chain).source.backend;
    if let Backend::One(base) = backend {
        *backend = Backend::Recurse(Recursive {
            nsec: None,
            below_nx: None,
            recursor: base.clone(),
        });
    }
    match backend {
        Backend::Recurse(recursive) => recursive,
        _ => panic!("재귀 계층은 업스트림 하나 위에만 올립니다"),
    }
}

fn recursive_in(chain: &Chain) -> Option<&Recursive> {
    match &chain.cached.source.backend {
        Backend::Recurse(recursive) => Some(recursive),
        _ => None,
    }
}

macro_rules! placed {
    ($($layer:ty: $place:expr, $find:expr;)+) => {$(
        impl Placed for $layer {
            fn place(self, chain: &mut Chain) {
                let slot: fn(&mut Chain) -> &mut Option<Self> = $place;
                *slot(chain) = Some(self);
            }

            fn find(chain: &Chain) -> Option<&Self> {
                let slot: fn(&Chain) -> Option<&Self> = $find;
                slot(chain)
            }
        }
    )+};
}

placed! {
    DynamicRecordLayer: |c| &mut front(c).dynamic, |c| c.front.dynamic.as_ref();
    DdrLayer: |c| &mut front(c).ddr, |c| c.front.ddr.as_ref();
    AcmeChallengeLayer: |c| &mut front(c).acme, |c| c.front.acme.as_ref();
    AuthorityLayer: |c| &mut front(c).authority, |c| c.front.authority.as_ref();
    IpsetLayer: |c| &mut front(c).ipset, |c| c.front.ipset.as_ref();
    DhcpDnsLayer: |c| &mut front(c).dhcp, |c| c.front.dhcp.as_ref();
    StubLayer: |c| &mut front(c).stubs, |c| c.front.stubs.as_ref();
    NameRateLimitLayer: |c| &mut front(c).name_rate, |c| c.front.name_rate.as_ref();
    LocalAddressLayer: |c| &mut c.local_address, |c| c.local_address.as_ref();
    CacheLayer: |c| &mut cached(c).cache, |c| c.cached.cache.as_ref();
    EcsLayer: |c| &mut cached(c).source.ecs, |c| c.cached.source.ecs.as_ref();
    CacheDbLayer: |c| &mut cached(c).source.shared, |c| c.cached.source.shared.as_ref();
    ForwardValidateLayer: |c| &mut cached(c).source.validation,
        |c| c.cached.source.validation.as_ref();
    FallbackLayer: |c| &mut cached(c).source.fallback, |c| c.cached.source.fallback.as_ref();
    LocalOnlyLayer: |c| &mut cached(c).source.local_only,
        |c| c.cached.source.local_only.as_ref();
    AggressiveNsecLayer: |c| &mut recursive(c).nsec, |c| recursive_in(c)?.nsec.as_ref();
    BelowNxdomainLayer: |c| &mut recursive(c).below_nx, |c| recursive_in(c)?.below_nx.as_ref();
}

pub fn forwarding_to(upstream: SocketAddr) -> Base {
    Forwarder::new(vec![upstream], Duration::from_secs(2)).into()
}

pub fn q(name: &str) -> Message {
    Message::query(0x1234, Name::from_str(name).unwrap(), RecordType::A)
}

pub fn spawn_parity_authority() -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), parity_answer)
}

pub fn parity_answer(request: &Message) -> Option<Message> {
    let question = request.questions.first()?;
    let options = |opt| Edns::options_in(opt).next().is_some();
    if request.opt().is_some_and(options) {
        return None;
    }
    let asked = question.name.to_ascii_lower();
    let mut response = base_response(request);
    response.header.authoritative = true;

    let name = |name: &str| Name::from_str(name).unwrap();
    let own = |ttl, rdata| Record::new(question.name.clone(), ttl, rdata);
    let address = |last| RData::A(Ipv4Addr::new(192, 0, 2, last));
    let foreign = |last| RData::A(Ipv4Addr::new(198, 51, 100, last));
    let soa = RData::soa(onetdns_proto::Soa {
        mname: name("ns."),
        rname: name("hostmaster."),
        serial: 1,
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 60,
    });
    let soa = Record::new(Name::root(), 60, soa);

    match asked.as_str() {
        "dead" => return None,
        "alias" => response.answers.push(own(60, RData::Cname(name("ok.")))),
        "alias2" => response.answers.push(own(60, RData::Cname(name("alias.")))),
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
            let bank = Record::new(name("bank."), 60, foreign(66));
            response.answers.extend([own(60, address(1)), bank]);
            let server = RData::Ns(name("ns.evil."));
            let unrelated = Record::new(name("unrelated."), 60, server);
            response.authorities.push(unrelated);
            let glue = Record::new(name("ns.evil."), 60, foreign(67));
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

pub fn local_recursor(root: SocketAddr, timeout: Duration) -> Recursor {
    Recursor::new(vec![root], timeout).with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()])
}

pub fn recursion(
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

pub fn ruled(answer: impl Fn(&Message) -> Message + Send + 'static) -> Base {
    let name_server = udp_server(([127, 0, 0, 1], 0), move |request| {
        let mut answer = answer(request);
        answer.header.authoritative = true;
        answer
    });
    let mut parts = onetdns_filter::EngineParts::default();
    onetdns_filter::parse_rpz_text("32.1.0.0.127.rpz-nsip CNAME rpz-drop.", &mut parts);
    let engine = BlockEngine::new(parts, BlockResponse::NxDomain);
    let recursor = local_recursor(name_server, Duration::from_secs(2));
    let rules = Arc::new(SnapshotCell::from_pointee(engine));
    Base::Recurse(recursion(recursor, Some(rules)))
}

pub fn validation() -> ForwardValidateLayer {
    let policy = ForwardValidationPolicy {
        strict: false,
        permissive: true,
        ignore_cd: false,
        insecure_domains: Default::default(),
        root_key_sentinel: false,
        nsec3_max_iterations: 0,
        time_limit: Duration::from_secs(5),
        max_ttl: 86_400,
    };
    ForwardValidateLayer::new(Arc::new(SnapshotCell::from_pointee(vec![])), policy)
}
