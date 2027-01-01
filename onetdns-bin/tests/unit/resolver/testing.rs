use std::io::{Read, Write};
use std::marker::PhantomData;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::ops::Deref;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use onetdns_authority::{Zone, ZoneStore};
use onetdns_core::workers::{Closures, Pool};
use onetdns_core::{IpNet, MutexExt, SnapshotCell};
use onetdns_forward::{Forwarder, Upstream};
use onetdns_proto::Message;

use super::chain::{Backend, Cached, Chain, Chains, Front, Recursive, Renewal, NO_ANSWER};
use super::dnssecfwd::ForwardValidateLayer;
use super::layers::{
    AcmeChallengeLayer, AggressiveNsecLayer, AuthorityLayer, BelowNxdomainLayer, CacheDbLayer,
    DdrLayer, DhcpDnsLayer, DynamicRecordLayer, EcsLayer, FallbackLayer, IpsetLayer,
    LocalAddressLayer, LocalOnlyLayer, NameRateLimitLayer, SplitRoutes, StubLayer,
};
use super::RoutePlan;
use crate::cache::CacheLayer;
use crate::native::{alone, Base, Cx, ForwardSlot, LaneNet, QueryLog, ResolveOutcome};

pub(crate) trait Resolver: Send + Sync + 'static {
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

pub(crate) struct ClientRoute {
    pub(crate) nets: Vec<IpNet>,
    pub(crate) ids: Vec<String>,
    pub(crate) chain: Option<Chain>,
}

pub(crate) fn routed(default: impl Into<Chain>, routes: Vec<ClientRoute>) -> Chains {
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

pub(crate) fn wait<T>(query: impl AsyncFnOnce(&LaneNet<'_>) -> T) -> T {
    static BLOCKING: LazyLock<Arc<Pool<Closures>>> =
        LazyLock::new(|| Pool::new("test-blocking", Closures, usize::MAX));
    alone(&BLOCKING, query).unwrap()
}

impl Chain {
    pub(crate) fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        let log = QueryLog::off();
        wait(async |net| self.resolve(&Cx { net, log: &log }, request).await)
    }

    pub(crate) fn resolving(&self) -> usize {
        self.cache_layer().resolving()
    }

    pub(crate) fn followed(&self) -> bool {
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

pub(crate) struct Over<L> {
    chain: Chain,
    layer: PhantomData<fn() -> L>,
}

pub(crate) fn over<L: Placed>(below: impl Into<Chain>, layer: L) -> Over<L> {
    let mut chain = below.into();
    layer.place(&mut chain);
    Over {
        chain,
        layer: PhantomData,
    }
}

pub(crate) fn zone_over(base: impl Into<Base>) -> Cached {
    Backend::One(base.into()).into()
}

pub(crate) fn zone_layer(zones: impl IntoIterator<Item = Zone>) -> AuthorityLayer {
    let zones = ZoneStore::from_iter(zones);
    AuthorityLayer::new(Arc::new(SnapshotCell::new(Arc::new(zones))))
}

pub(crate) fn split_over(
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
    pub(crate) fn resolve(&self, request: &Message) -> Option<Message> {
        self.resolve_outcome(request).into_response()
    }

    pub(crate) fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        self.chain.resolve_outcome(request)
    }

    pub(crate) fn renew(&self, request: &Message) {
        let lead = self.chain.cache_layer().lead(request);
        let renewal = Renewal::new(&self.chain.cached, request, lead);
        wait(async |net| renewal.run(net).await);
    }
}

pub(crate) struct Recursing<L, R> {
    layer: Over<L>,
    recursor: Arc<R>,
}

pub(crate) fn recursing<L: Placed, R: Resolver>(recursor: Arc<R>, layer: L) -> Recursing<L, R> {
    let layer = over(Base::from(Forwarder::new(vec![], Duration::ZERO)), layer);
    Recursing { layer, recursor }
}

impl<L: Placed, R: Resolver> Recursing<L, R> {
    pub(crate) fn resolve(&self, request: &Message) -> Option<Message> {
        let found = |request: &Message| self.recursor.resolve(request);
        let ask = |request: &Message| found(request).map_or(NO_ANSWER, ResolveOutcome::Response);
        self.resolve_with(request, ask).into_response()
    }

    pub(crate) fn resolve_with(
        &self,
        request: &Message,
        ask: impl FnOnce(&Message) -> ResolveOutcome,
    ) -> ResolveOutcome {
        let layers = recursion(&self.layer.chain).expect("재귀 계층");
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

pub(crate) trait Placed: Sized {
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

fn recursion(chain: &Chain) -> Option<&Recursive> {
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
    AggressiveNsecLayer: |c| &mut recursive(c).nsec, |c| recursion(c)?.nsec.as_ref();
    BelowNxdomainLayer: |c| &mut recursive(c).below_nx, |c| recursion(c)?.below_nx.as_ref();
}
