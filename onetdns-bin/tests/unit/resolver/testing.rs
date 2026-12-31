use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::{Arc, LazyLock};

use onetdns_core::workers::{Closures, Pool};
use onetdns_proto::Message;

use super::chain::{Backend, Cached, Chain, Recursive, Renewal};
use super::dnssecfwd::ForwardValidateLayer;
use super::layers::{
    AcmeChallengeLayer, AggressiveNsecLayer, AuthorityLayer, BelowNxdomainLayer, CacheDbLayer,
    DdrLayer, DhcpDnsLayer, DynamicRecordLayer, EcsLayer, FallbackLayer, IpsetLayer,
    LocalAddressLayer, LocalOnlyLayer, NameRateLimitLayer, SplitRoutes, StubLayer,
};
use crate::cache::CacheLayer;
use crate::native::backend::Resolver;
use crate::native::{alone, Base, Cx, ForwardSlot, LaneNet, QueryLog, ResolveOutcome};

impl<R: Resolver + 'static> From<Arc<R>> for Chain {
    fn from(resolver: Arc<R>) -> Self {
        (resolver as Arc<dyn Resolver>).into()
    }
}

impl From<Arc<dyn Resolver>> for Chain {
    fn from(resolver: Arc<dyn Resolver>) -> Self {
        Base::Blocking(resolver).into()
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

pub(crate) fn zone_over(resolver: Arc<dyn Resolver>) -> Cached {
    Backend::One(Base::Blocking(resolver)).into()
}

pub(crate) fn split_over(
    routes: SplitRoutes,
    forward: Arc<dyn Resolver>,
    recurse: Arc<dyn Resolver>,
) -> Chain {
    let recursor = Base::Blocking(recurse);
    let recurse = Recursive {
        nsec: None,
        below_nx: None,
        recursor,
    };
    let forward = ForwardSlot::new(Base::Blocking(forward));
    let split = Backend::Split {
        routes,
        forward,
        recurse,
    };
    split.into()
}

impl<L> Over<L> {
    pub(crate) fn renew(&self, request: &Message) {
        let lead = self.chain.cache_layer().lead(request);
        let renewal = Renewal::new(&self.chain.cached, request, lead);
        wait(async |net| renewal.run(net).await);
    }
}

impl<L: Placed> Deref for Over<L> {
    type Target = L;

    fn deref(&self) -> &L {
        L::find(&self.chain).expect("체인에 올린 계층")
    }
}

impl<L> Resolver for Over<L> {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.resolve_outcome(request).into_response()
    }

    fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        self.chain.resolve_outcome(request)
    }
}

pub(crate) trait Placed: Sized {
    fn place(self, chain: &mut Chain);

    fn find(chain: &Chain) -> Option<&Self>;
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
    DynamicRecordLayer: |c| &mut c.dynamic, |c| c.dynamic.as_ref();
    DdrLayer: |c| &mut c.ddr, |c| c.ddr.as_ref();
    AcmeChallengeLayer: |c| &mut c.acme, |c| c.acme.as_ref();
    AuthorityLayer: |c| &mut c.authority, |c| c.authority.as_ref();
    IpsetLayer: |c| &mut c.ipset, |c| c.ipset.as_ref();
    DhcpDnsLayer: |c| &mut c.dhcp, |c| c.dhcp.as_ref();
    StubLayer: |c| &mut c.stubs, |c| c.stubs.as_ref();
    NameRateLimitLayer: |c| &mut c.name_rate, |c| c.name_rate.as_ref();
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
