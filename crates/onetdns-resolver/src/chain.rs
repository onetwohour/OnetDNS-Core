mod stub;

pub use crate::net::{Aside, Renew, Renewal};
pub use stub::StubLayer;

use std::ops::ControlFlow;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use onetdns_authority::ZoneStore;
use onetdns_core::flight::Follower;
use onetdns_core::{ClientIndex, ClientInfo, Snapshot};
use onetdns_proto::{Message, RecordType};

use super::dnssecfwd::ForwardValidateLayer;
use super::layers::{
    AcmeChallengeLayer, AggressiveNsecLayer, AuthorityLayer, BelowNxdomainLayer, CacheDbLayer,
    DdrLayer, DhcpDnsLayer, DynamicRecordLayer, EcsLayer, FallbackLayer, IpsetLayer,
    LocalAddressLayer, LocalOnlyLayer, NameRateLimitLayer, Route, SplitRoutes,
};
use super::RoutePlan;
use crate::answer::{retarget, strip_dnssec_unless_requested};
use crate::backend::{Base, ForwardSlot, Recursion};
use crate::cache::{CacheHandle, CacheLayer, Found, Lead, Turn};
use crate::net::{aside, Cx, LaneNet};
use crate::outcome::{ResolveFailure, ResolveOutcome};
use crate::trace::Trace;

/// Swapped together, so a query never meets the routes of one config and the layers of another.
#[derive(Default)]
pub struct Chains {
    default: Chain,
    own: Vec<Chain>,
    clients: ClientIndex,
    routes: Vec<Option<usize>>,
    pub minimal_responses: bool,
}

impl Chains {
    pub(super) fn new(default: Chain, own: Vec<Chain>, routes: &[RoutePlan]) -> Self {
        let clients = routes.iter().map(|route| (&route.nets[..], &route.ids));
        Self {
            default,
            own,
            clients: ClientIndex::new(clients),
            routes: routes.iter().map(|route| route.upstreams).collect(),
            minimal_responses: false,
        }
    }

    pub fn of(&self, client: &ClientInfo) -> &Chain {
        let route = self.clients.first(client);
        let own = route.and_then(|at| *self.routes.get(at)?);
        own.and_then(|at| self.own.get(at)).unwrap_or(&self.default)
    }

    pub fn default_chain(&self) -> &Chain {
        &self.default
    }
}

#[derive(Default)]
pub struct Chain {
    pub(super) front: Arc<Front>,
    pub(super) local_address: Option<LocalAddressLayer>,
    pub(super) cached: Arc<Cached>,
    pub(super) dedicated: bool,
}

/// One for every chain, so that a route adds no health checks, no limits and no connections.
#[derive(Default)]
pub struct Front {
    pub(super) dynamic: Option<DynamicRecordLayer>,
    pub(super) ddr: Option<DdrLayer>,
    pub(super) acme: Option<AcmeChallengeLayer>,
    pub(super) authority: Option<AuthorityLayer>,
    pub(super) ipset: Option<IpsetLayer>,
    pub(super) dhcp: Option<DhcpDnsLayer>,
    pub(super) stubs: Option<StubLayer>,
    pub(super) name_rate: Option<NameRateLimitLayer>,
}

#[derive(Default)]
pub struct Cached {
    pub(super) cache: Option<CacheLayer>,
    pub(super) source: Source,
}

#[derive(Default)]
pub(crate) struct Source {
    pub(super) ecs: Option<EcsLayer>,
    pub(super) shared: Option<CacheDbLayer>,
    pub(super) validation: Option<ForwardValidateLayer>,
    pub(super) fallback: Option<FallbackLayer>,
    pub(super) local_only: Option<LocalOnlyLayer>,
    pub(super) backend: Backend,
}

pub enum Backend {
    Forward(ForwardSlot),
    Recurse(Recursive),
    Split {
        routes: SplitRoutes,
        forward: ForwardSlot,
        recurse: Recursive,
    },
    One(Base),
}

pub struct Recursive {
    pub(super) nsec: Option<AggressiveNsecLayer>,
    pub(super) below_nx: Option<BelowNxdomainLayer>,
    pub(super) recursor: Base,
}

pub const NO_ANSWER: ResolveOutcome = ResolveOutcome::Failure(ResolveFailure::Permanent(None));

// layer-order:begin
impl Chain {
    pub async fn resolve(&self, cx: &Cx<'_, '_>, req: &Message) -> ResolveOutcome {
        let front = &*self.front;
        if let Some(outcome) = front.dynamic.as_ref().and_then(|layer| layer.answer(req)) {
            return outcome;
        }
        if let Some(answer) = front.ddr.as_ref().and_then(|layer| layer.answer(req)) {
            return ResolveOutcome::Response(answer);
        }
        if let Some(answer) = front.acme.as_ref().and_then(|layer| layer.answer(req)) {
            return ResolveOutcome::Response(answer);
        }
        if let Some(answer) = front.authority.as_ref().and_then(|layer| layer.answer(req)) {
            return ResolveOutcome::Response(answer);
        }
        let watched = |outcome: ResolveOutcome| {
            if let Some(ipset) = &front.ipset {
                ipset.watch(req, &outcome);
            }
            outcome
        };
        if let Some(answer) = front.dhcp.as_ref().and_then(|layer| layer.answer(req)) {
            return watched(ResolveOutcome::Response(answer));
        }
        if let Some(zone) = front.stubs.as_ref().and_then(|layer| layer.zone_of(req)) {
            return watched(zone.resolve(cx, req).await);
        }
        if let Some(refusal) = front
            .name_rate
            .as_ref()
            .and_then(|limit| limit.refusal(req, cx.net.now().uptime))
        {
            return ResolveOutcome::Response(refusal);
        }
        if let Some(answer) = self
            .local_address
            .as_ref()
            .and_then(|layer| layer.answer(req))
        {
            return watched(answer);
        }
        let outcome = self.cached.resolve(cx, req).await;
        if let (Some(limit), ResolveOutcome::Failure(ResolveFailure::Full)) =
            (&front.name_rate, &outcome)
        {
            limit.refund(req, cx.net.now().uptime);
        }
        watched(outcome)
    }
}

impl Cached {
    pub async fn resolve(self: &Arc<Self>, cx: &Cx<'_, '_>, req: &Message) -> ResolveOutcome {
        let Some(cache) = &self.cache else {
            if !self.source.backend.admit(cx, req) {
                return ResolveOutcome::Failure(ResolveFailure::Full);
            }
            return self.source.resolve(cx, req, true).await.outcome;
        };
        let admit = || self.source.backend.admit(cx, req);
        let renew = |lead| cx.net.renew(Renewal::new(self.clone(), req, lead));
        let lead = match cache.turn(cx.net.now(), cx.trace, req, admit, renew) {
            ControlFlow::Break(outcome) => return outcome,
            ControlFlow::Continue(Turn::Follow(follower)) => {
                return land(cx, cache, &follower, req).await;
            }
            ControlFlow::Continue(Turn::Lead(lead)) => Some(lead),
            ControlFlow::Continue(Turn::Alone) => None,
        };
        let found = self.source.resolve(cx, req, true).await;
        match lead {
            Some(lead) => cache.finish(lead, req, found, cx.net.now().uptime),
            None => found.outcome,
        }
    }
}

impl Source {
    async fn resolve(&self, cx: &Cx<'_, '_>, req: &Message, may_share: bool) -> Found {
        let mut asked = None;
        if let Some(ecs) = &self.ecs {
            let Some(marked) = ecs.with_subnet(req) else {
                return Found::here(NO_ANSWER);
            };
            asked = Some(Box::new(marked));
        }
        let req = asked.as_deref().unwrap_or(req);
        let mut missed = None;
        if let Some(cache) = &self.shared {
            let namespace = cache.namespace();
            if may_share {
                if let Some(answer) = aside(|| cache.find(cx, &namespace, req)).await {
                    return Found::shared(answer);
                }
            }
            missed = Some((cache, namespace, Instant::now()));
        }
        let outcome = if let Some(validation) = &self.validation {
            let below = async |req: &Message| self.unvalidated(cx, req).await;
            aside(|| validation.resolve(req, below)).await
        } else {
            self.unvalidated(cx, req).await
        };
        if let Some((cache, namespace, started)) = missed {
            cache.keep(&namespace, req, &outcome, started.elapsed());
        }
        Found::here(outcome)
    }

    async fn unvalidated(&self, cx: &Cx<'_, '_>, req: &Message) -> ResolveOutcome {
        if let Some(answer) = self.local_only.as_ref().and_then(|layer| layer.answer(req)) {
            return ResolveOutcome::Response(answer);
        }
        let way = self.backend.way(req);
        let Some(base) = way.as_ref().and_then(Way::base) else {
            return NO_ANSWER;
        };
        let recurse = way.as_ref().and_then(Way::recursive);
        if let Some(denied) = recurse.and_then(|recurse| recurse.denial(req)) {
            return ResolveOutcome::Response(denied);
        }
        let outcome = cx.resolve(base, req).await;
        if let ResolveOutcome::Failure(ResolveFailure::TransportExhausted) = outcome {
            if let Some(fallback) = &self.fallback {
                return aside(|| fallback.resolve(cx, req)).await;
            }
        }
        match recurse {
            Some(recurse) => recurse.learn(req, outcome),
            None => outcome,
        }
    }
}

impl Recursive {
    fn denial(&self, req: &Message) -> Option<Message> {
        let proved = self.nsec.as_ref().and_then(|layer| layer.answer(req));
        proved.or_else(|| self.below_nx.as_ref().and_then(|layer| layer.answer(req)))
    }

    /// The layers keep the proofs even when the client wants none.
    fn learn(&self, req: &Message, outcome: ResolveOutcome) -> ResolveOutcome {
        // An answer with a name server rule would answer other names without the rule.
        if let ResolveOutcome::Response(response) = &outcome {
            if let Some(nsec) = &self.nsec {
                nsec.learn(response);
            }
            if let Some(below_nx) = &self.below_nx {
                below_nx.learn(req, response);
            }
        }
        outcome.map_answer(|response| strip_dnssec_unless_requested(req, response))
    }
}
// layer-order:end

impl Chain {
    pub fn mode(&self) -> &str {
        if self.dedicated {
            "client_route"
        } else {
            "backend"
        }
    }

    pub fn precedes_zones(&self, key: &[u8], qtype: RecordType) -> bool {
        let front = &*self.front;
        front
            .dynamic
            .as_ref()
            .is_some_and(|dynamic| dynamic.takes(key, qtype))
            || front.ddr.as_ref().is_some_and(|ddr| ddr.takes(key))
            || front.acme.is_some() && AcmeChallengeLayer::takes(key, qtype)
    }

    pub fn zones(&self) -> Option<Snapshot<ZoneStore>> {
        self.front.authority.as_ref().map(AuthorityLayer::zones)
    }
}

impl Renew for Cached {
    fn renew<'p>(
        self: Arc<Self>,
        net: Rc<LaneNet<'p>>,
        request: Message,
        lead: Lead<'static>,
    ) -> Aside<'p> {
        Box::pin(async move {
            let Self { cache, source } = &*self;
            let Some(cache) = cache else {
                return;
            };
            let cx = Cx {
                net: &net,
                trace: &Trace::default(),
            };
            let found = source.resolve(&cx, &request, false).await;
            cache.finish(lead, &request, found, net.now().uptime);
        })
    }
}

async fn land<K>(
    cx: &Cx<'_, '_>,
    cache: &CacheLayer,
    follower: &Follower<K, ResolveOutcome>,
    req: &Message,
) -> ResolveOutcome {
    let landed = match cache.patience() {
        Some(patience) => cx.net.land_within(follower, patience).await,
        None => Some(cx.net.land(follower).await),
    };
    if !landed.as_ref().is_some_and(ResolveOutcome::is_renewed) {
        if let Some(stale) = cache.stale(req, cx.net.now().uptime) {
            cx.trace.cache_lookup(true);
            return ResolveOutcome::Stale(stale);
        }
    }
    let landed = match landed {
        Some(landed) => landed,
        None => cx.net.land(follower).await,
    };
    landed.map_answer(|response| retarget(response, req))
}

enum Way<'a> {
    Forward(Snapshot<Option<Base>>),
    Recurse(&'a Recursive),
    One(&'a Base),
}

impl Way<'_> {
    fn base(&self) -> Option<&Base> {
        match self {
            Way::Forward(base) => Option::as_ref(base),
            Way::Recurse(recurse) => Some(&recurse.recursor),
            Way::One(base) => Some(base),
        }
    }

    fn recursive(&self) -> Option<&Recursive> {
        match self {
            Way::Recurse(recurse) => Some(recurse),
            Way::Forward(_) | Way::One(_) => None,
        }
    }
}

impl Backend {
    fn way(&self, req: &Message) -> Option<Way<'_>> {
        Some(match self {
            Backend::Forward(forward) => Way::Forward(forward.load()),
            Backend::Recurse(recurse) => Way::Recurse(recurse),
            Backend::One(base) => Way::One(base),
            Backend::Split {
                routes,
                forward,
                recurse,
            } => match routes.route_for(&req.question.as_ref()?.name) {
                Route::Forward => Way::Forward(forward.load()),
                Route::Recurse => Way::Recurse(recurse),
            },
        })
    }

    fn admit(&self, cx: &Cx<'_, '_>, req: &Message) -> bool {
        let way = self.way(req);
        let base = way.as_ref().and_then(Way::base);
        base.is_none_or(|base| cx.net.admit(Some(base)))
    }

    fn recursion(&self) -> Option<&Arc<Recursion>> {
        let (Backend::Recurse(recurse) | Backend::Split { recurse, .. }) = self else {
            return None;
        };
        match &recurse.recursor {
            Base::Recurse(recursion) => Some(recursion),
            Base::Forward(_) => None,
        }
    }
}

impl Default for Backend {
    fn default() -> Self {
        Backend::Forward(ForwardSlot::default())
    }
}

impl From<Arc<Recursion>> for Recursive {
    fn from(recursion: Arc<Recursion>) -> Self {
        Recursive {
            nsec: None,
            below_nx: None,
            recursor: Base::Recurse(recursion),
        }
    }
}

impl Chain {
    pub fn cache(&self) -> Option<&CacheHandle> {
        self.cached.cache.as_ref().map(CacheLayer::handle)
    }

    pub fn cached(&self) -> &Arc<Cached> {
        &self.cached
    }

    pub fn recursion(&self) -> Option<&Arc<Recursion>> {
        self.cached.source.backend.recursion()
    }
}

impl From<Backend> for Cached {
    fn from(backend: Backend) -> Self {
        Cached {
            cache: None,
            source: Source {
                backend,
                ..Source::default()
            },
        }
    }
}

#[cfg(any(test, feature = "testing"))]
#[path = "../tests/unit/chain/testing.rs"]
mod testing;
