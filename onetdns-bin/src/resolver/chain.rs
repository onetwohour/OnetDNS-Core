use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::Snapshot;
use onetdns_proto::Message;

use super::dnssecfwd::ForwardValidateLayer;
use super::layers::{
    AcmeChallengeLayer, AggressiveNsecLayer, AuthorityLayer, BelowNxdomainLayer, CacheDbLayer,
    DdrLayer, DhcpDnsLayer, DynamicRecordLayer, EcsLayer, FallbackLayer, Found, IpsetLayer,
    LocalAddressLayer, LocalOnlyLayer, NameRateLimitLayer, PrefetchLayer, Route, ServeStaleLayer,
    SplitRoutes, StubLayer,
};
use crate::cache::{retarget, CacheHandle, CacheLayer, Turn};
use crate::native::{
    aside, finish_now, strip_dnssec_unless_requested, Base, Cx, ForwardSlot, QueryLog, Recursion,
    ResolveFailure, ResolveOutcome,
};

#[derive(Default)]
pub struct Chain {
    pub(super) dynamic: Option<DynamicRecordLayer>,
    pub(super) ddr: Option<DdrLayer>,
    pub(super) acme: Option<AcmeChallengeLayer>,
    pub(super) authority: Option<AuthorityLayer>,
    pub(super) ipset: Option<IpsetLayer>,
    pub(super) dhcp: Option<DhcpDnsLayer>,
    pub(super) stubs: Option<StubLayer>,
    pub(super) name_rate: Option<NameRateLimitLayer>,
    pub(super) local_address: Option<LocalAddressLayer>,
    pub(super) prefetch: Option<PrefetchLayer>,
    pub(super) stored: Arc<Stored>,
}

#[derive(Default)]
pub(crate) struct Stored {
    pub(super) stale: Option<ServeStaleLayer>,
    pub(super) cached: Arc<Cached>,
}

#[derive(Default)]
pub(crate) struct Cached {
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

pub(crate) enum Backend {
    Forward(ForwardSlot),
    Recurse(Recursive),
    Split {
        routes: SplitRoutes,
        forward: ForwardSlot,
        recurse: Recursive,
    },
    One(Base),
}

pub(crate) struct Recursive {
    pub(super) nsec: Option<AggressiveNsecLayer>,
    pub(super) below_nx: Option<BelowNxdomainLayer>,
    pub(super) recursor: Base,
}

const NO_ANSWER: ResolveOutcome = ResolveOutcome::Failure(ResolveFailure::Permanent(None));

// layer-order:begin
impl Chain {
    pub(crate) async fn resolve(&self, cx: &Cx<'_, '_>, req: &Message) -> ResolveOutcome {
        if let Some(outcome) = self.dynamic.as_ref().and_then(|layer| layer.answer(req)) {
            return outcome;
        }
        if let Some(answer) = self.ddr.as_ref().and_then(|layer| layer.answer(req)) {
            return ResolveOutcome::Response(answer);
        }
        if let Some(answer) = self.acme.as_ref().and_then(|layer| layer.answer(req)) {
            return ResolveOutcome::Response(answer);
        }
        if let Some(answer) = self.authority.as_ref().and_then(|layer| layer.answer(req)) {
            return ResolveOutcome::Response(answer);
        }
        let watched = |outcome: ResolveOutcome| {
            if let Some(ipset) = &self.ipset {
                ipset.watch(req, &outcome);
            }
            outcome
        };
        if let Some(answer) = self.dhcp.as_ref().and_then(|layer| layer.answer(req)) {
            return watched(ResolveOutcome::Response(answer));
        }
        if let Some(zone) = self.stubs.as_ref().and_then(|layer| layer.zone_of(req)) {
            return watched(zone.resolve(cx, req).await);
        }
        if let Some(refusal) = self.name_rate.as_ref().and_then(|limit| limit.refusal(req)) {
            return ResolveOutcome::Response(refusal);
        }
        if let Some(answer) = self
            .local_address
            .as_ref()
            .and_then(|layer| layer.answer(req))
        {
            return watched(ResolveOutcome::Response(answer));
        }
        let outcome = self.stored.resolve(cx, req).await;
        if let Some(prefetch) = &self.prefetch {
            prefetch.watch(req, &outcome);
        }
        if let (Some(limit), ResolveOutcome::Failure(ResolveFailure::Full)) =
            (&self.name_rate, &outcome)
        {
            limit.refund(req);
        }
        watched(outcome)
    }
}

impl Stored {
    async fn resolve(&self, cx: &Cx<'_, '_>, req: &Message) -> ResolveOutcome {
        let Some(stale) = &self.stale else {
            return self.cached.resolve(cx, req).await;
        };
        if let Some(outcome) = aside(|| stale.find(cx, req)).await {
            return outcome;
        }
        let epoch = stale.epoch();
        let outcome = self.cached.resolve(cx, req).await;
        stale.settle(cx, epoch, req, outcome)
    }
}

impl Cached {
    pub(crate) async fn resolve(&self, cx: &Cx<'_, '_>, req: &Message) -> ResolveOutcome {
        let turn = match &self.cache {
            Some(cache) => match cache.turn(cx, req, || self.source.backend.admit(cx, req)) {
                ControlFlow::Continue(turn) => turn,
                ControlFlow::Break(outcome) => return outcome,
            },
            None if self.source.backend.admit(cx, req) => Turn::Alone,
            None => return ResolveOutcome::Failure(ResolveFailure::Full),
        };
        if let Turn::Follow(follower) = &turn {
            let outcome = cx.net.land(follower).await;
            return outcome.map_answer(|response| retarget(response, req));
        }
        let found = self.source.resolve(cx, req).await;
        match turn {
            Turn::Lead(lead) => lead.finish(cx, req, found),
            Turn::Alone | Turn::Follow(_) => found.outcome,
        }
    }
}

impl Source {
    async fn resolve(&self, cx: &Cx<'_, '_>, req: &Message) -> Found {
        let mut asked = None;
        if let Some(ecs) = &self.ecs {
            let Some(marked) = ecs.with_subnet(req) else {
                return Found::here(NO_ANSWER);
            };
            asked = Some(Box::new(marked));
        }
        let req = asked.as_deref().unwrap_or(req);
        let mut missed = None;
        if let Some(shared) = &self.shared {
            let namespace = shared.namespace();
            if let Some(answer) = aside(|| shared.find(cx, &namespace, req)).await {
                return Found::shared(answer);
            }
            missed = Some((shared, namespace, Instant::now()));
        }
        let outcome = if let Some(validation) = &self.validation {
            let below = async |req: &Message| self.unvalidated(cx, req).await;
            aside(|| validation.resolve(req, below)).await
        } else {
            self.unvalidated(cx, req).await
        };
        if let Some((shared, namespace, started)) = missed {
            shared.keep(&namespace, req, &outcome, started.elapsed());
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
        let outcome = base.resolve(cx, req).await;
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
            } => match routes.route_for(&req.questions.first()?.name) {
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
            Base::Forward(_) | Base::Blocking(_) => None,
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
    pub(crate) fn cache(&self) -> Option<&CacheHandle> {
        self.stored.cached.cache.as_ref().map(CacheLayer::handle)
    }

    pub(crate) fn recursion(&self) -> Option<&Arc<Recursion>> {
        self.stored.cached.source.backend.recursion()
    }
}

impl Stored {
    pub(super) fn refresh_here(&self, req: &Message) -> ResolveOutcome {
        let log = QueryLog::off();
        let cx = Cx {
            refresh: true,
            ..Cx::caller(&log)
        };
        finish_now(self.resolve(&cx, req))
    }
}

impl Cached {
    pub(super) fn resolve_here(&self, req: &Message) -> ResolveOutcome {
        finish_now(self.resolve(&Cx::caller(&QueryLog::off()), req))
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

#[cfg(test)]
#[path = "../../tests/unit/resolver/chain.rs"]
mod tests;
