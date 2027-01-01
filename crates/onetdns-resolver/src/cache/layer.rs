use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::flight::{FlightLeader, FlightTable, Follower, Joined};
use onetdns_core::Uptime;
use onetdns_proto::Message;
use onetdns_runtime::Now;

use super::capacity::Capacity;
use super::handle::CacheHandle;
use super::key::{FlightKey, KeyRef, NormalizedRequestKey};
use super::stale::StaleRules;
use super::store::{Asked, CacheEpoch, NativeCache, Stored, TtlBounds};
use crate::outcome::{ResolveFailure, ResolveOutcome};
use crate::trace::Trace;

pub struct CacheLayer {
    cache: CacheHandle,
    flights: Arc<FlightTable<FlightKey, ResolveOutcome>>,
}

impl CacheLayer {
    pub fn new(
        capacity: impl Into<Capacity>,
        shards: usize,
        min_ttl: u32,
        max_ttl: u32,
        neg_min: u32,
        neg_max: u32,
    ) -> Self {
        let ttls = TtlBounds {
            min: min_ttl,
            max: max_ttl,
            neg_min,
            neg_max,
        };
        Self::over(CacheHandle::new(NativeCache::new(
            capacity.into(),
            shards,
            ttls,
        )))
    }

    pub(crate) fn over(cache: CacheHandle) -> Self {
        let abandoned = || ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        CacheLayer {
            cache,
            flights: Arc::new(FlightTable::new(abandoned)),
        }
    }

    pub fn with_positive_cache(mut self, enabled: bool) -> Self {
        self.cache.positive = enabled;
        self
    }

    pub fn with_renewal(mut self, prefetch_pct: Option<u32>, stale: Option<StaleRules>) -> Self {
        let cache = self.unshared();
        cache.prefetch_pct = prefetch_pct;
        cache.stale = stale;
        self
    }

    pub(crate) fn with_minimal_responses(mut self, enabled: bool) -> Self {
        self.unshared().minimal = enabled;
        self
    }

    fn unshared(&mut self) -> &mut NativeCache {
        Arc::get_mut(&mut self.cache.cache).expect("no handle is out yet")
    }

    pub fn handle(&self) -> &CacheHandle {
        &self.cache
    }

    pub(crate) fn turn(
        &self,
        now: Now,
        trace: &Trace,
        req: &Message,
        admit: impl Fn() -> bool,
        renew: impl FnOnce(Lead<'static>),
    ) -> ControlFlow<ResolveOutcome, Turn<'_>> {
        let failed = |failure| ControlFlow::Break(ResolveOutcome::Failure(failure));
        if req.questions.is_empty() {
            return failed(ResolveFailure::Permanent(None));
        }
        let key = NormalizedRequestKey::from_request(req).map(|key| self.cache.hashed(key));
        if let Some(stored) = key
            .as_ref()
            .and_then(|key| self.stored(now, trace, key.borrowed(), req, &admit, renew))
        {
            return stored;
        }
        // Before the flight, or its other waiters would be refused too.
        if !admit() {
            return failed(ResolveFailure::Full);
        }
        let Some(key) = key else {
            return ControlFlow::Continue(Turn::Alone);
        };
        let key = key.map(NormalizedRequestKey::into_owned);
        let leader = match self.flights.join(key, now.instant) {
            Joined::Leader(leader) => leader,
            Joined::Follower(follower) => return ControlFlow::Continue(Turn::Follow(follower)),
        };
        // A flight that ended meanwhile may have stored the answer.
        let asked = Asked {
            key: leader.key().borrowed(),
            request: req,
            now: now.uptime,
        };
        if let Some(Stored::Hit(hit) | Stored::Due(hit)) = self.cache.cache.look(asked) {
            trace.cache_lookup(true);
            leader.finish(&hit);
            return ControlFlow::Break(hit);
        }
        trace.cache_lookup(false);
        ControlFlow::Continue(Turn::Lead(Lead {
            epoch: self.cache.epoch(),
            leader,
        }))
    }

    #[inline]
    fn stored(
        &self,
        now: Now,
        trace: &Trace,
        key: KeyRef<'_>,
        req: &Message,
        admit: &impl Fn() -> bool,
        renew: impl FnOnce(Lead<'static>),
    ) -> Option<ControlFlow<ResolveOutcome, Turn<'_>>> {
        let asked = Asked {
            key,
            request: req,
            now: now.uptime,
        };
        let hit = match self.cache.cache.look(asked)? {
            Stored::Hit(hit) => hit,
            Stored::Due(hit) => {
                self.renewed(key, now.instant, renew);
                hit
            }
            Stored::Overdue => {
                let patience = self.cache.cache.stale?.patience?;
                let renewed = self.renewed(key, now.instant, renew);
                if !patience.is_zero() && admit() {
                    return Some(ControlFlow::Continue(Turn::Follow(renewed)));
                }
                ResolveOutcome::Stale(self.cache.cache.stale(asked)?)
            }
        };
        trace.cache_lookup(true);
        Some(ControlFlow::Break(hit))
    }

    fn renewed(
        &self,
        key: KeyRef<'_>,
        now: Instant,
        renew: impl FnOnce(Lead<'static>),
    ) -> Follower<FlightKey, ResolveOutcome> {
        let (renewed, leader) = self.flights.follow(key.map(FlightKey::from), now);
        if let Some(leader) = leader {
            let epoch = self.cache.epoch();
            renew(Lead { epoch, leader });
        }
        renewed
    }

    pub(crate) fn patience(&self) -> Option<Duration> {
        self.cache.cache.stale?.patience
    }

    pub(crate) fn stale(&self, request: &Message, now: Uptime) -> Option<Message> {
        let key = NormalizedRequestKey::from_request(request)?;
        let key = self.cache.hashed(key.as_slice());
        self.cache.cache.stale(Asked { key, request, now })
    }

    pub(crate) fn finish(
        &self,
        lead: Lead<'_>,
        request: &Message,
        found: Found,
        now: Uptime,
    ) -> ResolveOutcome {
        let Lead { epoch, leader } = lead;
        let Found { outcome, shared } = found;
        let key = leader.key().borrowed();
        let asked = Asked { key, request, now };
        let outcome = self.cache.settle(epoch, asked, outcome, shared);
        leader.finish(&outcome);
        outcome
    }
}

pub enum Turn<'a> {
    Alone,
    Lead(Lead<'a>),
    Follow(Follower<FlightKey, ResolveOutcome>),
}

pub struct Lead<'a> {
    epoch: CacheEpoch,
    leader: FlightLeader<'a, FlightKey, ResolveOutcome>,
}

#[cfg(any(test, feature = "testing"))]
#[path = "../../tests/unit/cache/layer/testing.rs"]
mod testing;

pub(crate) struct Found {
    pub(crate) outcome: ResolveOutcome,
    /// Another server stored it, so its TTLs are already within the limits.
    pub(crate) shared: bool,
}

impl Found {
    pub(crate) fn here(outcome: ResolveOutcome) -> Self {
        Found {
            outcome,
            shared: false,
        }
    }

    pub(crate) fn shared(answer: Message) -> Self {
        Found {
            outcome: ResolveOutcome::Response(answer),
            shared: true,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/layer.rs"]
mod tests;
