use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::flight::{FlightLeader, FlightTable, Follower, Joined};
use onetdns_core::Uptime;
use onetdns_proto::Message;

use super::handle::CacheHandle;
use super::key::{FlightKey, KeyRef, NormalizedRequestKey};
use super::stale::StaleRules;
use super::store::{Asked, CacheEpoch, NativeCache, Stored, TtlBounds};
use crate::native::{retarget, Cx, ResolveFailure, ResolveOutcome};
use crate::resolver::layers::Found;

pub struct CacheLayer {
    cache: CacheHandle,
    flights: Arc<FlightTable<FlightKey, ResolveOutcome>>,
}

impl CacheLayer {
    pub fn new(
        capacity: usize,
        shards: usize,
        min_ttl: u32,
        max_ttl: u32,
        neg_min: u32,
        neg_max: u32,
    ) -> Self {
        let abandoned = || ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        CacheLayer {
            cache: CacheHandle {
                cache: Arc::new(NativeCache::new(
                    capacity,
                    shards,
                    TtlBounds {
                        min: min_ttl,
                        max: max_ttl,
                        neg_min,
                        neg_max,
                    },
                )),
                positive: true,
            },
            flights: Arc::new(FlightTable::new(abandoned)),
        }
    }

    pub fn with_positive_cache(mut self, enabled: bool) -> Self {
        self.cache.positive = enabled;
        self
    }

    pub(crate) fn with_renewal(
        mut self,
        prefetch_pct: Option<u32>,
        stale: Option<StaleRules>,
    ) -> Self {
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

    /// Stores no answers: this layer's short cap would lower their TTLs.
    pub fn failure_guard(capacity: usize) -> Self {
        Self::new(capacity.max(1), 1, 0, 1, 0, 1).with_positive_cache(false)
    }

    pub fn handle(&self) -> &CacheHandle {
        &self.cache
    }

    pub(crate) fn turn(
        &self,
        cx: &Cx<'_, '_>,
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
            .and_then(|key| self.stored(cx, key.borrowed(), req, &admit, renew))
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
        let now = cx.net.now();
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
            cx.log.cache_lookup(true);
            leader.finish(&hit);
            return ControlFlow::Break(hit);
        }
        cx.log.cache_lookup(false);
        ControlFlow::Continue(Turn::Lead(Lead {
            epoch: self.cache.epoch(),
            leader,
        }))
    }

    #[inline]
    fn stored(
        &self,
        cx: &Cx<'_, '_>,
        key: KeyRef<'_>,
        req: &Message,
        admit: &impl Fn() -> bool,
        renew: impl FnOnce(Lead<'static>),
    ) -> Option<ControlFlow<ResolveOutcome, Turn<'_>>> {
        let now = cx.net.now();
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
        cx.log.cache_lookup(true);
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

    pub(crate) async fn land(
        &self,
        cx: &Cx<'_, '_>,
        follower: &Follower<FlightKey, ResolveOutcome>,
        req: &Message,
    ) -> ResolveOutcome {
        let landed = match self.cache.cache.stale.and_then(|rules| rules.patience) {
            Some(patience) => cx.net.land_within(follower, patience).await,
            None => Some(cx.net.land(follower).await),
        };
        if !landed.as_ref().is_some_and(ResolveOutcome::is_renewed) {
            if let Some(stale) = self.stale(req, cx.net.now().uptime) {
                cx.log.cache_lookup(true);
                return ResolveOutcome::Stale(stale);
            }
        }
        let landed = match landed {
            Some(landed) => landed,
            None => cx.net.land(follower).await,
        };
        landed.map_answer(|response| retarget(response, req))
    }

    fn stale(&self, request: &Message, now: Uptime) -> Option<Message> {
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

pub(crate) enum Turn<'a> {
    Alone,
    Lead(Lead<'a>),
    Follow(Follower<FlightKey, ResolveOutcome>),
}

pub(crate) struct Lead<'a> {
    epoch: CacheEpoch,
    leader: FlightLeader<'a, FlightKey, ResolveOutcome>,
}

#[cfg(test)]
#[path = "../../tests/unit/cache/layer.rs"]
mod tests;
