use std::ops::ControlFlow;
use std::sync::Arc;

use onetdns_core::flight::{FlightLeader, FlightTable, Follower, Joined};
use onetdns_proto::Message;

use super::answer::retarget;
use super::handle::CacheHandle;
use super::key::{FlightKey, KeyRef, NormalizedRequestKey};
use super::store::{CacheEpoch, NativeCache};
use crate::native::{Cx, ResolveFailure, ResolveOutcome};
use crate::resolver::layers::Found;

pub struct CacheLayer {
    cache: CacheHandle,
    flights: FlightTable<FlightKey, ResolveOutcome>,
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
        CacheLayer {
            cache: CacheHandle {
                cache: Arc::new(NativeCache::new(
                    capacity, shards, min_ttl, max_ttl, neg_min, neg_max,
                )),
                positive: true,
            },
            flights: FlightTable::new(|| ResolveOutcome::Failure(ResolveFailure::Permanent(None))),
        }
    }

    pub fn with_positive_cache(mut self, enabled: bool) -> Self {
        self.cache.positive = enabled;
        self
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
        admit: impl FnOnce() -> bool,
    ) -> ControlFlow<ResolveOutcome, Turn<'_>> {
        let failed = |failure| ControlFlow::Break(ResolveOutcome::Failure(failure));
        if req.questions.is_empty() {
            return failed(ResolveFailure::Permanent(None));
        }
        let key = NormalizedRequestKey::from_request(req).map(|key| self.cache.hashed(key));
        if let Some(hit) = key
            .as_ref()
            .and_then(|key| self.stored(cx, key.borrowed(), req))
        {
            return ControlFlow::Break(hit);
        }
        // Before the flight, or its other waiters would be refused too.
        if !admit() {
            return failed(ResolveFailure::Full);
        }
        let Some(key) = key else {
            return ControlFlow::Continue(Turn::Alone);
        };
        let key = key.map(NormalizedRequestKey::into_owned);
        let leader = match self.flights.join_hashed(key) {
            Joined::Leader(leader) => leader,
            Joined::Follower(follower) => return ControlFlow::Continue(Turn::Follow(follower)),
        };
        // A flight that ended meanwhile may have stored the answer.
        if let Some(hit) = self.stored(cx, leader.key().borrowed(), req) {
            leader.finish(&hit);
            return ControlFlow::Break(hit);
        }
        cx.log.cache_lookup(false);
        ControlFlow::Continue(Turn::Lead(Lead {
            cache: &self.cache,
            epoch: self.cache.epoch(),
            leader,
        }))
    }

    #[inline]
    fn stored(&self, cx: &Cx<'_, '_>, key: KeyRef<'_>, req: &Message) -> Option<ResolveOutcome> {
        if cx.refresh {
            return None;
        }
        let hit = self.cache.answer(key, req)?;
        cx.log.cache_lookup(true);
        Some(hit)
    }
}

pub(crate) enum Turn<'a> {
    Alone,
    Lead(Lead<'a>),
    Follow(Follower<FlightKey, ResolveOutcome>),
}

pub(crate) struct Lead<'a> {
    cache: &'a CacheHandle,
    epoch: CacheEpoch,
    leader: FlightLeader<'a, FlightKey, ResolveOutcome>,
}

impl Lead<'_> {
    pub(crate) fn finish(self, cx: &Cx<'_, '_>, req: &Message, mut found: Found) -> ResolveOutcome {
        let (key, outcome) = (self.leader.key().borrowed(), &mut found.outcome);
        self.cache
            .store(self.epoch, key, req, outcome, found.shared);
        // The failure of a refresh is not remembered: the stored answer still stands.
        if !cx.refresh {
            self.cache.remember(self.epoch, key, outcome);
        }
        self.leader.finish(outcome);
        found.outcome.map_answer(|response| retarget(response, req))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/layer.rs"]
mod tests;
