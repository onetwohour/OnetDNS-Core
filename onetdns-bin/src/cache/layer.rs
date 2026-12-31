use std::sync::Arc;

use onetdns_core::flight::{FlightTable, Joined};
use onetdns_proto::Message;

use super::answer::retarget;
use super::handle::CacheHandle;
use super::key::{FlightKey, NormalizedRequestKey};
use super::store::{CacheEpoch, NativeCache};
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

thread_local! {
    static SHARED_HIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(crate) fn note_shared_hit() {
    SHARED_HIT.set(true);
}

pub struct CacheLayer {
    inner: Arc<dyn Resolver>,
    cache: CacheHandle,
    recorder: Option<onetdns_control::Recorder>,
    flights: FlightTable<FlightKey, ResolveOutcome>,
}

impl CacheLayer {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        inner: Arc<dyn Resolver>,
        capacity: usize,
        shards: usize,
        min_ttl: u32,
        max_ttl: u32,
        neg_min: u32,
        neg_max: u32,
    ) -> Self {
        CacheLayer {
            inner,
            cache: CacheHandle {
                cache: Arc::new(NativeCache::new(
                    capacity, shards, min_ttl, max_ttl, neg_min, neg_max,
                )),
                positive: true,
            },
            recorder: None,
            flights: FlightTable::new(|| ResolveOutcome::Failure(ResolveFailure::Permanent(None))),
        }
    }

    pub fn with_recorder(mut self, recorder: Option<onetdns_control::Recorder>) -> Self {
        self.recorder = recorder;
        self
    }

    pub fn with_positive_cache(mut self, enabled: bool) -> Self {
        self.cache.positive = enabled;
        self
    }

    /// Stores no answers: this layer's short cap would lower their TTLs.
    pub fn failure_guard(inner: Arc<dyn Resolver>, capacity: usize) -> Self {
        Self::new(inner, capacity.max(1), 1, 0, 1, 0, 1).with_positive_cache(false)
    }

    pub fn handle(&self) -> CacheHandle {
        self.cache.clone()
    }

    #[inline]
    fn stored(&self, key: &[u8], req: &Message) -> Option<ResolveOutcome> {
        let hit = self.cache.answer(key, req);
        if hit.is_some() {
            self.count(true);
        }
        hit
    }

    /// A flight that ended meanwhile may have stored the answer.
    fn lead(&self, key: &FlightKey, req: &Message) -> ResolveOutcome {
        if let Some(hit) = self.stored(key.as_slice(), req) {
            return hit;
        }
        self.count(false);
        let epoch = self.cache.epoch();
        let outcome = self.fetch(epoch, key, req, |req| self.inner.resolve_outcome(req));
        self.cache.remember(epoch, key, &outcome);
        outcome
    }

    fn fetch(
        &self,
        epoch: CacheEpoch,
        key: &FlightKey,
        req: &Message,
        resolve: impl FnOnce(&Message) -> ResolveOutcome,
    ) -> ResolveOutcome {
        SHARED_HIT.set(false);
        let mut outcome = resolve(req);
        let kept = SHARED_HIT.take();
        self.cache.store(epoch, key, req, &mut outcome, kept);
        outcome
    }

    /// A thread already leading the request asks itself, as waiting would deadlock.
    fn coalesce(
        &self,
        key: FlightKey,
        req: &Message,
        lead: impl FnOnce(&FlightKey) -> ResolveOutcome,
    ) -> ResolveOutcome {
        let result = match self.flights.join(key) {
            Joined::Leader(leader) => {
                let result = lead(leader.key());
                leader.finish(&result);
                result
            }
            Joined::Follower(follower) => follower.land(),
            Joined::Alone => {
                self.count(false);
                return self.inner.resolve_outcome(req);
            }
        };
        result.map_answer(|response| retarget(response, req))
    }

    fn count(&self, hit: bool) {
        if let Some(recorder) = &self.recorder {
            recorder.record_cache(hit);
            if hit {
                onetdns_forward::note_cache_hit();
            }
        }
    }
}

impl Resolver for CacheLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        crate::resolver::layers::outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        if req.questions.is_empty() {
            return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        }
        let Some(key) = NormalizedRequestKey::from_request(req) else {
            return self.inner.resolve_outcome(req);
        };
        if let Some(hit) = self.stored(key.as_slice(), req) {
            return hit;
        }
        self.coalesce(key.into_owned(), req, |key| self.lead(key, req))
    }

    /// A failure is not remembered: the stored answer still stands.
    fn refresh(&self, req: &Message) -> ResolveOutcome {
        let Some(key) = FlightKey::from_request(req) else {
            return self.inner.refresh(req);
        };
        self.coalesce(key, req, |key| {
            self.fetch(self.cache.epoch(), key, req, |req| self.inner.refresh(req))
        })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/layer.rs"]
mod tests;
