//! The resolver layer: answers from the cache, and one upstream query for identical misses.

use std::sync::Arc;
use std::time::Duration;

use onetdns_core::flight::{FlightTable, Joined};
use onetdns_proto::Message;

use super::answer::{retarget, servfail};
use super::handle::CacheHandle;
use super::key::{FlightKey, NormalizedRequestKey};
use super::store::{CacheEpoch, NativeCache};
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

/// Followers still waiting after this answer SERVFAIL.
const CLIENT_FLIGHT_TIMEOUT: Duration = Duration::from_secs(15);

thread_local! {
    static SHARED_HIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The shared cache served the answer the chain returns on this thread.
pub(crate) fn note_shared_hit() {
    SHARED_HIT.set(true);
}

/// Caches answers and coalesces identical queries.
pub struct CacheLayer {
    inner: Arc<dyn Resolver>,
    cache: Arc<NativeCache>,
    positive_enabled: bool,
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
            cache: Arc::new(NativeCache::new(
                capacity, shards, min_ttl, max_ttl, neg_min, neg_max,
            )),
            positive_enabled: true,
            recorder: None,
            // A leader that panics fails its followers as a failed resolution would.
            flights: FlightTable::new(|| ResolveOutcome::Failure(ResolveFailure::Permanent(None))),
        }
    }

    pub fn with_recorder(mut self, recorder: Option<onetdns_control::Recorder>) -> Self {
        self.recorder = recorder;
        self
    }

    pub fn with_positive_cache(mut self, enabled: bool) -> Self {
        self.positive_enabled = enabled;
        self
    }

    /// Remembers failures only, so a dead upstream is not asked on every query. Successful answers
    /// are not stored, so their TTLs are left alone; capping them would send every answer through
    /// this layer with its short cap.
    pub fn failure_guard(inner: Arc<dyn Resolver>, capacity: usize) -> Self {
        Self::new(inner, capacity.max(1), 1, 0, 1, 0, 1).with_positive_cache(false)
    }

    pub fn handle(&self) -> CacheHandle {
        CacheHandle {
            cache: self.cache.clone(),
            positive: self.positive_enabled,
        }
    }

    /// The stored answer, or SERVFAIL while the last resolution failed recently.
    #[inline]
    fn stored(&self, key: &[u8], req: &Message) -> Option<ResolveOutcome> {
        let answer = if self.positive_enabled {
            self.cache.answer(key, req)
        } else {
            None
        };
        let hit = answer.or_else(|| self.cache.failure(key, req).map(ResolveOutcome::Response));
        if hit.is_some() {
            self.count(true);
        }
        hit
    }

    /// Looks once more, since a flight that ended meanwhile may have stored the answer, then
    /// fetches one.
    fn lead(&self, key: &FlightKey, req: &Message) -> ResolveOutcome {
        if let Some(hit) = self.stored(key.as_slice(), req) {
            return hit;
        }
        self.count(false);
        let epoch = self.cache.epoch();
        let outcome = self.fetch(epoch, key, req, |req| self.inner.resolve_outcome(req));
        if matches!(&outcome, ResolveOutcome::Failure(failure) if failure.is_remembered()) {
            self.cache.remember_failure(epoch, key.clone());
        }
        outcome
    }

    /// Resolves with `resolve` and stores what came back. `epoch` is taken before.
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
        let (response, rule) = match &mut outcome {
            ResolveOutcome::Response(response) => (response, None),
            ResolveOutcome::NsRule(response, rule) => (response, Some(&*rule)),
            ResolveOutcome::Failure(_) => return outcome,
        };
        self.cache.forget_failure(key.as_slice());
        if self.positive_enabled {
            self.cache.clamp_outgoing_ttls(req, response);
            self.cache.store(epoch, key, req, response, rule, kept);
        }
        outcome
    }

    /// Shares one resolution among identical requests: the first leads with `lead` and the rest
    /// wait for it. A thread that already leads the same request asks upstream itself, since
    /// waiting on itself would deadlock.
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
            Joined::Follower(follower) => match follower.wait(CLIENT_FLIGHT_TIMEOUT) {
                Some(result) => result,
                None => return ResolveOutcome::Response(servfail(req)),
            },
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

    /// Checks the cache, and on a miss sends one query upstream for all that ask at once.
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

    /// Queries that find the answer expired meanwhile wait for this one, so no second answer is
    /// stored for this one to overwrite. A failure is not remembered: the stored answer still
    /// stands, and once it expires a query should ask again.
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
mod tests;
