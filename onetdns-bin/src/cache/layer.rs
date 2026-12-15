//! The resolver layer: answers from the cache, and one upstream query for identical misses.

use std::sync::Arc;
use std::time::Duration;

use onetdns_core::flight::{FlightTable, Joined};
use onetdns_proto::Message;

use super::answer::{retarget, servfail};
use super::handle::CacheHandle;
use super::key::{FlightKey, NormalizedRequestKey};
use super::store::NativeCache;
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

/// Followers still waiting after this answer SERVFAIL.
const CLIENT_FLIGHT_TIMEOUT: Duration = Duration::from_secs(15);
/// Past it, queries go upstream without coalescing.
const MAX_CLIENT_FLIGHTS: usize = 4_096;

/// Caches answers and coalesces identical queries.
pub struct CacheLayer {
    inner: Arc<dyn Resolver>,
    cache: Arc<NativeCache>,
    positive_enabled: bool,
    recorder: Option<onetdns_control::Recorder>,
    flights: FlightTable<FlightKey, Result<Message, ResolveFailure>>,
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
            flights: FlightTable::new(MAX_CLIENT_FLIGHTS, || Err(ResolveFailure::Permanent(None))),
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
        }
    }

    /// The stored answer, or SERVFAIL while the last resolution failed recently.
    #[inline]
    fn stored(&self, key: &[u8], req: &Message) -> Option<Message> {
        let answer = if self.positive_enabled {
            self.cache.answer(key, req)
        } else {
            None
        };
        let hit = answer.or_else(|| self.cache.failure(key, req));
        if hit.is_some() {
            self.count(true);
        }
        hit
    }

    /// Looks once more, since a flight that ended meanwhile may have stored the answer, then
    /// resolves and stores what came back.
    fn lead(&self, key: &FlightKey, req: &Message) -> Result<Message, ResolveFailure> {
        if let Some(hit) = self.stored(key.as_slice(), req) {
            return Ok(hit);
        }
        self.count(false);
        let epoch = self.cache.epoch();
        let mut response = match self.inner.resolve_outcome(req) {
            ResolveOutcome::Response(response) => response,
            ResolveOutcome::Failure(failure) => {
                self.cache.remember_failure(epoch, key.clone());
                return Err(failure);
            }
        };
        self.cache.forget_failure(key.as_slice());
        if self.positive_enabled {
            self.cache.clamp_outgoing_ttls(req, &mut response);
            self.cache.store(epoch, key, req, &response);
        }
        Ok(response)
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
        match self.resolve_outcome(req) {
            ResolveOutcome::Response(response) => Some(response),
            ResolveOutcome::Failure(_) => None,
        }
    }

    /// Checks the cache, and on a miss sends one query upstream and shares the result: the leader
    /// goes out and the rest wait. With the flight table full, or when this thread already leads
    /// the same query, it goes upstream without coalescing, since waiting on itself would deadlock.
    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        if req.questions.is_empty() {
            return ResolveOutcome::Failure(ResolveFailure::Permanent(None));
        }
        let Some(key) = NormalizedRequestKey::from_request(req) else {
            return self.inner.resolve_outcome(req);
        };
        if let Some(hit) = self.stored(key.as_slice(), req) {
            return ResolveOutcome::Response(hit);
        }
        let result = match self.flights.join(key.into_owned()) {
            Joined::Leader(leader) => {
                let result = self.lead(leader.key(), req);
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
        match result {
            Ok(mut response) => {
                retarget(&mut response, req);
                ResolveOutcome::Response(response)
            }
            Err(failure) => ResolveOutcome::Failure(failure),
        }
    }
}

#[cfg(test)]
mod tests;
