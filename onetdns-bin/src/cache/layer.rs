//! The resolver layer: answers from the cache, and one upstream query for identical misses.

use std::sync::Arc;

use onetdns_core::{HashedMap, Sharded};
use onetdns_proto::{Message, ResponseCode};

use super::answer::{cached_message, has_requested_answer, neg_soa_minimum, retarget_response};
use super::flight::{
    ClientFlight, FlightLeaderGuard, Flights, CLIENT_FLIGHT_TIMEOUT, MAX_CLIENT_FLIGHTS,
};
use super::handle::CacheHandle;
use super::key::NormalizedRequestKey;
use super::store::NativeCache;
use crate::native::{ResolveFailure, ResolveOutcome, Resolver};

/// Caches answers and coalesces identical queries.
pub struct CacheLayer {
    inner: Arc<dyn Resolver>,
    cache: Arc<NativeCache>,
    positive_enabled: bool,
    recorder: Option<onetdns_control::Recorder>,
    flights: Sharded<Flights>,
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
            flights: Sharded::new(MAX_CLIENT_FLIGHTS, |cap| Flights {
                cap,
                map: HashedMap::default(),
            }),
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
        let Some(request_key) = NormalizedRequestKey::from_request(req) else {
            return self.inner.resolve_outcome(req);
        };
        if self.positive_enabled {
            if let Some((rcode, answers, authorities, additionals, ad)) =
                self.cache.get_by_key(request_key.as_slice())
            {
                if let Some(recorder) = &self.recorder {
                    recorder.record_cache(true);
                    onetdns_forward::note_cache_hit();
                }
                return ResolveOutcome::Response(cached_message(
                    req,
                    rcode,
                    answers,
                    authorities,
                    additionals,
                    ad,
                ));
            }
        }
        if let Some(rcode) = self.cache.failure_hit(request_key.as_slice()) {
            if let Some(recorder) = &self.recorder {
                recorder.record_cache(true);
                onetdns_forward::note_cache_hit();
            }
            return ResolveOutcome::Response(cached_message(
                req,
                rcode,
                vec![],
                vec![],
                vec![],
                false,
            ));
        }

        let flight_key = self.flights.hashed(request_key.into_owned());
        let acquired = {
            let mut flights = self.flights.lock_for(&flight_key);
            if let Some(existing) = flights.map.get(&flight_key) {
                if existing.leader_thread == std::thread::current().id() {
                    None
                } else {
                    Some((existing.clone(), false))
                }
            } else if flights.map.len() >= flights.cap {
                None
            } else {
                let flight = Arc::new(ClientFlight::new());
                flights.map.insert(flight_key.clone(), flight.clone());
                Some((flight, true))
            }
        };
        let Some((flight, leader)) = acquired else {
            if let Some(recorder) = &self.recorder {
                recorder.record_cache(false);
            }
            return self.inner.resolve_outcome(req);
        };

        if !leader {
            return match flight.wait(CLIENT_FLIGHT_TIMEOUT) {
                Some(Ok(response)) => ResolveOutcome::Response(retarget_response(response, req)),
                Some(Err(failure)) => ResolveOutcome::Failure(failure),

                None => ResolveOutcome::Response(cached_message(
                    req,
                    ResponseCode::ServFail.0,
                    vec![],
                    vec![],
                    vec![],
                    false,
                )),
            };
        }

        let mut leader_guard = FlightLeaderGuard {
            key: flight_key.clone(),
            flight: flight.clone(),
            flights: &self.flights,
            finished: false,
        };

        let result = (|| {
            if self.positive_enabled {
                if let Some((rcode, answers, authorities, additionals, ad)) =
                    self.cache.get_by_key(flight_key.key().as_slice())
                {
                    if let Some(recorder) = &self.recorder {
                        recorder.record_cache(true);
                        onetdns_forward::note_cache_hit();
                    }
                    return Ok(cached_message(
                        req,
                        rcode,
                        answers,
                        authorities,
                        additionals,
                        ad,
                    ));
                }
            }
            if let Some(rcode) = self.cache.failure_hit(flight_key.key().as_slice()) {
                if let Some(recorder) = &self.recorder {
                    recorder.record_cache(true);
                    onetdns_forward::note_cache_hit();
                }
                return Ok(cached_message(req, rcode, vec![], vec![], vec![], false));
            }

            if let Some(recorder) = &self.recorder {
                recorder.record_cache(false);
            }

            let epoch = self.cache.epoch();
            let response = match self.inner.resolve_outcome(req) {
                ResolveOutcome::Response(response) => response,
                ResolveOutcome::Failure(failure) => {
                    self.cache.remember_failure(epoch, flight_key.key().clone());
                    return Err(failure);
                }
            };
            self.cache.forget_failure(flight_key.key().as_slice());
            let neg_min = neg_soa_minimum(req, &response);
            let negative = response.header.rcode == ResponseCode::NXDomain.0
                || (response.header.rcode == ResponseCode::NoError.0
                    && neg_min.is_some()
                    && !has_requested_answer(req, &response.answers));
            let mut response = response;
            if self.positive_enabled {
                self.cache.clamp_outgoing_ttls(&mut response, negative);
                self.cache.put_by_key(
                    epoch,
                    flight_key.key(),
                    req,
                    response.header.rcode,
                    &response.answers,
                    &response.authorities,
                    &response.additionals,
                    response.header.authentic_data,
                    neg_min,
                );
            }
            Ok(response)
        })();

        leader_guard.finish(result.clone());
        match result {
            Ok(response) => ResolveOutcome::Response(retarget_response(response, req)),
            Err(failure) => ResolveOutcome::Failure(failure),
        }
    }
}

#[cfg(test)]
mod tests;
