//! The sharded store of answers and recent failures, and what it takes to be stored.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::{BoundedMap, MutexExt, Sharded};
use onetdns_proto::{Message, Record, RecordType, ResponseCode};

use super::answer::{age_records, has_requested_answer, relevant_negative_soa_minimum};
use super::entry::{Entry, StructuredEntry};
use super::key::{CacheKey, FailureKey, FlightKey, MAX_CACHED_REQUEST_WIRE};
use super::ttl::cache_dnssec_ttl_cap;

/// Doubles with each repeated failure, up to `FAILURE_CACHE_MAX_TTL`.
const FAILURE_CACHE_BASE_TTL: Duration = Duration::from_secs(5);
const FAILURE_CACHE_MAX_TTL: Duration = Duration::from_secs(300);

#[derive(Clone, Copy)]
struct FailureEntry {
    expiry: Instant,
    attempts: u8,
}

/// Cache generation taken before resolution starts. Every store takes one, so an answer returning
/// after a clear carries an old generation and is not stored. Obtained outside this module only
/// through `epoch`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct CacheEpoch(u64);

/// Sharded response cache plus recent failures.
pub struct NativeCache {
    shards: Vec<Mutex<BoundedMap<CacheKey, Entry>>>,
    failures: Sharded<BoundedMap<FailureKey, FailureEntry>>,
    /// Bumped on every clear. `clear` bumps it before emptying anything, and stores recheck it
    /// under the target lock, so an answer from a resolution started before a clear does not
    /// survive it.
    epoch: AtomicU64,
    mask: usize,
    /// SipHash, shared with the shard maps: one hash picks the shard and finds the key.
    hasher: RandomState,
    min_ttl: u32,
    max_ttl: u32,

    neg_min: u32,
    neg_max: u32,
}

impl NativeCache {
    pub fn new(
        capacity: usize,
        shards: usize,
        min_ttl: u32,
        max_ttl: u32,
        neg_min: u32,
        neg_max: u32,
    ) -> Self {
        let capacity = capacity.max(1);
        let requested = shards.clamp(1, capacity);
        let max_power = 1usize << (usize::BITS - 1 - capacity.leading_zeros());
        let nshards = requested
            .checked_next_power_of_two()
            .unwrap_or(max_power)
            .min(max_power);
        let base = capacity / nshards;
        let remainder = capacity % nshards;
        let hasher = RandomState::new();
        let shards = (0..nshards)
            .map(|index| {
                let part = base + usize::from(index < remainder);
                Mutex::new(BoundedMap::with_hasher(part, hasher.clone()))
            })
            .collect();
        Self {
            shards,
            failures: Sharded::maps(capacity.clamp(64, 4096)),
            epoch: AtomicU64::new(0),
            mask: nshards - 1,
            hasher,
            min_ttl,
            max_ttl,
            neg_min,
            neg_max,
        }
    }

    /// Caps outgoing TTLs like the stored copy. A miss sends the upstream response as is; capping
    /// only the stored copy would give the first client a TTL beyond the config, and since that
    /// client is often a downstream cache, `max_ttl` would bound nothing. Only lowers TTLs, never
    /// raises them.
    ///
    /// `negative` is true for NXDOMAIN or for NODATA proven by an SOA; judging by an empty answer
    /// section alone would treat a referral as negative.
    pub fn clamp_outgoing_ttls(&self, response: &mut Message, negative: bool) {
        let section_cap = if negative { self.neg_max } else { self.max_ttl };
        for record in &mut response.answers {
            record.ttl = record.ttl.min(self.max_ttl);
        }
        for record in response
            .authorities
            .iter_mut()
            .chain(response.additionals.iter_mut())
        {
            if record.rtype == RecordType::OPT {
                continue;
            }
            record.ttl = record.ttl.min(section_cap);
        }
    }

    /// None when too long to store.
    pub(super) fn key(request: &Message) -> Option<CacheKey> {
        FlightKey::from_request(request)
            .filter(|key| key.as_slice().len() <= MAX_CACHED_REQUEST_WIRE)
    }

    /// The shard and the hash its map finds the key by. The high half picks the shard; the map
    /// keys its index by the low half.
    pub(super) fn place(&self, key: &[u8]) -> (&Mutex<BoundedMap<CacheKey, Entry>>, u64) {
        let hash = self.hasher.hash_one(key);
        (&self.shards[(hash >> 32) as usize & self.mask], hash)
    }

    /// Ages TTLs by the time elapsed and drops records that ran out.
    pub(super) fn get_by_key(
        &self,
        key: &[u8],
    ) -> Option<(u16, Vec<Record>, Vec<Record>, Vec<Record>, bool)> {
        let (shard, hash) = self.place(key);
        let mut shard = shard.lock_recover();
        let entry = shard.get_hashed(hash, key)?.clone();
        let now = Instant::now();
        let elapsed_secs = entry.elapsed_secs(now);
        if entry.is_expired_at(elapsed_secs) {
            shard.pop(key);
            return None;
        }
        drop(shard);
        match entry {
            Entry::Structured(entry) => {
                let mut answers = entry.answers.to_vec();
                let mut authorities = entry.authorities.to_vec();
                let mut additionals = entry.additionals.to_vec();
                age_records(&mut answers, u64::from(elapsed_secs));
                age_records(&mut authorities, u64::from(elapsed_secs));
                age_records(&mut additionals, u64::from(elapsed_secs));
                Some((
                    entry.rcode,
                    answers,
                    authorities,
                    additionals,
                    entry.authentic,
                ))
            }
            Entry::Wire(entry) => {
                let message = entry.parse_aged_at(elapsed_secs)?;
                Some((
                    message.header.rcode,
                    message.answers,
                    message.authorities,
                    message.additionals,
                    message.header.authentic_data,
                ))
            }
            Entry::LocalWire(entry) => {
                let message = entry.parse_aged_at(0)?;
                Some((
                    message.header.rcode,
                    message.answers,
                    message.authorities,
                    message.additionals,
                    message.header.authentic_data,
                ))
            }
            Entry::LocalWireMarker(_) => None,
        }
    }

    /// Must be taken before reading any state that decides the answer; taken after, an answer built
    /// from pre-clear state would be stored under the post-clear generation.
    pub(crate) fn epoch(&self) -> CacheEpoch {
        CacheEpoch(self.epoch.load(Ordering::Acquire))
    }

    /// Call with the target shard's lock held, or it races `clear`.
    pub(super) fn is_current(&self, epoch: CacheEpoch) -> bool {
        self.epoch.load(Ordering::Acquire) == epoch.0
    }

    #[allow(clippy::too_many_arguments)]
    /// Stores only when what was asked is in the answer, and a negative answer only with an
    /// authority record covering it; otherwise an injected unrelated answer would stay in the
    /// cache. The lifetime is the response's shortest TTL clamped to the configured bounds, and
    /// never past the signature expiry.
    ///
    /// `epoch` is taken before the resolution that built this response started.
    pub(super) fn put_by_key(
        &self,
        epoch: CacheEpoch,
        key: &CacheKey,
        request: &Message,
        rcode: u16,
        answers: &[Record],
        authorities: &[Record],
        additionals: &[Record],
        authentic: bool,
        neg_soa_min: Option<u32>,
    ) {
        if rcode != 0 && rcode != 3 {
            return;
        }
        let Some(question) = request.questions.first() else {
            return;
        };
        let mut answers: Vec<Record> = answers
            .iter()
            .filter(|record| record.class == question.qclass)
            .cloned()
            .collect();
        let mut authorities: Vec<Record> = authorities
            .iter()
            .filter(|record| record.class == question.qclass)
            .cloned()
            .collect();
        let mut additionals: Vec<Record> = additionals
            .iter()
            .filter(|record| record.rtype != RecordType::OPT && record.class == question.qclass)
            .cloned()
            .collect();
        let Some(dnssec_cap) =
            cache_dnssec_ttl_cap(authentic, &answers, &authorities, &additionals)
        else {
            return;
        };
        let has_requested_rrset = has_requested_answer(request, &answers);
        if rcode == ResponseCode::NXDomain.0 && has_requested_rrset {
            return;
        }
        let neg_soa_min = neg_soa_min
            .filter(|_| relevant_negative_soa_minimum(request, &answers, &authorities).is_some());

        if neg_soa_min.is_none() && (rcode == ResponseCode::NXDomain.0 || !has_requested_rrset) {
            return;
        }
        let answer_ttl = answers
            .iter()
            .map(|record| record.ttl)
            .min()
            .unwrap_or(0)
            .clamp(self.min_ttl, self.max_ttl);
        let negative_ttl = neg_soa_min.map(|ttl| ttl.clamp(self.neg_min, self.neg_max));
        let mut ttl = if answers.is_empty() {
            negative_ttl.unwrap_or(0)
        } else if rcode == ResponseCode::NXDomain.0
            || (!has_requested_rrset && negative_ttl.is_some())
        {
            answer_ttl.min(negative_ttl.unwrap_or(answer_ttl))
        } else {
            answer_ttl
        };
        ttl = ttl.min(dnssec_cap);
        if ttl == 0 {
            return;
        }
        for record in &mut answers {
            record.ttl = record.ttl.clamp(self.min_ttl, self.max_ttl);
            record.ttl = record.ttl.min(dnssec_cap);
        }
        if rcode == ResponseCode::NXDomain.0 || !has_requested_rrset {
            for record in &mut authorities {
                if record.rtype == RecordType::SOA {
                    record.ttl = ttl;
                }
            }
        }
        let section_cap = if rcode == ResponseCode::NXDomain.0 || !has_requested_rrset {
            self.neg_max
        } else {
            self.max_ttl
        };
        for record in authorities.iter_mut().chain(additionals.iter_mut()) {
            record.ttl = record.ttl.min(section_cap);
        }
        for record in &mut authorities {
            record.ttl = record.ttl.min(dnssec_cap);
        }
        for record in &mut additionals {
            record.ttl = record.ttl.min(dnssec_cap);
        }
        let now = Instant::now();
        let entry = StructuredEntry {
            rcode,
            answers: answers.into_boxed_slice(),
            authorities: authorities.into_boxed_slice(),
            additionals: additionals.into_boxed_slice(),
            authentic,
            inserted: now,
            lifetime_secs: ttl,
        };
        let mut shard = self.place(key.as_slice()).0.lock_recover();
        if self.is_current(epoch) {
            shard.put(key.clone(), Entry::Structured(Arc::new(entry)));
        }
    }

    pub(super) fn failure_hit(&self, key: &[u8]) -> Option<u16> {
        let hash = self.failures.hash(key);
        let mut failures = self.failures.lock_hashed(hash);
        match failures.get_hashed(hash, key).copied() {
            Some(entry) if Instant::now() < entry.expiry => Some(ResponseCode::ServFail.0),
            Some(_) => None,
            None => None,
        }
    }

    /// Each repeat doubles the period, since retrying a dead upstream at a fixed interval costs
    /// more.
    ///
    /// `epoch` is taken before the failed resolution started.
    pub(super) fn remember_failure(&self, epoch: CacheEpoch, key: FailureKey) {
        let now = Instant::now();
        let mut failures = self.failures.lock(key.as_slice());
        if !self.is_current(epoch) {
            return;
        }
        let attempts = failures
            .get(&key)
            .map(|entry| entry.attempts.saturating_add(1))
            .unwrap_or(1)
            .min(8);
        let multiplier = 1u32 << u32::from(attempts.saturating_sub(1));
        let ttl = FAILURE_CACHE_BASE_TTL
            .checked_mul(multiplier)
            .unwrap_or(FAILURE_CACHE_MAX_TTL)
            .min(FAILURE_CACHE_MAX_TTL);
        failures.put(
            key,
            FailureEntry {
                expiry: now + ttl,
                attempts,
            },
        );
    }

    pub(super) fn forget_failure(&self, key: &[u8]) {
        self.failures.lock(key).pop(key);
    }

    /// Returns how many were removed. Change any state that affects answers before calling this;
    /// otherwise a resolution taking the new generation reads the old state, and its answer lands
    /// in the emptied cache.
    pub fn clear(&self) -> usize {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let mut n = 0;
        for s in &self.shards {
            let mut g = s.lock_recover();
            n += g.len();
            g.clear();
        }
        for mut failures in self.failures.each() {
            n += failures.len();
            failures.clear();
        }
        n
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock_recover().len()).sum()
    }
}

#[cfg(test)]
mod tests;
