//! The sharded store of answers and recent failures, and what it takes to be stored.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_core::{BoundedMap, FilterVerdict, MutexExt, Sharded, Uptime};
use onetdns_proto::alias::answers_question;
use onetdns_proto::{Message, Record, RecordType, ResponseCode};

use super::answer::{age_records, negative_soa_minimum, reply, servfail};
use super::entry::{Entry, NsRuleEntry, StructuredEntry};
use super::key::{CacheKey, FailureKey};
use super::ttl::cache_dnssec_ttl_cap;
use crate::native::ResolveOutcome;

/// Doubles with each repeated failure, up to `FAILURE_CACHE_MAX_TTL`.
const FAILURE_CACHE_BASE_TTL: Duration = Duration::from_secs(5);
const FAILURE_CACHE_MAX_TTL: Duration = Duration::from_secs(300);

/// What an entry of a cache holding answers may hold on average: the largest answer one datagram
/// brings. Most answers are far smaller, so such a cache still counts answers.
pub(crate) const ENTRY_ALLOWANCE: usize = onetdns_forward::UPSTREAM_UDP_PAYLOAD as usize;

/// What a slot is charged against its shard's budget, key and entry together.
pub(super) fn slot_bytes(key: &[u8], entry: &Entry) -> usize {
    key.len() + entry.footprint()
}

#[derive(Clone, Copy)]
struct FailureEntry {
    expiry: Uptime,
    attempts: u8,
}

/// Cache generation taken before resolution starts. Every store takes one, so an answer returning
/// after a clear carries an old generation and is not stored. Obtained outside this module only
/// through `epoch`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct CacheEpoch(u64);

/// Sharded response cache plus recent failures.
pub(super) struct NativeCache {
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
    pub(super) fn new(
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
                let budget = part.saturating_mul(ENTRY_ALLOWANCE);
                Mutex::new(BoundedMap::weighted(part, budget, hasher.clone()))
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
    pub(super) fn clamp_outgoing_ttls(&self, request: &Message, response: &mut Message) {
        // NXDOMAIN, or NODATA proven by an SOA; an empty answer section alone may be a referral.
        let negative = response.header.rcode == ResponseCode::NXDomain.0
            || (response.header.rcode == ResponseCode::NoError.0
                && !answers_question(request, &response.answers)
                && negative_soa_minimum(request, &response.answers, &response.authorities)
                    .is_some());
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

    /// The shard and the hash its map finds the key by. The high half picks the shard; the map
    /// keys its index by the low half.
    pub(super) fn place(&self, key: &[u8]) -> (&Mutex<BoundedMap<CacheKey, Entry>>, u64) {
        let hash = self.hasher.hash_one(key);
        (&self.shards[(hash >> 32) as usize & self.mask], hash)
    }

    /// The stored answer, as a response to `request`, with the name server rule stored with it.
    /// TTLs are aged by the time elapsed, and records that ran out are dropped.
    pub(super) fn answer(&self, key: &[u8], request: &Message) -> Option<ResolveOutcome> {
        let (shard, hash) = self.place(key);
        let now = Uptime::now();
        let mut shard = shard.lock_recover();
        let entry = shard.get_hashed(hash, key)?.clone();
        let elapsed_secs = entry.elapsed_secs(now);
        if entry.is_expired_at(elapsed_secs) {
            shard.pop(key);
            return None;
        }
        drop(shard);
        let aged = |entry: &StructuredEntry| {
            let aged = |records: &[Record]| {
                let mut records = records.to_vec();
                age_records(&mut records, u64::from(elapsed_secs));
                records
            };
            let sections = [
                aged(&entry.answers),
                aged(&entry.authorities),
                aged(&entry.additionals),
            ];
            reply(request, entry.rcode, entry.authentic, sections)
        };
        Some(match entry {
            Entry::Structured(entry) => ResolveOutcome::Response(aged(&entry)),
            Entry::NsRule(entry) => ResolveOutcome::NsRule(aged(&entry.answer), entry.rule.clone()),
            Entry::Wire(wire) | Entry::LocalWire(wire) => {
                let Message {
                    header,
                    answers,
                    authorities,
                    additionals,
                    ..
                } = wire.parse_aged_at(elapsed_secs)?;
                let sections = [answers, authorities, additionals];
                ResolveOutcome::Response(reply(
                    request,
                    header.rcode,
                    header.authentic_data,
                    sections,
                ))
            }
            Entry::LocalWireMarker(_) => return None,
        })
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

    /// Stores only when what was asked is in the answer, and a negative answer only with an
    /// authority record covering it; otherwise an injected unrelated answer would stay in the
    /// cache. The lifetime is the response's shortest TTL clamped to the configured bounds, and
    /// never past the signature expiry. `rule` is the name server rule the resolution met.
    ///
    /// `epoch` is taken before the resolution that built `response` started.
    pub(super) fn store(
        &self,
        epoch: CacheEpoch,
        key: &CacheKey,
        request: &Message,
        response: &Message,
        rule: Option<&FilterVerdict>,
    ) {
        let rcode = response.header.rcode;
        let nxdomain = rcode == ResponseCode::NXDomain.0;
        if rcode != ResponseCode::NoError.0 && !nxdomain {
            return;
        }
        let Some(question) = request.questions.first() else {
            return;
        };
        let in_class = |records: &[Record]| -> Vec<Record> {
            records
                .iter()
                .filter(|record| record.class == question.qclass && record.rtype != RecordType::OPT)
                .cloned()
                .collect()
        };
        let mut answers = in_class(&response.answers);
        let mut authorities = in_class(&response.authorities);
        let mut additionals = in_class(&response.additionals);
        let authentic = response.header.authentic_data;
        let Some(dnssec_cap) =
            cache_dnssec_ttl_cap(authentic, &answers, &authorities, &additionals)
        else {
            return;
        };
        let answered = answers_question(request, &answers);
        if nxdomain && answered {
            return;
        }
        let negative = nxdomain || !answered;
        let negative_ttl = if negative {
            let Some(minimum) = negative_soa_minimum(request, &answers, &authorities) else {
                return;
            };
            Some(minimum.clamp(self.neg_min, self.neg_max))
        } else {
            None
        };
        let answer_ttl = answers
            .iter()
            .map(|record| record.ttl)
            .min()
            .map(|ttl| ttl.clamp(self.min_ttl, self.max_ttl));
        let ttl = answer_ttl
            .into_iter()
            .chain(negative_ttl)
            .min()
            .unwrap_or(0)
            .min(dnssec_cap);
        if ttl == 0 {
            return;
        }
        for record in &mut answers {
            record.ttl = record.ttl.clamp(self.min_ttl, self.max_ttl).min(dnssec_cap);
        }
        if negative {
            for record in &mut authorities {
                if record.rtype == RecordType::SOA {
                    record.ttl = ttl;
                }
            }
        }
        let section_cap = if negative { self.neg_max } else { self.max_ttl };
        for record in authorities.iter_mut().chain(additionals.iter_mut()) {
            record.ttl = record.ttl.min(section_cap).min(dnssec_cap);
        }
        let answer = StructuredEntry {
            rcode,
            answers: answers.into_boxed_slice(),
            authorities: authorities.into_boxed_slice(),
            additionals: additionals.into_boxed_slice(),
            authentic,
            inserted: Uptime::now(),
            lifetime_secs: ttl,
        };
        self.insert(
            epoch,
            key,
            match rule {
                Some(rule) => Entry::NsRule(Arc::new(NsRuleEntry {
                    answer,
                    rule: rule.clone(),
                })),
                None => Entry::Structured(Arc::new(answer)),
            },
        );
    }

    /// An answer without a name server rule does not replace a live one with a rule: it comes
    /// from a path or a filter that does not look for the rules, and in its place the answer would
    /// reach every client. An answer with a rule stays no longer than the TTL of the rule's
    /// response, clamped to the cache's TTL bounds.
    fn insert(&self, epoch: CacheEpoch, key: &CacheKey, entry: Entry) {
        let bytes = slot_bytes(key.as_slice(), &entry);
        let mut shard = self.place(key.as_slice()).0.lock_recover();
        let ruled = |current: &Entry| {
            matches!(current, Entry::NsRule(_))
                && current.remaining_lifetime(Uptime::now()).is_some()
        };
        let keeps_rule =
            !matches!(entry, Entry::NsRule(_)) && shard.peek(key.as_slice()).is_some_and(ruled);
        if self.is_current(epoch) && !keeps_rule {
            shard.put_weighted(key.clone(), entry, bytes);
        }
    }

    /// SERVFAIL for `request` while its last resolution failed recently.
    pub(super) fn failure(&self, key: &[u8], request: &Message) -> Option<Message> {
        let hash = self.failures.hash(key);
        let expiry = self
            .failures
            .lock_hashed(hash)
            .get_hashed(hash, key)?
            .expiry;
        (Uptime::now() < expiry).then(|| servfail(request))
    }

    /// Each repeat doubles the period, since retrying a dead upstream at a fixed interval costs
    /// more.
    ///
    /// `epoch` is taken before the failed resolution started.
    pub(super) fn remember_failure(&self, epoch: CacheEpoch, key: FailureKey) {
        let now = Uptime::now();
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
    pub(super) fn clear(&self) -> usize {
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
