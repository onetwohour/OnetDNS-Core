//! The store of answers and recent failures, and what it takes to be stored.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::{BoundedMap, FilterVerdict, Sharded, Uptime};
use onetdns_proto::alias::answers_question;
use onetdns_proto::{Message, Record, RecordType, ResponseCode};

use super::answer::{age_records, negative_soa_minimum, reply, servfail};
use super::entry::{Entry, NsRuleEntry, StructuredEntry};
use super::key::{CacheKey, FailureKey};
use super::table::{Found, Table, Writer};
use super::ttl::cache_dnssec_ttl_cap;
use crate::native::ResolveOutcome;

/// The least time RFC 9520 lets a resolver remember a failure.
const FAILURE_CACHE_MIN_TTL: Duration = Duration::from_secs(1);
/// RFC 9520 remembers a resolution failure no longer than five minutes.
const FAILURE_CACHE_MAX_TTL: Duration = Duration::from_secs(300);

/// How long to remember a failure: a repeat of one remembered for `previous` doubles it, since
/// retrying a dead upstream at a fixed interval costs more (RFC 9520).
pub(crate) fn failure_ttl(previous: Option<Duration>) -> Duration {
    previous.map_or(FAILURE_CACHE_MIN_TTL, |ttl| {
        ttl.saturating_mul(2).min(FAILURE_CACHE_MAX_TTL)
    })
}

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
    ttl: Duration,
}

/// Cache generation taken before resolution starts. Every store takes one, so an answer returning
/// after a clear carries an old generation and is not stored. Obtained outside this module only
/// through `epoch`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct CacheEpoch(u64);

/// The response cache plus recent failures.
pub(super) struct NativeCache {
    table: Table,
    failures: Sharded<BoundedMap<FailureKey, FailureEntry>>,
    /// Bumped on every clear. `clear` bumps it before emptying anything, and stores recheck it
    /// under the target lock, so an answer from a resolution started before a clear does not
    /// survive it.
    epoch: AtomicU64,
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
        Self {
            table: Table::new(capacity, shards, ENTRY_ALLOWANCE),
            failures: Sharded::weighted_maps(capacity, ENTRY_ALLOWANCE),
            epoch: AtomicU64::new(0),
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

    /// Reads without a lock other threads share. The entry stays readable while the result lives.
    pub(super) fn find(&self, key: &[u8]) -> Option<Found<'_, Entry>> {
        self.table.find(key)
    }

    /// Changes `key`'s entry under its shard's lock. This thread must hold no `Found`.
    pub(super) fn write<R>(&self, key: &[u8], write: impl FnOnce(&mut Writer<'_>) -> R) -> R {
        self.table.write(key, write)
    }

    /// Removes `key`'s entry if it has run out by `now`. A read that finds an expired entry calls
    /// this once the read has ended, so the entry does not hold its share of the budget until
    /// eviction reaches it.
    pub(super) fn remove_expired(&self, key: &[u8], now: Uptime) {
        self.table.write(key, |shard| {
            shard.remove_if(|entry| entry.remaining_lifetime(now).is_none());
        });
    }

    /// The stored answer, as a response to `request`, with the name server rule stored with it.
    /// TTLs are aged by the time elapsed, and records that ran out are dropped.
    pub(super) fn answer(&self, key: &[u8], request: &Message) -> Option<ResolveOutcome> {
        let now = Uptime::now();
        let entry = self.table.find(key)?;
        let elapsed_secs = entry.elapsed_secs(now);
        if entry.is_expired_at(elapsed_secs) {
            drop(entry);
            self.remove_expired(key, now);
            return None;
        }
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
        Some(match &*entry {
            Entry::Structured(entry) => ResolveOutcome::Response(aged(entry)),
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
    /// `epoch` is taken before the resolution that built `response` started. `kept`: the answer
    /// comes from the shared cache, which applied the minimum TTLs when it stored it, so applying
    /// them again would keep it past its expiry there.
    pub(super) fn store(
        &self,
        epoch: CacheEpoch,
        key: &CacheKey,
        request: &Message,
        response: &Message,
        rule: Option<&FilterVerdict>,
        kept: bool,
    ) {
        let (min_ttl, neg_min) = if kept {
            (0, 0)
        } else {
            (self.min_ttl, self.neg_min)
        };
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
            Some(minimum.clamp(neg_min, self.neg_max))
        } else {
            None
        };
        let answer_ttl = answers
            .iter()
            .map(|record| record.ttl)
            .min()
            .map(|ttl| ttl.clamp(min_ttl, self.max_ttl));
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
            record.ttl = record.ttl.clamp(min_ttl, self.max_ttl).min(dnssec_cap);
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
        self.table.write(key.as_slice(), |shard| {
            let ruled = |current: &Entry| {
                matches!(current, Entry::NsRule(_))
                    && current.remaining_lifetime(Uptime::now()).is_some()
            };
            let keeps_rule = !matches!(entry, Entry::NsRule(_)) && shard.peek().is_some_and(ruled);
            if self.is_current(epoch) && !keeps_rule {
                shard.put(key.clone(), entry, bytes);
            }
        });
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

    /// A failure still remembered came from the same try, or one alongside it: no query asks
    /// upstream while it holds, so it is not a repeat.
    ///
    /// `epoch` is taken before the failed resolution started.
    pub(super) fn remember_failure(&self, epoch: CacheEpoch, key: FailureKey) {
        let now = Uptime::now();
        let mut failures = self.failures.lock(key.as_slice());
        if !self.is_current(epoch) {
            return;
        }
        let previous = match failures.get(&key) {
            Some(entry) if now < entry.expiry => return,
            entry => entry.map(|entry| entry.ttl),
        };
        let ttl = failure_ttl(previous);
        let bytes = key.as_slice().len() + std::mem::size_of::<FailureEntry>();
        failures.put_weighted(
            key,
            FailureEntry {
                expiry: now + ttl,
                ttl,
            },
            bytes,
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
        let mut n = self.table.clear();
        for mut failures in self.failures.each() {
            n += failures.len();
            failures.clear();
        }
        n
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.table.len()
    }
}

#[cfg(test)]
mod tests;
