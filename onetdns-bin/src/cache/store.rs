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

/// RFC 9520.
const FAILURE_CACHE_MIN_TTL: Duration = Duration::from_secs(1);
/// RFC 9520.
const FAILURE_CACHE_MAX_TTL: Duration = Duration::from_secs(300);

/// RFC 9520: each repeat doubles it.
pub(crate) fn failure_ttl(previous: Option<Duration>) -> Duration {
    previous.map_or(FAILURE_CACHE_MIN_TTL, |ttl| {
        ttl.saturating_mul(2).min(FAILURE_CACHE_MAX_TTL)
    })
}

/// The largest answer one datagram brings, so most caches still count answers.
pub(crate) const ENTRY_ALLOWANCE: usize = onetdns_forward::UPSTREAM_UDP_PAYLOAD as usize;

pub(super) fn slot_bytes(key: &[u8], entry: &Entry) -> usize {
    key.len() + entry.footprint()
}

#[derive(Clone, Copy)]
struct FailureEntry {
    expiry: Uptime,
    ttl: Duration,
}

/// Taken before resolving, so an answer that returns after a clear is not stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct CacheEpoch(u64);

pub(super) struct NativeCache {
    table: Table,
    failures: Sharded<BoundedMap<FailureKey, FailureEntry>>,
    /// Bumped before anything is emptied; stores recheck it under the target's lock.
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

    /// The first client would otherwise get a TTL beyond the config.
    pub(super) fn clamp_outgoing_ttls(&self, request: &Message, response: &mut Message) {
        // NODATA needs an SOA; an empty answer section alone may be a referral.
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

    pub(super) fn find(&self, key: &[u8]) -> Option<Found<'_, Entry>> {
        self.table.find(key)
    }

    pub(super) fn write<R>(&self, key: &[u8], write: impl FnOnce(&mut Writer<'_>) -> R) -> R {
        self.table.write(key, write)
    }

    pub(super) fn remove_expired(&self, key: &[u8], now: Uptime) {
        self.table.write(key, |shard| {
            shard.remove_if(|entry| entry.remaining_lifetime(now).is_none());
        });
    }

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

    /// Take it before reading any state that decides the answer.
    pub(crate) fn epoch(&self) -> CacheEpoch {
        CacheEpoch(self.epoch.load(Ordering::Acquire))
    }

    /// Call with the target shard's lock held, or it races `clear`.
    pub(super) fn is_current(&self, epoch: CacheEpoch) -> bool {
        self.epoch.load(Ordering::Acquire) == epoch.0
    }

    /// `kept`: from the shared cache, which has already applied the minimum TTLs.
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

    fn insert(&self, epoch: CacheEpoch, key: &CacheKey, entry: Entry) {
        let bytes = slot_bytes(key.as_slice(), &entry);
        self.table.write(key.as_slice(), |shard| {
            if self.is_current(epoch) {
                shard.put(key.clone(), entry, bytes);
            }
        });
    }

    pub(super) fn failure(&self, key: &[u8], request: &Message) -> Option<Message> {
        let hash = self.failures.hash(key);
        let expiry = self
            .failures
            .lock_hashed(hash)
            .get_hashed(hash, key)?
            .expiry;
        (Uptime::now() < expiry).then(|| servfail(request))
    }

    /// One still remembered came from the same try, so it is not a repeat.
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

    /// Change what affects answers first, or old ones land in the emptied cache.
    pub(super) fn clear(&self) -> usize {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let mut n = self.table.clear();
        for mut failures in self.failures.each() {
            n += failures.len();
            failures.clear();
        }
        n
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/store.rs"]
mod tests;
