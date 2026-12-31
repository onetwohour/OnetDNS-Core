use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::{FilterVerdict, Hashed, Uptime};
use onetdns_proto::alias::answers_question;
use onetdns_proto::{Message, Record, RecordType, ResponseCode};

use super::answer::{age_records, negative_soa_minimum, reply, servfail};
use super::entry::{Entry, NsRuleEntry, StructuredEntry};
use super::key::KeyRef;
use super::marks::Marks;
use super::stale::StaleRules;
use super::table::{Found, Slot, Table, Writer};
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

/// Taken before resolving, so an answer that returns after a clear is not stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct CacheEpoch(u64);

pub(super) struct NativeCache {
    table: Table,
    /// Bumped before the table is emptied; stores recheck it under the target's lock.
    epoch: AtomicU64,
    min_ttl: u32,
    max_ttl: u32,
    neg_min: u32,
    neg_max: u32,
    pub(super) prefetch_pct: Option<u32>,
    pub(super) stale: Option<StaleRules>,
}

pub(super) enum Stored {
    Hit(ResolveOutcome),
    Due(ResolveOutcome),
    Overdue,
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
            epoch: AtomicU64::new(0),
            min_ttl,
            max_ttl,
            neg_min,
            neg_max,
            prefetch_pct: None,
            stale: None,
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

    pub(super) fn hashed<K: Hash>(&self, key: K) -> Hashed<K> {
        self.table.hashed(key)
    }

    pub(super) fn find(&self, key: KeyRef<'_>) -> Option<Found<'_, Slot>> {
        self.table.find(key)
    }

    pub(super) fn write<R>(&self, key: KeyRef<'_>, write: impl FnOnce(&mut Writer<'_>) -> R) -> R {
        self.table.write(key, write)
    }

    fn remove_over(&self, key: KeyRef<'_>, now: Uptime) {
        self.table.write(key, |shard| {
            shard.remove_if(|slot| !self.lasts(slot, slot.entry.elapsed_secs(now)));
        });
    }

    pub(super) fn look(&self, key: KeyRef<'_>, request: &Message) -> Option<Stored> {
        let now = Uptime::now();
        let slot = self.table.find(key)?;
        let age = slot.entry.elapsed_secs(now);
        if !slot.entry.is_expired_at(age) {
            let answer = Self::answer(&slot.entry, request, age, now)?;
            let due = slot.marks.claim(age);
            return Some(if due { Stored::Due } else { Stored::Hit }(answer));
        }
        if !self.lasts(&slot, age) {
            drop(slot);
            self.remove_over(key, now);
            return None;
        }
        if age >= slot.marks.due() {
            return Some(Stored::Overdue);
        }
        drop(slot);
        let stale = self.stale(key, request)?;
        Some(Stored::Hit(ResolveOutcome::Stale(stale)))
    }

    fn answer(
        entry: &Entry,
        request: &Message,
        elapsed_secs: u32,
        now: Uptime,
    ) -> Option<ResolveOutcome> {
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
            Entry::Failure { until, .. } => {
                return (now < *until).then(|| ResolveOutcome::Response(servfail(request)));
            }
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

    pub(super) fn store(
        &self,
        epoch: CacheEpoch,
        key: KeyRef<'_>,
        request: &Message,
        response: &Message,
        rule: Option<&FilterVerdict>,
        minimums_applied: bool,
    ) {
        match self.entry(request, response, rule, minimums_applied) {
            Some((entry, marks)) => self.table.write(key, |slot| {
                if self.is_current(epoch) {
                    slot.put(entry, marks);
                }
            }),
            // It still ends the answer before it.
            None if self.table.find(key).is_some() => self.table.write(key, |slot| {
                slot.remove_if(|_| self.is_current(epoch));
            }),
            None => {}
        }
    }

    fn entry(
        &self,
        request: &Message,
        response: &Message,
        rule: Option<&FilterVerdict>,
        minimums_applied: bool,
    ) -> Option<(Entry, Marks)> {
        let (min_ttl, neg_min) = if minimums_applied {
            (0, 0)
        } else {
            (self.min_ttl, self.neg_min)
        };
        let rcode = response.header.rcode;
        let nxdomain = rcode == ResponseCode::NXDomain.0;
        if rcode != ResponseCode::NoError.0 && !nxdomain {
            return None;
        }
        let question = request.questions.first()?;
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
        let dnssec_cap = cache_dnssec_ttl_cap(authentic, &answers, &authorities, &additionals)?;
        let answered = answers_question(request, &answers);
        if nxdomain && answered {
            return None;
        }
        let negative = nxdomain || !answered;
        let negative_ttl = if negative {
            let minimum = negative_soa_minimum(request, &answers, &authorities)?;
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
            return None;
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
        let renewed = rule.is_none() && !nxdomain && !answers.is_empty();
        let pct = self.prefetch_pct.filter(|_| renewed).unwrap_or(100);
        let due = (u64::from(ttl) * u64::from(pct) / 100).max(1) as u32;
        let stale_ok = self.stale.is_some() && rule.is_none() && !negative;
        let answer = StructuredEntry {
            rcode,
            answers: answers.into_boxed_slice(),
            authorities: authorities.into_boxed_slice(),
            additionals: additionals.into_boxed_slice(),
            authentic,
            inserted: Uptime::now(),
            lifetime_secs: ttl,
        };
        let entry = match rule {
            Some(rule) => Entry::NsRule(Arc::new(NsRuleEntry {
                answer,
                rule: rule.clone(),
            })),
            None => Entry::Structured(Arc::new(answer)),
        };
        Some((entry, Marks::new(due, stale_ok)))
    }

    pub(super) fn fail(&self, epoch: CacheEpoch, key: KeyRef<'_>, outcome: &ResolveOutcome) {
        let asked =
            !matches!(outcome, ResolveOutcome::Failure(failure) if !failure.is_remembered());
        if let Some(slot) = self.table.find(key) {
            let age = slot.entry.elapsed_secs(Uptime::now());
            if !slot.entry.is_failure() && self.lasts(&slot, age) {
                if asked {
                    slot.marks.back_off(age);
                } else {
                    slot.marks.put_off(age);
                }
                return;
            }
        }
        match outcome {
            ResolveOutcome::Failure(_) if asked => self.remember_failure(epoch, key),
            ResolveOutcome::Failure(_) => {}
            _ => self.forget_failure(key),
        }
    }

    /// One still remembered came from the same try, so it is not a repeat.
    fn remember_failure(&self, epoch: CacheEpoch, key: KeyRef<'_>) {
        let now = Uptime::now();
        self.table.write(key, |writer| {
            let mut previous = None;
            if let Some(slot) = writer.get() {
                match &slot.entry {
                    Entry::Failure { until, .. } if now < *until => return,
                    Entry::Failure { secs, .. } => {
                        previous = Some(Duration::from_secs(u64::from(*secs)));
                    }
                    entry if self.lasts(slot, entry.elapsed_secs(now)) => return,
                    _ => {}
                }
            }
            if self.is_current(epoch) {
                let ttl = failure_ttl(previous);
                let failure = Entry::Failure {
                    until: now + ttl,
                    secs: ttl.as_secs() as u16,
                };
                writer.put(failure, Marks::default());
            }
        });
    }

    pub(super) fn forget_failure(&self, key: KeyRef<'_>) {
        // The read ends here: a write that frees waits for it.
        let known = self.find(key).is_some_and(|slot| slot.entry.is_failure());
        if known {
            self.table.write(key, |writer| {
                writer.remove_if(|slot| slot.entry.is_failure())
            });
        }
    }

    /// Change what affects answers first, or old ones land in the emptied cache.
    pub(super) fn clear(&self) -> usize {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.table.clear()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/store.rs"]
mod tests;
