use std::borrow::Borrow;
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use onetdns_core::{FilterVerdict, Hashed, Uptime};
use onetdns_proto::alias::answers_question;
use onetdns_proto::labels::MAX_NAME_LEN;
use onetdns_proto::walk::skip_name;
use onetdns_proto::wire::HEADER_LEN;
use onetdns_proto::{Edns, Message, RecordType, ResponseCode, Writer, EDE_OPTION};

use super::capacity::{Capacity, ENTRY_ALLOWANCE};
use super::entry::{Content, Entry, Kind};
use super::key::KeyRef;
use super::marks::Marks;
use super::stale::StaleRules;
use super::table::{Found, Table};
use super::ttl::{cache_dnssec_ttl_cap, negative_soa_minimum, FAILURE_CACHE_MAX_TTL};
use super::wire::push_opt;
use crate::answer::{error_resp, minimize};
use crate::cache::failure_ttl;
use crate::cache::key::TYPE_AND_CLASS_LEN;
use crate::outcome::{ResolveOutcome, Ticket};

/// Taken before resolving, so an answer that returns after a clear is not stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CacheEpoch(u64);

#[derive(Clone, Copy)]
pub(super) struct TtlBounds {
    pub(super) min: u32,
    pub(super) max: u32,
    pub(super) neg_min: u32,
    pub(super) neg_max: u32,
}

pub(super) struct NativeCache {
    table: Table,
    /// Bumped before the table is emptied; stores recheck it under the target's lock.
    epoch: AtomicU64,
    spaces: AtomicU64,
    ttls: TtlBounds,
    pub(super) minimal: bool,
    pub(super) prefetch_pct: Option<u32>,
    pub(super) stale: Option<StaleRules>,
}

#[derive(Clone, Copy)]
pub(super) struct Asked<'a> {
    pub(super) key: KeyRef<'a>,
    pub(super) request: &'a Message,
    pub(super) now: Uptime,
}

pub(super) enum Stored {
    Hit(ResolveOutcome),
    Due(ResolveOutcome),
    Overdue,
}

thread_local! {
    static SCRATCH: RefCell<Writer> = RefCell::new(Writer::new());
}

impl NativeCache {
    pub(super) fn new(capacity: Capacity, shards: usize, ttls: TtlBounds) -> Self {
        let (entries, allowance) = match capacity {
            Capacity::ByMemory => (capacity.bytes() / Table::LEAST_SLOT, Table::LEAST_ENTRY),
            Capacity::Entries(entries) => (entries, ENTRY_ALLOWANCE),
        };
        let table = Table::new(entries, shards, allowance);
        table.claim(&capacity.leftover().claim(capacity.bytes()));
        Self {
            table,
            epoch: AtomicU64::new(0),
            spaces: AtomicU64::new(0),
            ttls,
            minimal: false,
            prefetch_pct: None,
            stale: None,
        }
    }

    /// A salt for the keys of one space; an odd factor makes the low halves all differ.
    pub(super) fn new_space(&self) -> u64 {
        let space = self.spaces.fetch_add(1, Ordering::Relaxed);
        space.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }

    pub(super) fn hashed<K: Borrow<[u8]>>(&self, key: K) -> Hashed<K> {
        self.table.hashed(key)
    }

    pub(super) fn find(&self, key: KeyRef<'_>) -> Option<Found<'_>> {
        self.table.find(key)
    }

    pub(super) fn find_again(&self, ticket: Ticket) -> Option<Found<'_>> {
        self.table.find_again(ticket)
    }

    pub(super) fn look(&self, asked: Asked<'_>) -> Option<Stored> {
        let Asked { key, request, now } = asked;
        let entry = self.table.find(key)?;
        let age = entry.age(now);
        if entry.is_failure() {
            let failed = || error_resp(request, ResponseCode::ServFail);
            let failed = (!entry.is_expired_at(age)).then(failed)?;
            return Some(Stored::Hit(ResolveOutcome::Response(failed)));
        }
        if !entry.is_expired_at(age) {
            let answer = parse(&entry, request, age)?;
            let answer = match entry.kind() {
                Kind::Ruled(rule) => ResolveOutcome::NsRule(answer, rule.clone()),
                _ => ResolveOutcome::Kept(answer, entry.ticket(key, age)),
            };
            let due = entry.marks().claim(age);
            return Some(if due { Stored::Due } else { Stored::Hit }(answer));
        }
        if !self.lasts(&entry, age) {
            drop(entry);
            self.remove_expired(key, now);
            return None;
        }
        if age >= entry.marks().due() {
            return Some(Stored::Overdue);
        }
        drop(entry);
        let stale = self.stale(asked)?;
        Some(Stored::Hit(ResolveOutcome::Stale(stale)))
    }

    fn lasts(&self, entry: &Entry, age: u32) -> bool {
        let window = self.stale.map_or(0, |rules| rules.window(entry));
        entry.secs_left(age, window) > 0
    }

    fn secs_of_use(&self, entry: &Entry, now: Uptime) -> u64 {
        let window = if entry.is_failure() {
            FAILURE_CACHE_MAX_TTL.as_secs()
        } else {
            self.stale.map_or(0, |rules| rules.window(entry))
        };
        entry.secs_left(entry.age(now), window)
    }

    fn insert(
        &self,
        key: KeyRef<'_>,
        now: Uptime,
        make: impl FnOnce(Option<&Entry>) -> Option<Box<Entry>>,
    ) -> Option<Ticket> {
        self.table
            .put(key, now, make, |entry| self.secs_of_use(entry, now))
    }

    pub(super) fn stale(&self, asked: Asked<'_>) -> Option<Message> {
        let rules = self.stale?;
        let entry = self.find(asked.key)?;
        let age = entry.age(asked.now);
        if !entry.is_expired_at(age) || !self.lasts(&entry, age) {
            return None;
        }
        let mut stale = parse(&entry, asked.request, 0)?;
        drop(entry);
        rules.mark(&mut stale);
        Some(stale)
    }

    fn remove_expired(&self, key: KeyRef<'_>, now: Uptime) {
        self.table
            .remove_if(key, |entry| !self.lasts(entry, entry.age(now)));
    }

    /// Take it before reading any state that decides the answer.
    pub(crate) fn epoch(&self) -> CacheEpoch {
        CacheEpoch(self.epoch.load(Ordering::Acquire))
    }

    /// Call with the target shard's lock held, or it races `clear`.
    fn is_current(&self, epoch: CacheEpoch) -> bool {
        self.epoch.load(Ordering::Acquire) == epoch.0
    }

    pub(super) fn store(
        &self,
        epoch: CacheEpoch,
        asked: Asked<'_>,
        response: &mut Message,
        rule: Option<&FilterVerdict>,
        minimums_applied: bool,
    ) -> Option<Ticket> {
        let Asked { key, request, now } = asked;
        let rcode = response.header.rcode;
        let nxdomain = rcode == ResponseCode::NXDomain.0;
        let decided = nxdomain || rcode == ResponseCode::NoError.0;
        let answered = decided && answers_question(request, &response.answers);
        // NODATA needs an SOA; an empty answer section alone may be a referral.
        let denied_for = if decided && !answered {
            negative_soa_minimum(request, &response.answers, &response.authorities)
        } else {
            None
        };
        let positive = answered && !nxdomain;
        if positive && self.minimal {
            minimize(response);
        }
        let whole = !response.header.truncated && is_of_one_class(request, response);
        let lasting = whole && (positive || denied_for.is_some());
        let lifetime = self.bound_ttls(response, denied_for, lasting, minimums_applied);
        let entry = lifetime.and_then(|lifetime_secs| {
            let renewed = rule.is_none() && !nxdomain && !response.answers.is_empty();
            let pct = self.prefetch_pct.filter(|_| renewed).unwrap_or(100);
            let due = (u64::from(lifetime_secs) * u64::from(pct) / 100).max(1) as u32;
            let stale_ok = self.stale.is_some() && rule.is_none() && positive;
            let kind = rule.map_or(Kind::Answer, Kind::Ruled);
            draft(key, response, |wire, ede| {
                Entry::new(Content {
                    kind,
                    key,
                    wire,
                    ede,
                    inserted: now,
                    lifetime_secs,
                    marks: Marks::new(due, stale_ok),
                })
            })
        });
        if let Some(entry) = entry {
            return self.insert(key, now, |_| self.is_current(epoch).then_some(entry));
        }
        if self.table.find(key).is_some() {
            self.table.remove_if(key, |_| self.is_current(epoch));
        }
        None
    }

    fn bound_ttls(
        &self,
        response: &mut Message,
        denied_for: Option<u32>,
        lasting: bool,
        minimums_applied: bool,
    ) -> Option<u32> {
        let ttls = self.ttls;
        let signed_for = lasting.then(|| {
            cache_dnssec_ttl_cap(
                response.header.authentic_data,
                &response.answers,
                &response.authorities,
                &response.additionals,
            )
        });
        let signed_for = signed_for.flatten();
        let (min, neg_min) = match signed_for {
            Some(_) if !minimums_applied => (ttls.min, ttls.neg_min),
            _ => (0, 0),
        };
        let negative = denied_for.is_some() || response.header.rcode == ResponseCode::NXDomain.0;
        let most = signed_for.unwrap_or(u32::MAX);
        let within = |ttl: u32, min: u32, max: u32| ttl.max(min).min(max).min(most);
        let (rest_min, rest_max) = if negative {
            (neg_min, ttls.neg_max)
        } else {
            (min, ttls.max)
        };
        let mut lifetime = denied_for.map_or(u32::MAX, |ttl| within(ttl, neg_min, ttls.neg_max));
        for record in &mut response.answers {
            record.ttl = within(record.ttl, min, ttls.max);
            lifetime = lifetime.min(record.ttl);
        }
        let rest = response.authorities.iter_mut();
        for record in rest.chain(&mut response.additionals) {
            if record.rtype != RecordType::OPT {
                record.ttl = within(record.ttl, rest_min, rest_max);
                lifetime = lifetime.min(record.ttl);
            }
        }
        signed_for?;
        if denied_for.is_some() && lifetime > 0 {
            for record in &mut response.authorities {
                if record.rtype == RecordType::SOA {
                    record.ttl = lifetime;
                }
            }
        }
        (lifetime > 0).then_some(lifetime)
    }

    pub(super) fn keep_local(&self, key: KeyRef<'_>, answer: &Message) -> Option<Ticket> {
        let (epoch, now) = (self.epoch(), Uptime::now());
        draft(key, answer, |wire, ede| {
            if let Some(kept) = self.table.find(key) {
                if kept.wire() == wire {
                    return Some(kept.ticket(key, 0));
                }
            }
            let entry = Entry::new(Content {
                kind: Kind::Local,
                key,
                wire,
                ede,
                inserted: now,
                lifetime_secs: u32::MAX,
                marks: Marks::default(),
            })?;
            self.insert(key, now, |_| self.is_current(epoch).then_some(entry))
        })
    }

    pub(super) fn fail(&self, epoch: CacheEpoch, asked: Asked<'_>, outcome: &ResolveOutcome) {
        let Asked { key, now, .. } = asked;
        let tried =
            !matches!(outcome, ResolveOutcome::Failure(failure) if !failure.is_remembered());
        if let Some(entry) = self.table.find(key) {
            let age = entry.age(now);
            if !entry.is_failure() && self.lasts(&entry, age) {
                if tried {
                    entry.marks().back_off(age);
                } else {
                    entry.marks().put_off(age);
                }
                return;
            }
        }
        match outcome {
            ResolveOutcome::Failure(_) if tried => self.remember_failure(epoch, key, now),
            ResolveOutcome::Failure(_) => {}
            _ => self.forget_failure(key),
        }
    }

    /// One still remembered came from the same try, so it is not a repeat.
    fn remember_failure(&self, epoch: CacheEpoch, key: KeyRef<'_>, now: Uptime) {
        self.insert(key, now, |known| {
            let mut previous = None;
            if let Some(known) = known {
                if self.lasts(known, known.age(now)) {
                    return None;
                }
                let failed = known.is_failure().then(|| known.lifetime_secs());
                previous = failed.map(|secs| Duration::from_secs(secs.into()));
            }
            if !self.is_current(epoch) {
                return None;
            }
            let mut wire = [0; HEADER_LEN + MAX_NAME_LEN + TYPE_AND_CLASS_LEN];
            let question = question_in(key)?;
            let wire = &mut wire[..HEADER_LEN + question.len()];
            wire[HEADER_LEN..].copy_from_slice(question);
            Entry::new(Content {
                kind: Kind::Failure,
                key,
                wire,
                ede: &[],
                inserted: now,
                lifetime_secs: failure_ttl(previous).as_secs() as u32,
                marks: Marks::default(),
            })
        });
    }

    pub(super) fn forget_failure(&self, key: KeyRef<'_>) {
        // The read ends here: a write that frees waits for it.
        let known = self.find(key).is_some_and(|entry| entry.is_failure());
        if known {
            self.table.remove_if(key, Entry::is_failure);
        }
    }

    /// Change what affects answers first, or old ones land in the emptied cache.
    pub(super) fn clear(&self) -> usize {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.table.clear()
    }
}

fn is_of_one_class(request: &Message, response: &Message) -> bool {
    let class = request.questions.first().map(|question| question.qclass);
    let mut records = [
        &response.answers,
        &response.authorities,
        &response.additionals,
    ]
    .into_iter()
    .flatten();
    records.all(|record| record.rtype == RecordType::OPT || Some(record.class) == class)
}

fn question_in<'k>(key: KeyRef<'k>) -> Option<&'k [u8]> {
    let asked = key.key().get(1..)?;
    asked.get(..skip_name(asked, 0)? + TYPE_AND_CLASS_LEN)
}

fn draft<T>(
    key: KeyRef<'_>,
    answer: &Message,
    keep: impl FnOnce(&[u8], &[u8]) -> Option<T>,
) -> Option<T> {
    const RECURSION_AVAILABLE: u8 = 1 << 7;
    let question = question_in(key)?;
    SCRATCH.with_borrow_mut(|out| {
        out.clear();
        answer.try_encode_without_opt_into(out).ok()?;
        let wire = &mut out.buf;
        wire[..2].fill(0);
        wire[3] &= !RECURSION_AVAILABLE;
        let asked = wire.get_mut(HEADER_LEN..HEADER_LEN + question.len())?;
        asked[..question.len() - TYPE_AND_CLASS_LEN].make_ascii_lowercase();
        debug_assert_eq!(asked, question);
        let wire_len = wire.len();
        for (code, data) in answer.opt().into_iter().flat_map(Edns::options_in) {
            if code == EDE_OPTION {
                wire.extend_from_slice(&code.to_be_bytes());
                wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
                wire.extend_from_slice(data);
            }
        }
        let (wire, ede) = wire.split_at(wire_len);
        keep(wire, ede)
    })
}

fn parse(entry: &Entry, request: &Message, age: u32) -> Option<Message> {
    let name = &request.questions.first()?.name;
    SCRATCH.with_borrow_mut(|out| {
        let id = request.header.id.to_be_bytes();
        entry.copy_to(id, name.as_uncompressed_wire(), age, out);
        if !entry.ede().is_empty() {
            push_opt(&mut out.buf, 0, false, entry.ede());
        }
        Message::parse_about(&out.buf, Some(name)).ok()
    })
}

#[cfg(any(test, feature = "testing"))]
#[path = "../../tests/unit/cache/store/testing.rs"]
mod testing;
#[cfg(test)]
#[path = "../../tests/unit/cache/store.rs"]
mod tests;
