use std::borrow::Borrow;
use std::sync::{Arc, Mutex};

use onetdns_core::{FilterVerdict, Hashed, MutexExt, Uptime};
use onetdns_proto::{Message, Writer, EMPTY_OPT_LEN};

use super::key::{KeyRef, RequestKey};
use super::store::{Asked, CacheEpoch, NativeCache};
use super::table::Found;
use super::wire::{count_additional, push_opt, ScannedEdns, ScannedQuery};
use crate::answer::retarget;
use crate::outcome::{ResolveOutcome, Ticket};

#[derive(Clone)]
pub struct CacheHandle {
    pub(super) cache: Arc<NativeCache>,
    pub(super) positive: bool,
    space: u64,
}

#[derive(Default)]
pub struct CacheSlot(Mutex<Option<CacheHandle>>);

impl CacheSlot {
    pub(crate) fn set(&self, cache: Option<CacheHandle>) {
        *self.0.lock_recover() = cache;
    }

    pub fn clear(&self) -> usize {
        self.0.lock_recover().as_ref().map_or(0, CacheHandle::clear)
    }
}

/// Holds a read of the cache: a store on the same thread meanwhile deadlocks.
pub struct WireHit<'a> {
    entry: Found<'a>,
    age: u32,
}

impl WireHit<'_> {
    pub fn wire_len(&self, edns: Option<&ScannedEdns>) -> usize {
        let opt = edns.map_or(0, |_| EMPTY_OPT_LEN + self.entry.ede().len());
        self.entry.wire().len() + opt
    }

    pub fn write(
        &self,
        query: &ScannedQuery<'_>,
        recursion_available: bool,
        udp_payload: u16,
        out: &mut Writer,
    ) {
        self.entry.copy_to(query.id, query.qname(), self.age, out);
        out.buf[3] |= u8::from(recursion_available) << 7;
        if let Some(edns) = &query.edns {
            push_opt(&mut out.buf, udp_payload, edns.dnssec_ok, self.entry.ede());
        }
    }
}

impl CacheHandle {
    pub(super) fn new(cache: NativeCache) -> Self {
        Self {
            space: cache.new_space(),
            cache: Arc::new(cache),
            positive: true,
        }
    }

    pub(crate) fn apart(&self) -> Self {
        Self {
            space: self.cache.new_space(),
            ..self.clone()
        }
    }

    pub fn clear(&self) -> usize {
        self.cache.clear()
    }

    /// Take it before resolution starts and pass it when storing.
    pub fn epoch(&self) -> CacheEpoch {
        self.cache.epoch()
    }

    pub fn hashed<K: Borrow<[u8]>>(&self, key: K) -> Hashed<K> {
        self.cache.hashed(key).salted(self.space)
    }

    /// One vouched for under another filter is not used, or new blocks would come late.
    pub fn wire_get(&self, key: KeyRef<'_>, filter_tag: u64, now: Uptime) -> Option<WireHit<'_>> {
        let entry = self.cache.find(key)?;
        if !entry.is_vouched(filter_tag) {
            return None;
        }
        let age = entry.age(now);
        let ends = entry.lifetime_secs().min(entry.marks().due());
        (age < ends).then_some(WireHit { entry, age })
    }

    pub fn write_kept(
        &self,
        ticket: Ticket,
        reply: &Message,
        room: usize,
        filter_tag: u64,
        out: &mut Writer,
    ) -> bool {
        let Some(entry) = self.cache.find_again(ticket) else {
            return false;
        };
        let id = reply.header.id.to_be_bytes();
        let name = reply.asked().name.as_uncompressed_wire();
        entry.copy_to(id, name, ticket.age, out);
        out.buf[2..4].copy_from_slice(&reply.header.flags().to_be_bytes());
        if let Some(edns) = &reply.edns {
            edns.encode(edns.udp_payload, reply.header.rcode, out);
            count_additional(&mut out.buf);
        }
        entry.vouch(filter_tag);
        !out.is_failed() && out.buf.len() <= room
    }

    pub fn keep_local(&self, request: &Message, mut answer: Message) -> ResolveOutcome {
        retarget(&mut answer, request);
        let ticket = RequestKey::from_request(request)
            .filter(|_| self.positive)
            .and_then(|key| self.cache.keep_local(self.hashed(key.as_slice()), &answer));
        match ticket {
            Some(ticket) => ResolveOutcome::Kept(answer, ticket),
            None => ResolveOutcome::Response(answer),
        }
    }

    pub(super) fn settle(
        &self,
        epoch: CacheEpoch,
        asked: Asked<'_>,
        outcome: ResolveOutcome,
        minimums_applied: bool,
    ) -> ResolveOutcome {
        let cache = &self.cache;
        let outcome = outcome.map_answer(|response| retarget(response, asked.request));
        if !outcome.is_renewed() {
            cache.fail(epoch, asked, &outcome);
            let stale = cache.stale(asked);
            return stale.map_or(outcome, ResolveOutcome::Stale);
        }
        if !self.positive {
            cache.forget_failure(asked.key);
            return outcome;
        }
        let store = |response: &mut Message, rule: Option<&FilterVerdict>| {
            cache.store(epoch, asked, response, rule, minimums_applied)
        };
        match outcome {
            ResolveOutcome::Response(mut response) => match store(&mut response, None) {
                Some(ticket) => ResolveOutcome::Kept(response, ticket),
                None => ResolveOutcome::Response(response),
            },
            ResolveOutcome::NsRule(mut response, rule) => {
                store(&mut response, Some(&rule));
                ResolveOutcome::NsRule(response, rule)
            }
            other => other,
        }
    }
}

#[cfg(any(test, feature = "testing"))]
#[path = "../../tests/unit/cache/handle/testing.rs"]
mod testing;
#[cfg(test)]
#[path = "../../tests/unit/cache/handle.rs"]
mod tests;
