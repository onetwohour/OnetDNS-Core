use std::borrow::Borrow;
use std::sync::{Arc, Mutex};

use onetdns_core::{FilterVerdict, Hashed, MutexExt, Uptime};
use onetdns_proto::{Message, Writer};

use super::key::{KeyRef, NormalizedRequestKey};
use super::store::{CacheEpoch, NativeCache};
use super::table::{Found, Ticket};
use super::wire::{count_additional, push_opt, ScannedEdns, ScannedQuery, EMPTY_OPT_LEN};
use crate::native::{retarget, ResolveOutcome};

#[derive(Clone)]
pub struct CacheHandle {
    pub(super) cache: Arc<NativeCache>,
    pub(super) positive: bool,
}

#[derive(Default)]
pub(crate) struct CacheSlot {
    default: Mutex<Option<CacheHandle>>,
    routes: Mutex<Vec<CacheHandle>>,
}

impl CacheSlot {
    pub(crate) fn get(&self) -> Option<CacheHandle> {
        self.default.lock_recover().clone()
    }

    pub(crate) fn set(&self, cache: CacheHandle) {
        *self.default.lock_recover() = Some(cache);
    }

    pub(crate) fn set_routes(&self, caches: Vec<CacheHandle>) {
        *self.routes.lock_recover() = caches;
    }

    pub(crate) fn clear(&self) -> usize {
        let routes: usize = self
            .routes
            .lock_recover()
            .iter()
            .map(CacheHandle::clear)
            .sum();
        routes + self.get().map_or(0, |cache| cache.clear())
    }
}

/// Holds a read of the cache: a store on the same thread meanwhile deadlocks.
pub(crate) struct WireHit<'a> {
    entry: Found<'a>,
    age: u32,
}

impl WireHit<'_> {
    pub(crate) fn wire_len(&self, edns: Option<&ScannedEdns>) -> usize {
        let opt = edns.map_or(0, |_| EMPTY_OPT_LEN + self.entry.ede().len());
        self.entry.wire().len() + opt
    }

    pub(crate) fn write(
        &self,
        query: &ScannedQuery<'_>,
        recursion_available: bool,
        udp_payload: u16,
        out: &mut Writer,
    ) {
        self.entry.copy_to(query.id, query.qname, self.age, out);
        out.buf[3] |= u8::from(recursion_available) << 7;
        if let Some(edns) = &query.edns {
            push_opt(&mut out.buf, udp_payload, edns.dnssec_ok, self.entry.ede());
        }
    }
}

impl CacheHandle {
    pub fn clear(&self) -> usize {
        self.cache.clear()
    }

    /// Take it before resolution starts and pass it when storing.
    pub(crate) fn epoch(&self) -> CacheEpoch {
        self.cache.epoch()
    }

    pub(crate) fn hashed<K: Borrow<[u8]>>(&self, key: K) -> Hashed<K> {
        self.cache.hashed(key)
    }

    /// One vouched for under another filter is not used, or new blocks would come late.
    pub(crate) fn wire_get(
        &self,
        key: KeyRef<'_>,
        filter_tag: u64,
        now: Uptime,
    ) -> Option<WireHit<'_>> {
        let entry = self.cache.find(key)?;
        if !entry.is_vouched(filter_tag) {
            return None;
        }
        let age = entry.age(now);
        let ends = entry.lifetime_secs().min(entry.marks().due());
        (age < ends).then_some(WireHit { entry, age })
    }

    pub(crate) fn write_kept(
        &self,
        ticket: Ticket,
        reply: &Message,
        room: usize,
        filter_tag: Option<u64>,
        out: &mut Writer,
    ) -> bool {
        let Some(entry) = self.cache.find_again(ticket) else {
            return false;
        };
        let id = reply.header.id.to_be_bytes();
        let name = reply.questions[0].name.as_uncompressed_wire();
        entry.copy_to(id, name, ticket.age, out);
        out.buf[2..4].copy_from_slice(&reply.header.flags().to_be_bytes());
        if let Some(opt) = reply.opt() {
            opt.encode(out);
            count_additional(&mut out.buf);
        }
        if let Some(tag) = filter_tag {
            entry.vouch(tag);
        }
        !out.is_failed() && out.buf.len() <= room
    }

    pub(crate) fn keep_local(&self, request: &Message, mut answer: Message) -> ResolveOutcome {
        retarget(&mut answer, request);
        let ticket = NormalizedRequestKey::from_request(request)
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
        key: KeyRef<'_>,
        request: &Message,
        outcome: ResolveOutcome,
        minimums_applied: bool,
    ) -> ResolveOutcome {
        let cache = &self.cache;
        let outcome = outcome.map_answer(|response| retarget(response, request));
        if !outcome.is_renewed() {
            cache.fail(epoch, key, &outcome);
            let stale = cache.stale(key, request);
            return stale.map_or(outcome, ResolveOutcome::Stale);
        }
        if !self.positive {
            cache.forget_failure(key);
            return outcome;
        }
        let store = |response: &mut Message, rule: Option<&FilterVerdict>| {
            cache.store(epoch, key, request, response, rule, minimums_applied)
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

#[cfg(test)]
#[path = "../../tests/unit/cache/handle.rs"]
mod tests;
