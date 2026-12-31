use std::hash::Hash;
use std::sync::{Arc, Mutex};

use onetdns_core::{Hashed, MutexExt, Uptime};
use onetdns_proto::{Message, Record};

use super::entry::{Entry, LocalWireMarker};
use super::key::{KeyRef, NormalizedRequestKey};
use super::store::{CacheEpoch, NativeCache};
use super::table::Found;
use super::wire::{keepable, WireEntry, WireEntryFactory};
use crate::native::ResolveOutcome;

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
    wire: Found<'a, WireEntry>,
    elapsed_secs: u32,
}

impl WireHit<'_> {
    pub(crate) fn entry(&self) -> &WireEntry {
        &self.wire
    }

    /// 0 for an answer whose TTLs never age.
    pub(crate) fn elapsed_secs(&self) -> u32 {
        self.elapsed_secs
    }
}

/// Taken before resolution starts, so an answer from before a change is not kept.
#[derive(Clone, Copy)]
pub(crate) struct WireStamp {
    epoch: CacheEpoch,
    filter_tag: u64,
}

pub(crate) struct WirePromotionCandidate {
    entry: Entry,
    lifetime_secs: u32,
    fixed_local_ttl: bool,
}

impl WirePromotionCandidate {
    pub(crate) fn lifetime_secs(&self) -> u32 {
        self.lifetime_secs
    }

    pub(crate) fn has_fixed_local_ttl(&self) -> bool {
        self.fixed_local_ttl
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

    pub(super) fn hashed<K: Hash>(&self, key: K) -> Hashed<K> {
        self.cache.hashed(key)
    }

    /// Entries of another filter generation are not used, or new blocks would come late.
    pub(crate) fn wire_get(&self, key: &[u8], filter_tag: u64, now: Uptime) -> Option<WireHit<'_>> {
        let key = self.hashed(key);
        let (mut elapsed_secs, mut expired) = (0, false);
        let wire = self.cache.find(key)?.filter_map(|entry| match entry {
            Entry::Wire(wire) => {
                elapsed_secs = wire.elapsed_secs(now);
                expired = wire.is_expired_at(elapsed_secs);
                (!expired && wire.matches_filter(filter_tag)).then_some(wire)
            }
            Entry::LocalWire(wire) => wire.matches_filter(filter_tag).then_some(wire),
            _ => None,
        });
        if expired {
            self.cache.remove_expired(key, now);
        }
        Some(WireHit {
            wire: wire?,
            elapsed_secs,
        })
    }

    /// Not one with a name server rule: a wire hit skips the policy that applies it.
    pub(super) fn wire_candidate(
        &self,
        key: KeyRef<'_>,
        now: Uptime,
    ) -> Option<WirePromotionCandidate> {
        let entry = (*self.cache.find(key)?).clone();
        if matches!(entry, Entry::NsRule(_) | Entry::Failure { .. }) {
            return None;
        }
        let Some(lifetime_secs) = entry.remaining_lifetime(now) else {
            self.cache.remove_expired(key, now);
            return None;
        };
        Some(WirePromotionCandidate {
            fixed_local_ttl: matches!(&entry, Entry::LocalWire(_) | Entry::LocalWireMarker(_)),
            entry,
            lifetime_secs,
        })
    }

    /// An unchanged candidate alone does not prove `wire` belongs to this epoch.
    pub(super) fn promote_wire(
        &self,
        epoch: CacheEpoch,
        key: KeyRef<'_>,
        candidate: &WirePromotionCandidate,
        wire: WireEntry,
    ) -> bool {
        self.cache.write(key, |slot| {
            let current = slot.get();
            if !self.cache.is_current(epoch)
                || !current.is_some_and(|entry| entry.same_allocation(&candidate.entry))
            {
                return false;
            }
            slot.put(if candidate.fixed_local_ttl {
                Entry::LocalWire(wire)
            } else {
                Entry::Wire(wire)
            });
            true
        })
    }

    pub(crate) fn ensure_local_wire_candidate(&self, request: &Message) {
        let Some(key) = NormalizedRequestKey::from_request(request) else {
            return;
        };
        self.cache.write(self.hashed(key.as_slice()), |slot| {
            if !matches!(
                slot.get(),
                Some(Entry::LocalWire(_) | Entry::LocalWireMarker(_))
            ) {
                slot.put(Entry::LocalWireMarker(Arc::new(LocalWireMarker)));
            }
        });
    }

    #[inline]
    pub(super) fn answer(&self, key: KeyRef<'_>, request: &Message) -> Option<ResolveOutcome> {
        self.cache.answer(key, request)
    }

    pub(super) fn store(
        &self,
        epoch: CacheEpoch,
        key: KeyRef<'_>,
        request: &Message,
        outcome: &mut ResolveOutcome,
        kept: bool,
    ) {
        let Some((response, rule)) = outcome.answer_mut() else {
            return;
        };
        let mut stored = false;
        if self.positive {
            self.cache.clamp_outgoing_ttls(request, response);
            stored = self.cache.store(epoch, key, request, response, rule, kept);
        }
        if !stored {
            self.cache.forget_failure(key);
        }
    }

    pub(super) fn remember(&self, epoch: CacheEpoch, key: KeyRef<'_>, outcome: &ResolveOutcome) {
        if matches!(outcome, ResolveOutcome::Failure(failure) if failure.is_remembered()) {
            self.cache.remember_failure(epoch, key);
        }
    }

    pub(crate) fn wire_stamp(&self, filter_tag: u64) -> WireStamp {
        WireStamp {
            epoch: self.epoch(),
            filter_tag,
        }
    }

    pub(crate) fn store_wire(
        &self,
        factory: &WireEntryFactory,
        stamp: WireStamp,
        key: &[u8],
        wire: &[u8],
        logged: Option<&[Record]>,
    ) {
        if !keepable(wire) {
            return;
        }
        let now = Uptime::now();
        let key = self.hashed(key);
        let Some(candidate) = self.wire_candidate(key, now) else {
            return;
        };
        let mut log_answers = Vec::new();
        if let Some(answers) = logged {
            onetdns_control::querylog::encode_answers(&mut log_answers, answers);
        }
        let entry = if candidate.has_fixed_local_ttl() {
            factory.prepare_fixed(wire, stamp.filter_tag, &log_answers, now)
        } else {
            let lifetime = candidate.lifetime_secs();
            factory.prepare(wire, stamp.filter_tag, &log_answers, now, lifetime)
        };
        if let Some(entry) = entry {
            self.promote_wire(stamp.epoch, key, &candidate, entry);
        }
    }

    pub(crate) fn remaining_secs(&self, key: &[u8]) -> Option<u32> {
        let entry = self.cache.find(self.hashed(key))?;
        entry.remaining_lifetime(Uptime::now())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/handle.rs"]
mod tests;
