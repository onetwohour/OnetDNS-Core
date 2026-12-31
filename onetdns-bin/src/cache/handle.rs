use std::hash::Hash;
use std::sync::{Arc, Mutex};

use onetdns_core::{Hashed, MutexExt, Uptime};
use onetdns_proto::{Message, Record};

use super::entry::{Entry, LocalWireMarker};
use super::key::{KeyRef, NormalizedRequestKey};
use super::marks::Marks;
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
    slot: Hashed<()>,
}

pub(crate) struct WirePromotionCandidate {
    entry: Entry,
    age_secs: u32,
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

    pub(crate) fn hashed<K: Hash>(&self, key: K) -> Hashed<K> {
        self.cache.hashed(key)
    }

    /// Entries of another filter generation are not used, or new blocks would come late.
    pub(crate) fn wire_get(
        &self,
        key: KeyRef<'_>,
        filter_tag: u64,
        now: Uptime,
    ) -> Option<WireHit<'_>> {
        let mut elapsed_secs = 0;
        let wire = self.cache.find(key)?.filter_map(|slot| {
            let wire = match &slot.entry {
                Entry::Wire(wire) => {
                    elapsed_secs = wire.elapsed_secs(now);
                    let ends = wire.lifetime_secs().min(slot.marks.due());
                    (elapsed_secs < ends).then_some(wire)?
                }
                Entry::LocalWire(wire) => wire,
                _ => return None,
            };
            wire.matches_filter(filter_tag).then_some(wire)
        })?;
        Some(WireHit { wire, elapsed_secs })
    }

    /// Not one with a name server rule: a wire hit skips the policy that applies it.
    pub(super) fn wire_candidate(
        &self,
        key: KeyRef<'_>,
        now: Uptime,
    ) -> Option<WirePromotionCandidate> {
        let entry = self.cache.find(key)?.entry.clone();
        let age_secs = entry.elapsed_secs(now);
        if matches!(entry, Entry::NsRule(_) | Entry::Failure { .. })
            || entry.is_expired_at(age_secs)
        {
            return None;
        }
        Some(WirePromotionCandidate {
            fixed_local_ttl: matches!(&entry, Entry::LocalWire(_) | Entry::LocalWireMarker(_)),
            age_secs,
            lifetime_secs: entry.lifetime_secs() - age_secs,
            entry,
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
        self.cache.write(key, |writer| {
            let current = writer
                .get()
                .filter(|slot| slot.entry.same_allocation(&candidate.entry));
            let Some(current) = current.filter(|_| self.cache.is_current(epoch)) else {
                return false;
            };
            if candidate.fixed_local_ttl {
                writer.put(Entry::LocalWire(wire), Marks::default());
            } else {
                let marks = current
                    .marks
                    .at_age(candidate.age_secs, wire.lifetime_secs());
                writer.put(Entry::Wire(wire), marks);
            }
            true
        })
    }

    pub(crate) fn ensure_local_wire_candidate(&self, request: &Message) {
        let Some(key) = NormalizedRequestKey::from_request(request) else {
            return;
        };
        self.cache.write(self.hashed(key.as_slice()), |writer| {
            let local = writer.get().is_some_and(|slot| {
                matches!(slot.entry, Entry::LocalWire(_) | Entry::LocalWireMarker(_))
            });
            if !local {
                let marker = Entry::LocalWireMarker(Arc::new(LocalWireMarker));
                writer.put(marker, Marks::default());
            }
        });
    }

    pub(super) fn settle(
        &self,
        epoch: CacheEpoch,
        key: KeyRef<'_>,
        request: &Message,
        outcome: &mut ResolveOutcome,
        minimums_applied: bool,
    ) {
        let cache = &self.cache;
        if !outcome.is_renewed() {
            cache.fail(epoch, key, outcome);
            if let Some(stale) = cache.stale(key, request) {
                *outcome = ResolveOutcome::Stale(stale);
            }
        } else if let Some((response, rule)) = outcome.answer_mut() {
            if self.positive {
                cache.store(epoch, key, request, response, rule, minimums_applied);
            } else {
                cache.forget_failure(key);
            }
        }
    }

    pub(crate) fn wire_stamp(&self, key: KeyRef<'_>, filter_tag: u64) -> WireStamp {
        WireStamp {
            epoch: self.epoch(),
            filter_tag,
            slot: key.map(|_| ()),
        }
    }

    pub(crate) fn store_wire(
        &self,
        factory: &WireEntryFactory,
        stamp: WireStamp,
        request: &Message,
        wire: &[u8],
        logged: Option<&[Record]>,
    ) {
        if !keepable(wire) {
            return;
        }
        let Some(key) = NormalizedRequestKey::from_request(request) else {
            return;
        };
        let now = Uptime::now();
        let key = stamp.slot.map(|()| key.as_slice());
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
}

#[cfg(test)]
#[path = "../../tests/unit/cache/handle.rs"]
mod tests;
