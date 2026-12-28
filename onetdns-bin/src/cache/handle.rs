//! The cache as the fast paths and other layers reach it, without the resolver layer.

use std::sync::{Arc, Mutex};

use onetdns_core::{MutexExt, Uptime};
use onetdns_proto::Message;

use super::entry::{Entry, LocalWireMarker};
use super::key::{FlightKey, NormalizedRequestKey};
use super::store::{slot_bytes, CacheEpoch, NativeCache};
use super::table::Found;
use super::wire::WireEntry;
use crate::native::ResolveOutcome;

#[derive(Clone)]
pub struct CacheHandle {
    pub(super) cache: Arc<NativeCache>,
    /// Whether answers are kept, or only failures, as in the layer it came from.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) positive: bool,
}

/// A generation's response caches: the default chain's, which the fast paths read, and one per
/// client upstream route. A flush clears them all.
#[derive(Default)]
pub(crate) struct CacheSlot {
    /// None until the default chain is installed.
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

    /// The number of entries cleared.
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

/// A wire answer found in the cache, readable while this lives. It holds a read of the cache, so
/// it should cover only the hit's own work: a store on the same thread meanwhile deadlocks.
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

pub(crate) struct WirePromotionCandidate {
    /// What the slot held when seen; promotion checks it has not changed.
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
    #[cfg(test)]
    /// For generation swap tests.
    pub(crate) fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cache, &other.cache)
    }

    pub fn clear(&self) -> usize {
        self.cache.clear()
    }

    /// Take it before resolution starts and pass it when storing.
    pub(crate) fn epoch(&self) -> CacheEpoch {
        self.cache.epoch()
    }

    /// Entries from another filter generation are not used: serving the old generation's allowed
    /// answers would delay every new block.
    pub(crate) fn wire_get(&self, key: &[u8], filter_tag: u64, now: Uptime) -> Option<WireHit<'_>> {
        let (mut elapsed_secs, mut expired) = (0, false);
        let wire = self.cache.find(key)?.filter_map(|entry| match entry {
            Entry::Wire(wire) => {
                elapsed_secs = wire.elapsed_secs(now);
                expired = wire.is_expired_at(elapsed_secs);
                (!expired && wire.matches_filter(filter_tag)).then_some(wire)
            }
            Entry::LocalWire(wire) => wire.matches_filter(filter_tag).then_some(wire),
            Entry::Structured(_) | Entry::NsRule(_) | Entry::LocalWireMarker(_) => None,
        });
        if expired {
            self.cache.remove_expired(key, now);
        }
        Some(WireHit {
            wire: wire?,
            elapsed_secs,
        })
    }

    /// An answer with a name server rule is not promoted: a wire hit skips the response policy
    /// that applies the rule.
    pub(crate) fn wire_candidate(&self, key: &[u8], now: Uptime) -> Option<WirePromotionCandidate> {
        let entry = (*self.cache.find(key)?).clone();
        if matches!(entry, Entry::NsRule(_)) {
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

    /// Replaces the slot only if it still holds the candidate; otherwise a newer answer that
    /// arrived meanwhile would be overwritten with an older one.
    ///
    /// `epoch` is taken before the resolution that built `wire` started. The candidate may have
    /// been stored after a clear, so an unchanged candidate alone does not prove `wire` belongs to
    /// the new generation.
    pub(crate) fn promote_wire(
        &self,
        epoch: CacheEpoch,
        key: &[u8],
        candidate: &WirePromotionCandidate,
        wire: WireEntry,
    ) -> bool {
        self.cache.write(key, |shard| {
            if !self.cache.is_current(epoch) {
                return false;
            }
            shard.replace(|current| {
                if !current.same_allocation(&candidate.entry) {
                    return None;
                }
                let entry = if candidate.fixed_local_ttl {
                    Entry::LocalWire(wire)
                } else {
                    Entry::Wire(wire)
                };
                let bytes = slot_bytes(key, &entry);
                Some((entry, bytes))
            })
        })
    }

    /// Marks the slot as answered by a fixed address, so promotion can tell it from other answers.
    pub(crate) fn ensure_local_wire_candidate(&self, request: &Message) {
        let Some(key) = FlightKey::from_request(request) else {
            return;
        };
        self.cache.write(key.as_slice(), |shard| {
            if matches!(
                shard.get(),
                Some(Entry::LocalWire(_) | Entry::LocalWireMarker(_))
            ) {
                return;
            }
            let marker = Entry::LocalWireMarker(Arc::new(LocalWireMarker));
            let bytes = slot_bytes(key.as_slice(), &marker);
            shard.put(key.clone(), marker, bytes);
        });
    }

    #[cfg(test)]
    /// For tests.
    pub(crate) fn wire_entry_for(&self, request: &Message) -> Option<WireEntry> {
        let key = NormalizedRequestKey::from_request(request)?;
        match &*self.cache.find(key.as_slice())? {
            Entry::Wire(wire) | Entry::LocalWire(wire) => Some(wire.clone()),
            Entry::Structured(_) | Entry::NsRule(_) | Entry::LocalWireMarker(_) => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn install_local_wire_for_test(&self, request: &Message, wire: WireEntry) -> bool {
        let Some(key) = FlightKey::from_request(request) else {
            return false;
        };
        let entry = Entry::LocalWire(wire);
        let bytes = slot_bytes(key.as_slice(), &entry);
        self.cache
            .write(key.as_slice(), |shard| shard.put(key.clone(), entry, bytes));
        true
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    /// For other lanes, which look up only the cache and skip the response policy.
    pub(crate) fn lane_response(&self, request: &Message) -> Option<Message> {
        let key = NormalizedRequestKey::from_request(request)?;
        match self.cache.answer(key.as_slice(), request)? {
            ResolveOutcome::Response(response) => Some(response),
            ResolveOutcome::NsRule(..) | ResolveOutcome::Failure(_) => None,
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    /// For other lanes, which look up only remembered failures.
    pub(crate) fn lane_failure(&self, request: &Message) -> Option<Message> {
        let key = NormalizedRequestKey::from_request(request)?;
        self.cache.failure(key.as_slice(), request)
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    /// `epoch` as in `store`.
    pub(crate) fn lane_remember_failure(&self, epoch: Option<CacheEpoch>, request: &Message) {
        let Some(epoch) = epoch else {
            return;
        };
        if let Some(key) = NormalizedRequestKey::from_request(request) {
            self.cache.remember_failure(epoch, key.into_owned());
        }
    }

    /// Seconds the answer stored for `key` still lasts.
    pub(crate) fn remaining_secs(&self, key: &[u8]) -> Option<u32> {
        self.cache.find(key)?.remaining_lifetime(Uptime::now())
    }

    /// Keeps `response` as the cache layer does: it ends the run of failures, and goes in with its
    /// TTLs first lowered to the caps the kept copy has, so the answer sent agrees with it. `epoch`
    /// is taken before the resolution that built `response` started; None for a query that joined
    /// one in flight, whose answer the query that started it stores.
    #[cfg(any(unix, test))]
    pub(crate) fn store(
        &self,
        epoch: Option<CacheEpoch>,
        request: &Message,
        response: &mut Message,
    ) {
        let Some(key) = FlightKey::from_request(request) else {
            return;
        };
        if self.positive {
            self.cache.clamp_outgoing_ttls(request, response);
        }
        let Some(epoch) = epoch else {
            return;
        };
        self.cache.forget_failure(key.as_slice());
        if self.positive {
            self.cache
                .store(epoch, &key, request, response, None, false);
        }
    }
}

#[cfg(test)]
mod tests;
