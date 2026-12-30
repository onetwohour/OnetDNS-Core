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
    /// Whether answers are kept, or only failures.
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

    /// The stored answer, or SERVFAIL while the last resolution failed recently.
    #[inline]
    pub(super) fn answer(&self, key: &[u8], request: &Message) -> Option<ResolveOutcome> {
        let answer = if self.positive {
            self.cache.answer(key, request)
        } else {
            None
        };
        answer.or_else(|| {
            let failure = self.cache.failure(key, request)?;
            Some(ResolveOutcome::Response(failure))
        })
    }

    /// Keeps the answer of `outcome`. It ends the run of failures, and goes in with its TTLs first
    /// lowered to the caps the kept copy has, so the answer sent agrees with it. `epoch` is taken
    /// before the resolution started; `kept` as in `NativeCache::store`.
    pub(super) fn store(
        &self,
        epoch: CacheEpoch,
        key: &FlightKey,
        request: &Message,
        outcome: &mut ResolveOutcome,
        kept: bool,
    ) {
        let Some((response, rule)) = outcome.answer_mut() else {
            return;
        };
        self.cache.forget_failure(key.as_slice());
        if self.positive {
            self.cache.clamp_outgoing_ttls(request, response);
            self.cache.store(epoch, key, request, response, rule, kept);
        }
    }

    pub(super) fn remember(&self, epoch: CacheEpoch, key: &FlightKey, outcome: &ResolveOutcome) {
        if matches!(outcome, ResolveOutcome::Failure(failure) if failure.is_remembered()) {
            self.cache.remember_failure(epoch, key.clone());
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn lane_answer(&self, request: &Message) -> Option<ResolveOutcome> {
        let key = NormalizedRequestKey::from_request(request)?;
        self.answer(key.as_slice(), request)
    }

    /// Keeps what a lane resolved as the cache layer does. `epoch` is None for a query that joined
    /// a resolution in flight, whose outcome the query that started it keeps.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn lane_store(
        &self,
        epoch: Option<CacheEpoch>,
        request: &Message,
        outcome: &mut ResolveOutcome,
    ) {
        let key = epoch.and_then(|epoch| Some((epoch, FlightKey::from_request(request)?)));
        if let Some((epoch, key)) = key {
            self.store(epoch, &key, request, outcome, false);
            self.remember(epoch, &key, outcome);
        } else if let (true, Some((response, _))) = (self.positive, outcome.answer_mut()) {
            self.cache.clamp_outgoing_ttls(request, response);
        }
    }

    /// Seconds the answer stored for `key` still lasts.
    pub(crate) fn remaining_secs(&self, key: &[u8]) -> Option<u32> {
        self.cache.find(key)?.remaining_lifetime(Uptime::now())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/handle.rs"]
mod tests;
