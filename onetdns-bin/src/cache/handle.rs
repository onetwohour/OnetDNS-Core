//! The cache as the fast paths and other layers reach it, without the resolver layer.

use std::sync::Arc;

use onetdns_core::{MutexExt, Uptime};
use onetdns_proto::Message;

use super::entry::{Entry, LocalWireMarker};
use super::key::{FlightKey, NormalizedRequestKey};
use super::store::{slot_bytes, CacheEpoch, NativeCache};
use crate::native::ResolveOutcome;

#[derive(Clone)]
pub struct CacheHandle {
    pub(super) cache: Arc<NativeCache>,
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
    pub(crate) fn wire_get(
        &self,
        key: &[u8],
        filter_tag: u64,
        now: Uptime,
    ) -> Option<(super::wire::WireEntry, u32)> {
        let (shard, hash) = self.cache.place(key);
        let mut shard = shard.lock_recover();
        let expired = match shard.get_hashed(hash, key)? {
            Entry::Wire(wire) => {
                let elapsed_secs = wire.elapsed_secs(now);
                if wire.is_expired_at(elapsed_secs) {
                    true
                } else if wire.matches_filter(filter_tag) {
                    return Some((wire.clone(), elapsed_secs));
                } else {
                    false
                }
            }
            Entry::LocalWire(wire) => {
                if wire.matches_filter(filter_tag) {
                    return Some((wire.clone(), 0));
                }
                false
            }

            Entry::Structured(_) | Entry::NsRule(_) | Entry::LocalWireMarker(_) => false,
        };
        if expired {
            shard.pop(key);
        }
        None
    }

    /// An answer with a name server rule is not promoted: a wire hit skips the response policy
    /// that applies the rule.
    pub(crate) fn wire_candidate(&self, key: &[u8], now: Uptime) -> Option<WirePromotionCandidate> {
        let (shard, hash) = self.cache.place(key);
        let mut shard = shard.lock_recover();
        let entry = shard.get_hashed(hash, key)?.clone();
        if matches!(entry, Entry::NsRule(_)) {
            return None;
        }
        let Some(lifetime_secs) = entry.remaining_lifetime(now) else {
            shard.pop(key);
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
        wire: super::wire::WireEntry,
    ) -> bool {
        let (shard, hash) = self.cache.place(key);
        let mut shard = shard.lock_recover();
        if !self.cache.is_current(epoch) {
            return false;
        }
        shard.replace_hashed(hash, key, |current| {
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
    }

    /// Marks the slot as answered by a fixed address, so promotion can tell it from other answers.
    pub(crate) fn ensure_local_wire_candidate(&self, request: &Message) {
        let Some(key) = FlightKey::from_request(request) else {
            return;
        };
        let (shard, hash) = self.cache.place(key.as_slice());
        let mut shard = shard.lock_recover();
        if matches!(
            shard.get_hashed(hash, key.as_slice()),
            Some(Entry::LocalWire(_) | Entry::LocalWireMarker(_))
        ) {
            return;
        }
        let marker = Entry::LocalWireMarker(Arc::new(LocalWireMarker));
        let bytes = slot_bytes(key.as_slice(), &marker);
        shard.put_weighted(key, marker, bytes);
    }

    #[cfg(test)]
    /// For tests.
    pub(crate) fn wire_entry_for(&self, request: &Message) -> Option<super::wire::WireEntry> {
        let key = NormalizedRequestKey::from_request(request)?;
        let mut shard = self.cache.place(key.as_slice()).0.lock_recover();
        match shard.get(key.as_slice())? {
            Entry::Wire(wire) | Entry::LocalWire(wire) => Some(wire.clone()),
            Entry::Structured(_) | Entry::NsRule(_) | Entry::LocalWireMarker(_) => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn install_local_wire_for_test(
        &self,
        request: &Message,
        wire: super::wire::WireEntry,
    ) -> bool {
        let Some(key) = FlightKey::from_request(request) else {
            return false;
        };
        let entry = Entry::LocalWire(wire);
        let bytes = slot_bytes(key.as_slice(), &entry);
        self.cache
            .place(key.as_slice())
            .0
            .lock_recover()
            .put_weighted(key, entry, bytes);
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
    pub(crate) fn lane_remember_failure(&self, epoch: CacheEpoch, request: &Message) {
        if let Some(key) = NormalizedRequestKey::from_request(request) {
            self.cache.remember_failure(epoch, key.into_owned());
        }
    }

    /// `epoch` is taken before the resolution that built `response` started.
    pub fn store(&self, epoch: CacheEpoch, request: &Message, response: &Message) {
        if let Some(key) = FlightKey::from_request(request) {
            self.cache.store(epoch, &key, request, response, None);
        }
    }
}

#[cfg(test)]
mod tests;
