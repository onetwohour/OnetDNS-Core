//! The cache as the fast paths and other layers reach it, without the resolver layer.

use std::sync::Arc;
use std::time::Instant;

use onetdns_core::MutexExt;
use onetdns_proto::Message;

use super::answer::{cached_message, neg_soa_minimum};
use super::entry::{Entry, LocalWireMarker};
use super::key::NormalizedRequestKey;
use super::store::{CacheEpoch, NativeCache};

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
        filter_tag: usize,
        now: Instant,
    ) -> Option<(crate::wirecache::WireEntry, u32)> {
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

            Entry::Structured(_) | Entry::LocalWireMarker(_) => false,
        };
        if expired {
            shard.pop(key);
        }
        None
    }

    pub(crate) fn wire_candidate(
        &self,
        key: &[u8],
        now: Instant,
    ) -> Option<WirePromotionCandidate> {
        let (shard, hash) = self.cache.place(key);
        let mut shard = shard.lock_recover();
        let entry = shard.get_hashed(hash, key)?.clone();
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
        wire: crate::wirecache::WireEntry,
    ) -> bool {
        let (shard, hash) = self.cache.place(key);
        let mut shard = shard.lock_recover();
        if !self.cache.is_current(epoch) {
            return false;
        }
        let Some(current) = shard.get_mut_hashed(hash, key) else {
            return false;
        };
        if !current.same_allocation(&candidate.entry) {
            return false;
        }
        *current = if candidate.fixed_local_ttl {
            Entry::LocalWire(wire)
        } else {
            Entry::Wire(wire)
        };
        true
    }

    /// Marks the slot as answered by a fixed address, so promotion can tell it from other answers.
    pub(crate) fn ensure_local_wire_candidate(&self, request: &Message) {
        let Some(key) = NativeCache::key(request) else {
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
        shard.put(key, Entry::LocalWireMarker(Arc::new(LocalWireMarker)));
    }

    #[cfg(test)]
    /// For tests.
    pub(crate) fn wire_entry_for(&self, request: &Message) -> Option<crate::wirecache::WireEntry> {
        let key = NormalizedRequestKey::from_request(request)?;
        let mut shard = self.cache.place(key.as_slice()).0.lock_recover();
        match shard.get(key.as_slice())? {
            Entry::Wire(wire) | Entry::LocalWire(wire) => Some(wire.clone()),
            Entry::Structured(_) | Entry::LocalWireMarker(_) => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn install_local_wire_for_test(
        &self,
        request: &Message,
        wire: crate::wirecache::WireEntry,
    ) -> bool {
        let Some(key) = NativeCache::key(request) else {
            return false;
        };
        self.cache
            .place(key.as_slice())
            .0
            .lock_recover()
            .put(key, Entry::LocalWire(wire));
        true
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    /// For other lanes, which look up only the cache.
    pub(crate) fn lane_response(&self, request: &Message) -> Option<Message> {
        let key = NormalizedRequestKey::from_request(request)?;
        let (rcode, answers, authorities, additionals, ad) =
            self.cache.get_by_key(key.as_slice())?;
        Some(cached_message(
            request,
            rcode,
            answers,
            authorities,
            additionals,
            ad,
        ))
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    /// For other lanes, which look up only remembered failures.
    pub(crate) fn lane_failure(&self, request: &Message) -> Option<Message> {
        let key = NormalizedRequestKey::from_request(request)?;
        let rcode = self.cache.failure_hit(key.as_slice())?;
        Some(cached_message(
            request,
            rcode,
            vec![],
            vec![],
            vec![],
            false,
        ))
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn lane_remember_failure(&self, epoch: CacheEpoch, request: &Message) {
        if let Some(key) = NormalizedRequestKey::from_request(request) {
            self.cache.remember_failure(epoch, key.into_owned());
        }
    }

    /// `epoch` is taken before the resolution that built `response` started.
    pub fn store(&self, epoch: CacheEpoch, request: &Message, response: &Message) {
        let Some(key) = NativeCache::key(request) else {
            return;
        };
        self.cache.put_by_key(
            epoch,
            &key,
            request,
            response.header.rcode,
            &response.answers,
            &response.authorities,
            &response.additionals,
            response.header.authentic_data,
            neg_soa_minimum(request, response),
        );
    }
}

#[cfg(test)]
mod tests;
