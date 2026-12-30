//! When each peer was last heard from and which version it runs.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use onetdns_core::MutexExt;

use crate::raft::NodeId;

/// Frames flow one way and replies come as separate frames, so round-trip time cannot be measured.
/// A frame that passed signature and decryption still proves the node is alive and uses the same
/// cluster key. Frames dropped for a version mismatch passed authentication too and are recorded as
/// well.
pub(super) struct Contacts {
    origin: Instant,
    peers: HashMap<NodeId, Contact>,
}

#[derive(Default)]
struct Contact {
    /// Milliseconds since `origin` plus one; 0 means never.
    last: AtomicU64,
    version: Mutex<Option<String>>,
}

impl Contacts {
    pub(super) fn new(peers: impl Iterator<Item = NodeId>) -> Self {
        Self {
            origin: Instant::now(),
            peers: peers.map(|id| (id, Contact::default())).collect(),
        }
    }

    /// Returns true when the version differs from the recorded one, including on the first frame.
    pub(super) fn record(&self, from: NodeId, version: &str) -> bool {
        let Some(contact) = self.peers.get(&from) else {
            return false;
        };
        let elapsed = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        contact
            .last
            .store(elapsed.saturating_add(1), Ordering::Relaxed);
        let mut seen = contact.version.lock_recover();
        if seen.as_deref() == Some(version) {
            return false;
        }
        *seen = Some(version.to_string());
        true
    }

    pub(super) fn since(&self, peer: NodeId) -> Option<Duration> {
        let stamp = self.peers.get(&peer)?.last.load(Ordering::Relaxed);
        let at = Duration::from_millis(stamp.checked_sub(1)?);
        Some(self.origin.elapsed().saturating_sub(at))
    }

    pub(super) fn version(&self, peer: NodeId) -> Option<String> {
        self.peers.get(&peer)?.version.lock_recover().clone()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/contact.rs"]
mod tests;
