//! When each peer was last heard from and which version it runs.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::threads::lock;
use crate::raft::NodeId;

/// Frames flow one way and replies come as separate frames, so round-trip time cannot be measured.
/// A frame that passed signature and decryption still proves the node is alive and uses the same
/// cluster key. Frames dropped for a version mismatch passed authentication too and are recorded as
/// well.
pub(super) struct PeerContact {
    origin: Instant,
    /// Milliseconds since `origin` plus one; 0 means never.
    last: HashMap<NodeId, AtomicU64>,
    versions: HashMap<NodeId, Mutex<Option<String>>>,
}

impl PeerContact {
    pub(super) fn new(peers: &HashMap<NodeId, String>) -> Self {
        Self {
            origin: Instant::now(),
            last: peers.keys().map(|id| (*id, AtomicU64::new(0))).collect(),
            versions: peers.keys().map(|id| (*id, Mutex::new(None))).collect(),
        }
    }

    /// Returns true when the version differs from the recorded one, including on the first frame.
    pub(super) fn note_version(&self, from: NodeId, version: &str) -> bool {
        let Some(slot) = self.versions.get(&from) else {
            return false;
        };
        let mut seen = lock(slot);
        if seen.as_deref() == Some(version) {
            return false;
        }
        *seen = Some(version.to_string());
        true
    }

    pub(super) fn version(&self, peer: NodeId) -> Option<String> {
        lock(self.versions.get(&peer)?).clone()
    }

    pub(super) fn record(&self, from: NodeId) {
        if let Some(slot) = self.last.get(&from) {
            let elapsed = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
            slot.store(elapsed.saturating_add(1), Ordering::Relaxed);
        }
    }

    pub(super) fn since(&self, peer: NodeId) -> Option<Duration> {
        let stamp = self.last.get(&peer)?.load(Ordering::Relaxed);
        let at = Duration::from_millis(stamp.checked_sub(1)?);
        Some(self.origin.elapsed().saturating_sub(at))
    }
}

/// `expected` says whether the peer should be sending to us steadily: the leader hears from every
/// follower, a follower only from the leader. Returns `None` when a silent peer has no reason to
/// send, so nothing can be told.
pub(super) fn peer_health(
    since: Option<Duration>,
    window: Duration,
    expected: bool,
) -> Option<bool> {
    match since {
        Some(age) if age <= window => Some(true),
        _ if expected => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// A silent peer with no reason to send is not dead and must stay unknown.
    fn peer_health_follows_authenticated_contact() {
        let window = Duration::from_millis(400);
        assert_eq!(
            peer_health(Some(Duration::from_millis(50)), window, true),
            Some(true)
        );
        assert_eq!(
            peer_health(Some(Duration::from_millis(50)), window, false),
            Some(true)
        );
        assert_eq!(
            peer_health(Some(Duration::from_secs(5)), window, true),
            Some(false)
        );
        assert_eq!(peer_health(None, window, true), Some(false));
        assert_eq!(
            peer_health(Some(Duration::from_secs(5)), window, false),
            None
        );
        assert_eq!(peer_health(None, window, false), None);

        let peers = HashMap::from([(2, "127.0.0.1:1".to_string())]);
        let contact = PeerContact::new(&peers);
        assert_eq!(contact.since(2), None);
        contact.record(2);
        contact.record(9);
        assert!(contact.since(2).expect("기록") < window);
        assert_eq!(contact.since(9), None, "설정에 없는 노드는 적지 않는다");
    }

    #[test]
    /// The version log fires only on a change, which relies on this.
    fn peer_version_is_noted_only_when_it_changes() {
        let peers = HashMap::from([(2, "127.0.0.1:1".to_string())]);
        let contact = PeerContact::new(&peers);
        assert_eq!(contact.version(2), None);
        assert!(contact.note_version(2, "1.0.0"), "처음 받은 버전");
        assert!(!contact.note_version(2, "1.0.0"));
        assert!(contact.note_version(2, "1.1.0"));
        assert_eq!(contact.version(2).as_deref(), Some("1.1.0"));
        assert!(
            !contact.note_version(9, "1.0.0"),
            "설정에 없는 노드는 적지 않는다"
        );
        assert_eq!(contact.version(9), None);
    }
}
