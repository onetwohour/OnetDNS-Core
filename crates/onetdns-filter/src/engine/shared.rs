//! The engine in use, and the wire fast-path gate that changes with it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use onetdns_core::SnapshotCell;

use super::BlockEngine;

/// Atomically swapped engine handle that holds the fast-path gate with it.
pub struct SharedFilter {
    swap: SnapshotCell<BlockEngine>,
    /// Kept apart so it can be read without loading the engine.
    wire_blocked: AtomicBool,
}

impl SharedFilter {
    pub fn from_pointee(engine: BlockEngine) -> Self {
        let wire_blocked = Self::blocks_wire(&engine);
        Self {
            swap: SnapshotCell::from_pointee(engine),
            wire_blocked: AtomicBool::new(wire_blocked),
        }
    }

    pub fn new(engine: Arc<BlockEngine>) -> Self {
        let wire_blocked = Self::blocks_wire(&engine);
        Self {
            swap: SnapshotCell::new(engine),
            wire_blocked: AtomicBool::new(wire_blocked),
        }
    }

    /// Whether this engine closes the wire fast path.
    fn blocks_wire(engine: &BlockEngine) -> bool {
        !engine.is_trivially_allow() || engine.has_rpz_ns() || engine.has_rpz_ip()
    }

    pub fn load(&self) -> onetdns_core::Snapshot<BlockEngine> {
        self.swap.load()
    }

    /// Updates the fast-path gate in the same step; updated apart, there would be a window where
    /// the new engine blocks while the gate is still open. Calls must not overlap, or one engine's
    /// gate could stay with the other.
    pub fn store(&self, engine: Arc<BlockEngine>) {
        let wire_blocked = Self::blocks_wire(&engine);
        if wire_blocked {
            self.wire_blocked.store(true, Ordering::Release);
        }
        self.swap.store(engine);
        if !wire_blocked {
            self.wire_blocked.store(false, Ordering::Release);
        }
    }

    pub fn wire_blocked(&self) -> bool {
        self.wire_blocked.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::BlockResponse;

    #[test]
    fn shared_filter_gate_tracks_hot_replacement() {
        use crate::build_from_str;

        let shared = SharedFilter::from_pointee(build_from_str("", "", BlockResponse::NxDomain));
        assert!(!shared.wire_blocked());

        shared.store(Arc::new(build_from_str(
            "||blocked.test^",
            "",
            BlockResponse::NxDomain,
        )));
        assert!(shared.wire_blocked());

        shared.store(Arc::new(build_from_str("", "", BlockResponse::NxDomain)));
        assert!(!shared.wire_blocked());
    }
}
