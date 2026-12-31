use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use onetdns_core::SnapshotCell;

use super::BlockEngine;

pub struct SharedFilter {
    swap: SnapshotCell<BlockEngine>,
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

    fn blocks_wire(engine: &BlockEngine) -> bool {
        !engine.is_trivially_allow() || engine.has_rpz_ns() || engine.has_rpz_ip()
    }

    pub fn load(&self) -> onetdns_core::Snapshot<BlockEngine> {
        self.swap.load()
    }

    /// In one step, or the new engine would block while the gate is still open.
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
#[path = "../../tests/unit/engine/shared.rs"]
mod tests;
