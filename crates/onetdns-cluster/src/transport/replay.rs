use std::collections::HashMap;

use super::frame::NONCE_LEN;
use crate::raft::NodeId;

#[derive(Default)]
pub(super) struct ReplayCache(HashMap<NodeId, [u8; NONCE_LEN]>);

impl ReplayCache {
    pub(super) fn accept(&mut self, sender: NodeId, nonce: [u8; NONCE_LEN]) -> bool {
        let later = self.0.get(&sender).is_none_or(|last| nonce > *last);
        if later {
            self.0.insert(sender, nonce);
        }
        later
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/replay.rs"]
mod tests;
