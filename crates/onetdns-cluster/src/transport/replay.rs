//! The replay window of each sender.

use std::collections::HashMap;

use super::frame::NONCE_LEN;
use crate::raft::NodeId;

/// Frames reordered within this many sequence numbers are still accepted; without a window, network
/// reordering alone would drop good frames.
const REPLAY_WINDOW_BITS: u64 = 128;

/// A new session (the peer restarted) opens a fresh window; within a session the sequence number
/// and bitmap filter out frames already seen.
#[derive(Debug, Clone, Copy)]
struct PeerReplayWindow {
    session: [u8; 16],
    highest_sequence: u64,
    seen_bitmap: u128,
}

#[derive(Default)]
pub(super) struct ReplayCache {
    peers: HashMap<NodeId, PeerReplayWindow>,
}

impl ReplayCache {
    /// Allowing a replay would let an old AppendEntries be pushed again and roll back committed
    /// entries, so anything older than the window or already seen is rejected.
    pub(super) fn accept(&mut self, sender: NodeId, nonce: [u8; NONCE_LEN]) -> bool {
        let mut session = [0u8; 16];
        session.copy_from_slice(&nonce[..16]);
        let sequence = u64::from_be_bytes(nonce[16..].try_into().expect("Fixed nonce length"));

        let Some(window) = self.peers.get_mut(&sender) else {
            self.peers.insert(
                sender,
                PeerReplayWindow {
                    session,
                    highest_sequence: sequence,
                    seen_bitmap: 1,
                },
            );
            return true;
        };

        if session > window.session {
            *window = PeerReplayWindow {
                session,
                highest_sequence: sequence,
                seen_bitmap: 1,
            };
            return true;
        }
        if session < window.session {
            return false;
        }

        if sequence > window.highest_sequence {
            let shift = sequence - window.highest_sequence;
            window.seen_bitmap = if shift >= REPLAY_WINDOW_BITS {
                1
            } else {
                (window.seen_bitmap << shift) | 1
            };
            window.highest_sequence = sequence;
            return true;
        }

        let distance = window.highest_sequence - sequence;
        if distance >= REPLAY_WINDOW_BITS {
            return false;
        }
        let bit = 1u128 << distance;
        if window.seen_bitmap & bit != 0 {
            return false;
        }
        window.seen_bitmap |= bit;
        true
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/replay.rs"]
mod tests;
