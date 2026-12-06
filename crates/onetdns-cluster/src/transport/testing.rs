//! The nodes the tests of several modules run.

use std::net::SocketAddr;

use super::{node_public_key, Peer};
use crate::raft::NodeId;

pub(super) const TEST_VERSION: &str = "1.0.0";

pub(super) fn seed(id: NodeId) -> [u8; 32] {
    [u8::try_from(id).unwrap(); 32]
}

/// Node `id` as the other nodes list it.
pub(super) fn peer(id: NodeId, address: SocketAddr) -> Peer {
    Peer {
        address,
        public_key: node_public_key(&seed(id)),
    }
}
