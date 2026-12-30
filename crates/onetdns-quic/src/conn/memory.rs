//! What a connection holds in separate buffers, counted by capacity, and giving back what an idle
//! one does not need.

use std::collections::VecDeque;

use onetdns_core::memory::{tree_bytes, CountedMap};
use onetdns_tls::Handshake;

use super::close::Closed;
use super::handshake::Opening;
use super::Connection;

/// What a std B-tree of `len` entries from `K` to `V` holds. An empty one holds nothing only if
/// it never held an entry, as an emptied tree keeps its root leaf.
pub(super) fn btree_retained_bytes<K, V>(len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let (first, each) = tree_bytes::<K, V>();
    first + len * each
}

fn queue_bytes<T>(queue: &VecDeque<T>) -> usize {
    queue.capacity() * size_of::<T>()
}

impl Connection {
    /// Mutable payload bytes the connection holds in separate buffers, for the server listener's
    /// global budget. The struct itself is left to the listener, which knows where it keeps it.
    pub fn retained_payload_bytes(&self) -> usize {
        let tls = self.tls.as_ref().map_or(0, |tls| {
            size_of::<Handshake>() + tls.retained_payload_bytes()
        });
        let opening = self
            .opening
            .as_ref()
            .map_or(0, |opening| size_of::<Opening>() + opening.retained_bytes());
        let closed = self
            .closed
            .as_ref()
            .map_or(0, |closed| size_of::<Closed>() + closed.retained_bytes());
        let handshake = tls + opening + closed;
        let identity = self.client_auth_identity.as_ref().map_or(0, |id| id.len());
        let received = self.streams.held()
            + queue_bytes(&self.arrived)
            + self.recv_payload
            + queue_bytes(&self.reset_streams)
            + self.ended_recv.retained_bytes();
        let sent = self.spaces.retained_bytes()
            + self.out_frames_app.retained_bytes()
            + self.out_limits.retained_bytes()
            + self.send_streams.retained_bytes()
            + self.ended_send.retained_bytes();
        handshake + identity + self.peer_cids.retained_bytes() + received + sent
    }

    /// Gives back the room of everything that has emptied, once nothing is in flight. An idle
    /// client may never send another query.
    pub(super) fn rest(&mut self) {
        if self.bytes_in_flight > 0 {
            return;
        }
        self.out_frames_app.rest();
        self.out_limits.rest();
        self.send_streams.rest();
        for space in self.spaces.iter_mut() {
            space.rest();
        }
        if self.streams.is_empty() {
            self.streams = CountedMap::default();
        }
        if self.arrived.is_empty() {
            self.arrived = VecDeque::new();
        }
        if self.reset_streams.is_empty() {
            self.reset_streams = VecDeque::new();
        }
        if self.peer_cids.retiring.is_empty() {
            self.peer_cids.retiring = Vec::new();
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/memory.rs"]
mod tests;
