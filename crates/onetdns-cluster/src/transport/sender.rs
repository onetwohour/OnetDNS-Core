//! What waits for each peer, and the thread that sends it.

use std::collections::VecDeque;
use std::io::Write;
use std::mem::discriminant;
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use onetdns_core::signal::Signal;
use onetdns_core::tcp::DeadlineTcp;
use onetdns_core::MutexExt;

use super::codec::encode_msg;
use super::frame::FrameSealer;
use super::Shared;
use crate::raft::{Msg, NodeId, Output};

/// The newest message of each kind for one peer. An older one would say nothing more, and a peer
/// that is slow or gone does not pile them up.
#[derive(Default)]
pub(super) struct Outbox {
    waiting: Mutex<VecDeque<Msg>>,
    filled: Condvar,
}

impl Outbox {
    fn put(&self, message: Msg) {
        let mut waiting = self.waiting.lock_recover();
        let kind = discriminant(&message);
        match waiting.iter_mut().find(|held| discriminant(*held) == kind) {
            Some(held) => *held = message,
            None => waiting.push_back(message),
        }
        drop(waiting);
        self.filled.notify_one();
    }

    /// Waits for a message. `None` once `stopped`.
    fn take(&self, stopped: &Signal) -> Option<Msg> {
        let mut waiting = self
            .filled
            .wait_while(self.waiting.lock_recover(), |waiting| {
                waiting.is_empty() && !stopped.is_raised()
            })
            .unwrap_or_else(PoisonError::into_inner);
        if stopped.is_raised() {
            return None;
        }
        waiting.pop_front()
    }

    /// Lets the thread see that it is stopped.
    pub(super) fn wake(&self) {
        drop(self.waiting.lock_recover());
        self.filled.notify_one();
    }
}

impl Shared {
    /// Called with the node locked, so that messages are handed over in the order it made them.
    pub(super) fn send(&self, outputs: Vec<Output>) {
        for Output { to, msg } in outputs {
            if let Some(outbox) = self.outboxes.get(&to) {
                outbox.put(msg);
            }
        }
    }
}

pub(super) fn run(shared: &Shared, peer: NodeId, mut sealer: FrameSealer) {
    let window = shared.contact_window;
    let outbox = &shared.outboxes[&peer];
    let address = shared.peers[&peer].address;
    let mut link: Option<Link> = None;
    let mut reachable = true;
    while let Some(message) = outbox.take(&shared.stopped) {
        let Some(frame) = sealer.seal(peer, &encode_msg(&message)) else {
            onetdns_core::warn!(
                event = "raft.frame_seal_failed",
                peer,
                "Could not seal a cluster message; not sent"
            );
            continue;
        };
        // A write does not tell that the other end is gone; the silence of the peer does.
        let silent = shared
            .contacts
            .since(peer)
            .is_none_or(|silence| silence > window);
        link = link
            .filter(|link| !silent || link.opened.elapsed() <= window)
            .and_then(|link| link.write(&frame))
            .or_else(|| Link::open(address, window, &shared.stopped)?.write(&frame));
        match (link.is_some(), reachable) {
            (false, true) => {
                onetdns_core::warn!(event = "raft.peer_unreachable", peer, address = %address, "Cannot reach cluster node; it falls behind in replication");
            }
            (true, false) => {
                onetdns_core::info!(event = "raft.peer_reachable", peer, address = %address, "Reconnected to cluster node");
            }
            _ => {}
        }
        reachable = link.is_some();
    }
}

/// A connection to a peer.
struct Link {
    stream: DeadlineTcp,
    opened: Instant,
    /// How long connecting or a write may take: the longest election timeout. By then the peer has
    /// lost touch anyway.
    window: Duration,
}

impl Link {
    fn open(address: SocketAddr, window: Duration, stopped: &Arc<Signal>) -> Option<Self> {
        let deadline = Instant::now() + window;
        let stream = DeadlineTcp::connect(address, deadline, Some(stopped.clone())).ok()?;
        let _ = stream.get_ref().set_nodelay(true);
        Some(Self {
            stream,
            opened: Instant::now(),
            window,
        })
    }

    fn write(mut self, frame: &[u8]) -> Option<Self> {
        self.stream.set_deadline(Instant::now() + self.window);
        self.stream.write_all(frame).is_ok().then_some(self)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/sender.rs"]
mod tests;
