//! What waits for each peer, and the thread that sends it.

use std::collections::VecDeque;
use std::io::Write;
use std::mem::discriminant;
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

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
    fn take(&self, stopped: &AtomicBool) -> Option<Msg> {
        let mut waiting = self
            .filled
            .wait_while(self.waiting.lock_recover(), |waiting| {
                waiting.is_empty() && !stopped.load(Ordering::Acquire)
            })
            .unwrap_or_else(PoisonError::into_inner);
        if stopped.load(Ordering::Acquire) {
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
            .or_else(|| Link::open(peer, address, window)?.write(&frame));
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
    stream: TcpStream,
    opened: Instant,
}

impl Link {
    /// Waiting longer than `window`, the longest election timeout, would not help: by then the peer
    /// has lost touch anyway.
    fn open(peer: NodeId, address: SocketAddr, window: Duration) -> Option<Self> {
        let stream = TcpStream::connect_timeout(&address, window).ok()?;
        if let Err(error) = stream
            .set_write_timeout(Some(window))
            .and_then(|()| stream.set_nodelay(true))
        {
            onetdns_core::warn!(event = "raft.socket_options_failed", peer, %error, "Could not set a timeout on the cluster connection");
        }
        Some(Self {
            stream,
            opened: Instant::now(),
        })
    }

    fn write(mut self, frame: &[u8]) -> Option<Self> {
        self.stream.write_all(frame).is_ok().then_some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vote(term: u64) -> Msg {
        Msg::RequestVoteResp {
            term,
            granted: true,
        }
    }

    fn acknowledged(match_index: u64) -> Msg {
        Msg::AppendEntriesResp {
            term: 1,
            success: true,
            match_index,
        }
    }

    #[test]
    fn the_newest_message_of_each_kind_waits() {
        let outbox = Outbox::default();
        let stopped = AtomicBool::new(false);
        for message in [vote(1), acknowledged(4), vote(2), acknowledged(5)] {
            outbox.put(message);
        }
        assert_eq!(outbox.take(&stopped), Some(vote(2)));
        assert_eq!(outbox.take(&stopped), Some(acknowledged(5)));
        outbox.put(vote(3));
        stopped.store(true, Ordering::Release);
        assert_eq!(outbox.take(&stopped), None);
    }
}
