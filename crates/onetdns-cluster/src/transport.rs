//! Raft RPC transport. Every frame is encrypted under the cluster secret and signed by the node
//! that sent it, so whoever holds only the secret can read cluster traffic but cannot pose as a
//! node. Leader and candidate fields in a message are checked against that sender.

mod apply;
mod codec;
mod contact;
mod frame;
mod listener;
mod proposal;
mod replay;
mod sender;
mod status;
#[cfg(test)]
#[path = "../tests/unit/transport/testing.rs"]
mod testing;
mod threads;

pub use codec::{decode_msg, encode_msg};
pub use frame::node_public_key;
pub use proposal::ProposalError;

use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::MutexExt;

use crate::raft::{NodeId, Output, RaftNode};
use contact::Contacts;
use frame::{product_version_valid, FrameKeys, FrameSealer, MAX_VERSION_LEN};
use listener::Inbound;
use proposal::{Proposals, PROPOSAL_TIMEOUT};
use sender::Outbox;
use threads::{Progress, Threads};

/// Another node of the cluster.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub address: SocketAddr,
    pub public_key: [u8; 32],
}

/// What the replicated log changes.
pub trait StateMachine: Send + 'static {
    fn apply(&mut self, entry: &[u8]) -> Result<(), ApplyError>;

    /// Stands in for every entry applied so far. An error stops Raft on this node.
    fn snapshot(&self) -> Result<Vec<u8>, String>;

    /// Replaces the state with a snapshot another node took.
    fn install(&mut self, snapshot: &[u8]) -> Result<(), ApplyError>;
}

/// Why a state machine did not take an entry or a snapshot.
#[derive(Debug, PartialEq, Eq)]
pub enum ApplyError {
    /// Its owner is stopping this node. The node stops too, and what it did not take applies when
    /// it starts again.
    Stopping,
    /// Raft stops on this node until it starts again.
    Failed(String),
}

impl From<String> for ApplyError {
    fn from(error: String) -> Self {
        Self::Failed(error)
    }
}

/// A node that has not started.
pub struct RaftServer<'a> {
    /// The product version. Only nodes on the same version exchange messages, since the replicated
    /// config keys and their meaning, the log and snapshot formats and the RPC messages may all
    /// change between versions.
    pub version: &'static str,
    /// Already bound: binding again after announcing a port-0 address would let another socket take
    /// the port in between.
    pub listener: TcpListener,
    pub peers: HashMap<NodeId, Peer>,
    pub node: RaftNode,
    pub tick: Duration,
    /// The same on every node. A weak secret is as good as none, so a short one is refused.
    pub secret: &'a [u8],
    /// Of this node's own signing key.
    pub seed: &'a [u8; 32],
    /// Of the key this node is moving to. Its frames carry a signature by each key, so the other
    /// nodes can switch to the new one in any order.
    pub next_seed: Option<&'a [u8; 32]>,
}

impl RaftServer<'_> {
    /// Starts the listener, tick, apply and per-node sender threads, or none of them.
    pub fn spawn(self, machine: impl StateMachine) -> Result<RaftHandle, String> {
        let Self {
            version,
            listener,
            peers,
            mut node,
            tick,
            secret,
            seed,
            next_seed,
        } = self;
        if tick.is_zero() {
            return Err("The Raft tick cannot be 0".into());
        }
        if !product_version_valid(version.as_bytes()) {
            return Err(format!(
                "The product version must be 1..={MAX_VERSION_LEN} visible ASCII characters"
            ));
        }
        if let Some(error) = node.fatal_error() {
            return Err(error.to_string());
        }
        let max_message = codec::max_message(node.config());
        let keys = Arc::new(FrameKeys::new(
            node.id(),
            secret,
            seed,
            next_seed,
            &peers,
            max_message,
        )?);
        let session = node
            .next_boot_session()
            .map_err(|error| format!("Could not prepare the Raft session counter: {error}"))?;
        let sealers = peers
            .keys()
            .map(|&peer| Ok((peer, FrameSealer::new(keys.clone(), version, session)?)))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|error| format!("Could not prepare a Raft session: {error}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("Could not make the Raft socket non-blocking: {error}"))?;

        let shared = Arc::new(Shared {
            version,
            contacts: Contacts::new(peers.keys().copied()),
            contact_window: tick.saturating_mul(node.election_timeout_ceiling()),
            outboxes: peers
                .keys()
                .map(|&peer| (peer, Outbox::default()))
                .collect(),
            peers,
            node: Mutex::new(node),
            proposals: Proposals::new(),
            progress: Progress::default(),
            stopped: Arc::default(),
            threads: Threads::default(),
        });
        match shared.start(listener, keys, sealers, machine, tick) {
            Ok(()) => Ok(RaftHandle { shared }),
            Err(error) => {
                shared.stop();
                Err(error)
            }
        }
    }
}

/// The data plane proposes config changes and checks leadership through this.
#[derive(Clone)]
pub struct RaftHandle {
    shared: Arc<Shared>,
}

impl RaftHandle {
    /// Only the leader accepts config changes.
    pub fn is_leader(&self) -> bool {
        self.shared.node.lock_recover().is_leader()
    }

    /// `None` during an election.
    pub fn leader(&self) -> Option<NodeId> {
        self.shared.node.lock_recover().leader()
    }

    /// Stops new proposals first, finishes those in flight, then stops the threads; in another
    /// order a waiting proposal would never get an answer.
    pub fn shutdown(&self) {
        self.shared.proposals.close();
        self.shared.drain();
        self.shared.stop();
    }
}

/// What the threads of a running node share.
struct Shared {
    version: &'static str,
    node: Mutex<RaftNode>,
    peers: HashMap<NodeId, Peer>,
    contacts: Contacts,
    /// A frame within this time means the peer is alive. Equal to the longest wait before a
    /// follower starts an election.
    contact_window: Duration,
    outboxes: HashMap<NodeId, Outbox>,
    proposals: Proposals,
    progress: Progress,
    stopped: Arc<AtomicBool>,
    threads: Threads,
}

impl Shared {
    fn start(
        self: &Arc<Self>,
        listener: TcpListener,
        keys: Arc<FrameKeys>,
        sealers: Vec<(NodeId, FrameSealer)>,
        mut machine: impl StateMachine,
        tick: Duration,
    ) -> Result<(), String> {
        for (peer, sealer) in sealers {
            let shared = self.clone();
            self.threads.spawn(&format!("raft-send-{peer}"), move || {
                sender::run(&shared, peer, sealer);
            })?;
        }
        let inbound = Arc::new(Inbound::new(self.clone(), keys));
        self.threads
            .spawn("raft-listen", move || inbound.run(&listener))?;
        let shared = self.clone();
        self.threads
            .spawn("raft-tick", move || shared.run_ticks(tick))?;
        let shared = self.clone();
        self.threads
            .spawn("raft-apply", move || apply::run(&shared, &mut machine))
    }

    fn run_ticks(&self, tick: Duration) {
        loop {
            std::thread::sleep(tick);
            if self.stopped() {
                return;
            }
            self.drive(RaftNode::tick);
        }
    }

    /// Moves the node, sends what it asks to send, and wakes whoever waits for it to move.
    fn drive(&self, step: impl FnOnce(&mut RaftNode) -> Vec<Output>) {
        let mut node = self.node.lock_recover();
        self.send(step(&mut node));
        drop(node);
        self.progress.signal();
    }

    fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Waits until every proposal has its answer and the log is applied, or the node stops.
    fn drain(&self) {
        let deadline = Instant::now() + PROPOSAL_TIMEOUT;
        loop {
            let seen = self.progress.count();
            let pending = self.proposals.pending();
            let node = self.node.lock_recover();
            let (id, applied, last) = (node.id(), node.last_applied(), node.last_index());
            if self.stopped() || node.fatal_error().is_some() || (pending == 0 && applied >= last) {
                return;
            }
            drop(node);
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                onetdns_core::warn!(
                    event = "raft.shutdown_drain_timeout",
                    node = id,
                    pending,
                    applied,
                    last,
                    "Timed out waiting for pending proposals to apply before Raft shutdown"
                );
                return;
            };
            self.progress.wait_past_within(seen, left);
        }
    }

    /// Tells every thread to stop, without waiting for them. The flag is set under the node lock,
    /// so a proposal either enters the log before the stop or sees it.
    fn halt(&self) {
        let node = self.node.lock_recover();
        self.stopped.store(true, Ordering::Release);
        drop(node);
        self.progress.signal();
        for outbox in self.outboxes.values() {
            outbox.wake();
        }
    }

    fn stop(&self) {
        self.halt();
        self.threads.join();
    }
}

#[cfg(test)]
#[path = "../tests/unit/transport.rs"]
mod tests;
