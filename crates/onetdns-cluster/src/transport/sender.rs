//! The thread and queue that send to each peer.

use std::collections::HashMap;
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::time::Duration;

use super::codec::try_encode_msg;
use super::frame::FrameSealer;
use super::{Peer, Shared};
use crate::raft::{Msg, NodeId, Output};

/// When full, new messages are dropped.
const PEER_QUEUE: usize = 256;

/// One queue and thread per peer: with a single one, a slow peer would also hold up heartbeats to
/// the others.
pub(super) struct Queues(HashMap<NodeId, SyncSender<Msg>>);

/// The other end of a peer's queue, with what seals the frames to that peer.
pub(super) struct Outbox {
    pub(super) peer: NodeId,
    address: SocketAddr,
    messages: Receiver<Msg>,
    sealer: FrameSealer,
}

impl Queues {
    pub(super) fn new(
        peers: &HashMap<NodeId, Peer>,
        sealer: impl Fn() -> std::io::Result<FrameSealer>,
    ) -> std::io::Result<(Self, Vec<Outbox>)> {
        let mut queues = HashMap::new();
        let mut outboxes = Vec::new();
        for (&peer, &Peer { address, .. }) in peers {
            let (queue, messages) = mpsc::sync_channel(PEER_QUEUE);
            queues.insert(peer, queue);
            outboxes.push(Outbox {
                peer,
                address,
                messages,
                sealer: sealer()?,
            });
        }
        Ok((Self(queues), outboxes))
    }
}

impl Shared {
    /// A full queue drops the message: Raft already expects lost messages and retries, while
    /// waiting here would block the thread that drives the state machine.
    pub(super) fn send(&self, outputs: Vec<Output>) {
        for output in outputs {
            let Some(queue) = self.queues.0.get(&output.to) else {
                onetdns_core::warn!(
                    event = "raft.unknown_peer",
                    peer = output.to,
                    "Dropped a message addressed to a node not in the configuration"
                );
                continue;
            };
            match queue.try_send(output.msg) {
                Ok(()) | Err(TrySendError::Full(_)) => {}
                Err(TrySendError::Disconnected(_)) => {
                    onetdns_core::error!(
                        event = "raft.sender_gone",
                        peer = output.to,
                        "Sender thread for this node has exited; no more messages can be sent to it"
                    );
                }
            }
        }
    }
}

/// Reconnects whenever the connection drops.
pub(super) fn run(shared: &Shared, outbox: Outbox) {
    let Outbox {
        peer,
        address,
        messages,
        mut sealer,
    } = outbox;
    let mut stream = None;
    let mut reachable = true;
    while !shared.stopped() {
        let message = match messages.recv_timeout(Duration::from_millis(200)) {
            Ok(message) => message,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let Some(encoded) = try_encode_msg(&message) else {
            onetdns_core::warn!(
                event = "raft.message_too_large",
                peer,
                "Cluster message exceeds the size limit and was not sent; replication to this node falls behind"
            );
            continue;
        };
        let Some(framed) = sealer.seal(peer, &encoded) else {
            onetdns_core::warn!(
                event = "raft.frame_seal_failed",
                peer,
                bytes = encoded.len(),
                "Could not seal a cluster message; not sent"
            );
            continue;
        };
        let delivered = deliver(&mut stream, peer, address, &framed);
        match (delivered, reachable) {
            (false, true) => {
                onetdns_core::warn!(event = "raft.peer_unreachable", peer, address = %address, "Cannot reach cluster node; it falls behind in replication");
            }
            (true, false) => {
                onetdns_core::info!(event = "raft.peer_reachable", peer, address = %address, "Reconnected to cluster node");
            }
            _ => {}
        }
        reachable = delivered;
    }
}

/// Sends on the open connection, or on a new one when it has failed.
fn deliver(
    stream: &mut Option<TcpStream>,
    peer: NodeId,
    address: SocketAddr,
    framed: &[u8],
) -> bool {
    for _ in 0..2 {
        if stream.is_none() {
            *stream = connect(peer, address);
        }
        let Some(open) = stream else {
            return false;
        };
        if open.write_all(framed).is_ok() {
            return true;
        }
        *stream = None;
    }
    false
}

fn connect(peer: NodeId, address: SocketAddr) -> Option<TcpStream> {
    let stream = TcpStream::connect_timeout(&address, Duration::from_millis(300)).ok()?;
    if let Err(error) = stream
        .set_write_timeout(Some(Duration::from_millis(300)))
        .and_then(|()| stream.set_nodelay(true))
    {
        onetdns_core::warn!(event = "raft.socket_options_failed", peer, %error, "Could not set a timeout on the cluster connection");
    }
    Some(stream)
}
