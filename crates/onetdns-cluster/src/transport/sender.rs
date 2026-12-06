//! The thread and queue that send to each peer.

use std::collections::HashMap;
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::Duration;

use chacha20poly1305::XChaCha20Poly1305;
use ed25519_dalek::SigningKey;

use super::codec::try_encode_msg;
use super::frame::FrameSealer;
use super::threads::{track_thread, RuntimeThreads};
use crate::raft::{Msg, NodeId, Output};

/// When full, the oldest messages are dropped: only the latest heartbeat matters.
const PEER_QUEUE: usize = 256;

#[derive(Clone)]
/// One queue and thread per node: with a single one, a slow node would also hold up heartbeats to
/// the others.
pub(super) struct Dispatcher {
    senders: Arc<HashMap<NodeId, SyncSender<Msg>>>,
}

impl Dispatcher {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        self_id: NodeId,
        version: &'static str,
        peers: &HashMap<NodeId, String>,
        cipher: Arc<XChaCha20Poly1305>,
        signing_key: Arc<SigningKey>,
        cluster_context: [u8; 32],
        session_prefix: u64,
        shutdown: Arc<AtomicBool>,
        threads: &RuntimeThreads,
    ) -> Result<Self, String> {
        let mut senders = HashMap::new();
        for (&peer_id, address) in peers {
            let socket: SocketAddr = address
                .parse()
                .map_err(|_| format!("Invalid Raft peer address: {peer_id}@{address}"))?;
            let (tx, rx) = mpsc::sync_channel(PEER_QUEUE);
            let cipher = cipher.clone();
            let signing_key = signing_key.clone();
            let shutdown = shutdown.clone();
            let thread = std::thread::Builder::new()
                .name(format!("raft-send-{peer_id}"))
                .spawn(move || {
                    peer_sender(
                        self_id,
                        version,
                        peer_id,
                        socket,
                        cipher,
                        signing_key,
                        cluster_context,
                        session_prefix,
                        &shutdown,
                        rx,
                    )
                })
                .map_err(|error| format!("Could not create the Raft peer sender: {error}"))?;
            track_thread(threads, thread);
            senders.insert(peer_id, tx);
        }
        Ok(Self {
            senders: Arc::new(senders),
        })
    }

    /// A full queue drops the message: Raft already expects lost messages and retries, while
    /// waiting here would block with the state machine lock held.
    pub(super) fn dispatch(&self, outputs: Vec<Output>) {
        for output in outputs {
            let Some(sender) = self.senders.get(&output.to) else {
                onetdns_core::warn!(
                    event = "raft.unknown_peer",
                    peer = output.to,
                    "Dropped a message addressed to a node not in the configuration"
                );
                continue;
            };
            match sender.try_send(output.msg) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {}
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

#[allow(clippy::too_many_arguments)]
/// Reconnects whenever the connection drops. The nonce carries the session prefix and an increasing
/// sequence number so the peer's replay defence works.
fn peer_sender(
    self_id: NodeId,
    version: &'static str,
    peer_id: NodeId,
    address: SocketAddr,
    cipher: Arc<XChaCha20Poly1305>,
    signing_key: Arc<SigningKey>,
    cluster_context: [u8; 32],
    session_prefix: u64,
    shutdown: &AtomicBool,
    receiver: Receiver<Msg>,
) {
    let Some(sealer) = FrameSealer::new(
        cipher,
        signing_key,
        cluster_context,
        session_prefix,
        version,
    ) else {
        onetdns_core::error!(
            event = "raft.sealer_init_failed",
            peer = peer_id,
            "Could not set up cluster frame sealing; not communicating with this node"
        );
        return;
    };
    let mut stream: Option<TcpStream> = None;
    let mut reachable = true;
    while !shutdown.load(Ordering::Relaxed) {
        let message = match receiver.recv_timeout(Duration::from_millis(200)) {
            Ok(message) => message,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let Some(encoded) = try_encode_msg(&message) else {
            onetdns_core::warn!(
                event = "raft.message_too_large",
                peer = peer_id,
                "Cluster message exceeds the size limit and was not sent; replication to this node falls behind"
            );
            continue;
        };
        let Some(framed) = sealer.frame(self_id, peer_id, &encoded) else {
            onetdns_core::warn!(
                event = "raft.frame_seal_failed",
                peer = peer_id,
                bytes = encoded.len(),
                "Could not seal a cluster message; not sent"
            );
            continue;
        };
        let mut delivered = false;
        for _ in 0..2 {
            if stream.is_none() {
                stream = TcpStream::connect_timeout(&address, Duration::from_millis(300)).ok();
                if let Some(conn) = stream.as_mut() {
                    if let Err(error) = conn
                        .set_write_timeout(Some(Duration::from_millis(300)))
                        .and_then(|()| conn.set_read_timeout(Some(Duration::from_secs(5))))
                        .and_then(|()| conn.set_nodelay(true))
                    {
                        onetdns_core::warn!(event = "raft.socket_options_failed", peer = peer_id, %error, "Could not set a timeout on the cluster connection");
                    }
                }
            }
            let Some(conn) = stream.as_mut() else {
                break;
            };
            if conn.write_all(&framed).is_ok() {
                delivered = true;
                break;
            }
            stream = None;
        }
        if !delivered {
            stream = None;
        }
        match (delivered, reachable) {
            (false, true) => {
                reachable = false;
                onetdns_core::warn!(event = "raft.peer_unreachable", peer = peer_id, address = %address, "Cannot reach cluster node; it falls behind in replication");
            }
            (true, false) => {
                reachable = true;
                onetdns_core::info!(event = "raft.peer_reachable", peer = peer_id, address = %address, "Reconnected to cluster node");
            }
            _ => {}
        }
    }
}
