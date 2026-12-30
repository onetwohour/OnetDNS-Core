//! Connections from peers: who may connect and what one connection may send.

use std::collections::HashMap;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::listen::ACCEPT_RETRY;
use onetdns_core::tcp::DeadlineTcp;
use onetdns_core::MutexExt;

use super::codec::decode_msg;
use super::frame::{FrameKeys, Unopened};
use super::replay::ReplayCache;
use super::Shared;
use crate::raft::NodeId;

/// A peer keeps one connection. When it opens the next one, this end may not have seen the last one
/// close yet.
const CONNECTIONS_PER_PEER: usize = 2;

const FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// What the connections from peers share.
pub(super) struct Inbound {
    shared: Arc<Shared>,
    keys: Arc<FrameKeys>,
    replay: Mutex<ReplayCache>,
    /// How many more connections each peer address may open.
    room: Mutex<HashMap<IpAddr, usize>>,
}

impl Inbound {
    pub(super) fn new(shared: Arc<Shared>, keys: Arc<FrameKeys>) -> Self {
        let mut room = HashMap::new();
        for peer in shared.peers.values() {
            *room.entry(peer.address.ip().to_canonical()).or_default() += CONNECTIONS_PER_PEER;
        }
        Self {
            shared,
            keys,
            replay: Mutex::default(),
            room: Mutex::new(room),
        }
    }

    pub(super) fn run(self: &Arc<Self>, listener: &TcpListener) {
        let stopped = &self.shared.stopped;
        while !stopped.is_raised() {
            match listener.accept() {
                // An IPv4 peer reaches an IPv6 listener under a mapped address.
                Ok((stream, remote)) => self.admit(stream, remote.ip().to_canonical()),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    stopped.wait_readable(listener, Duration::MAX);
                }
                Err(_) => std::thread::sleep(ACCEPT_RETRY),
            }
        }
    }

    fn admit(self: &Arc<Self>, stream: TcpStream, ip: IpAddr) {
        match Slot::take(self, ip) {
            // Without a thread the connection closes and its slot is free again.
            Ok(slot) => {
                let _ = self
                    .shared
                    .threads
                    .spawn("raft-connection", move || slot.serve(stream));
            }
            Err(reason) => log_rejection(ip, reason),
        }
    }
}

/// Counts a connection while it is open.
struct Slot {
    inbound: Arc<Inbound>,
    ip: IpAddr,
}

impl Slot {
    fn take(inbound: &Arc<Inbound>, ip: IpAddr) -> Result<Self, &'static str> {
        match inbound.room.lock_recover().get_mut(&ip) {
            None => Err("not_a_peer"),
            Some(0) => Err("per_ip_limit"),
            Some(room) => {
                *room -= 1;
                Ok(Self {
                    inbound: inbound.clone(),
                    ip,
                })
            }
        }
    }

    /// Hands each frame's message to the state machine until the connection fails or sends a frame
    /// no peer sealed for this node. A frame from a peer on another product version is dropped but
    /// the connection stays, or the sender would reconnect for every message.
    fn serve(self, stream: TcpStream) {
        let Inbound {
            shared,
            keys,
            replay,
            ..
        } = &*self.inbound;
        let Ok(stream) = DeadlineTcp::new(stream, None) else {
            return;
        };
        let mut stream = stream.stop_on(shared.stopped.clone());
        loop {
            stream.set_deadline(Instant::now() + FRAME_TIMEOUT);
            let mut buffer = Vec::new();
            let frame = match keys.read(&mut stream, &mut buffer) {
                Ok(frame) => frame,
                Err(Unopened::UnlistedKey(peer)) => return log_unlisted_key(peer),
                Err(Unopened::Invalid) => return,
            };
            if !replay.lock_recover().accept(frame.from, frame.nonce) {
                return log_replay(frame.from);
            }
            if shared.contacts.record(frame.from, frame.version) {
                log_version(frame.from, frame.version, shared.version);
            }
            if frame.version != shared.version {
                continue;
            }
            let Some(message) = decode_msg(frame.message) else {
                return;
            };
            shared.drive(|node| node.step(frame.from, message));
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(room) = self.inbound.room.lock_recover().get_mut(&self.ip) {
            *room += 1;
        }
    }
}

/// Counts a refusal that can keep coming and returns the count when it is a power of two, the only
/// counts logged.
fn thinned(count: &AtomicUsize) -> Option<usize> {
    let count = count.fetch_add(1, Ordering::Relaxed) + 1;
    count.is_power_of_two().then_some(count)
}

/// Connections from non-nodes are a misconfiguration or a port scan; either way the operator should
/// know.
fn log_rejection(ip: IpAddr, reason: &str) {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    if let Some(count) = thinned(&COUNT) {
        onetdns_core::warn!(event = "raft.connection_rejected", peer_ip = %ip, reason = reason, count = count, "Did not accept a connection on the cluster port");
    }
}

fn log_replay(peer: NodeId) {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    if let Some(count) = thinned(&COUNT) {
        onetdns_core::warn!(
            event = "raft.replay_rejected",
            peer,
            count,
            "Rejected a frame in the Raft replay check"
        );
    }
}

/// A node that moved to its next key before this one listed it.
fn log_unlisted_key(peer: NodeId) {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    if let Some(count) = thinned(&COUNT) {
        onetdns_core::warn!(
            event = "raft.peer_key_unlisted",
            peer,
            count,
            "A frame naming a cluster node as its sender is not signed with the key cluster_raft_peers lists for that node"
        );
    }
}

fn log_version(peer: NodeId, version: &str, own_version: &str) {
    if version == own_version {
        onetdns_core::info!(
            event = "raft.peer_version",
            peer,
            version,
            "A cluster node runs the same OnetDNS version"
        );
    } else {
        onetdns_core::warn!(
            event = "raft.peer_version_mismatch",
            peer,
            version,
            own_version,
            "A cluster node runs a different OnetDNS version; its cluster messages are ignored until both run the same version"
        );
    }
}
