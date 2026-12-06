//! Connections from peers: who may connect and what one connection may send.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::tcp::DeadlineTcp;
use onetdns_core::MutexExt;

use super::codec::decode_msg;
use super::frame::FrameKeys;
use super::replay::ReplayCache;
use super::Shared;
use crate::raft::NodeId;

const MAX_CONNECTIONS: usize = 64;

/// So one node cannot take every slot.
const MAX_CONNECTIONS_PER_ADDRESS: usize = 8;

const FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// What the connections from peers share.
pub(super) struct Inbound {
    shared: Arc<Shared>,
    keys: Arc<FrameKeys>,
    addresses: HashSet<IpAddr>,
    replay: Mutex<ReplayCache>,
    open: Mutex<OpenConnections>,
}

#[derive(Default)]
struct OpenConnections {
    total: usize,
    per_address: HashMap<IpAddr, usize>,
}

impl Inbound {
    pub(super) fn new(shared: Arc<Shared>, keys: Arc<FrameKeys>) -> Self {
        Self {
            addresses: shared
                .peers
                .values()
                .map(|peer| peer.address.ip())
                .collect(),
            shared,
            keys,
            replay: Mutex::default(),
            open: Mutex::default(),
        }
    }

    pub(super) fn run(self: &Arc<Self>, listener: &TcpListener) {
        while !self.shared.stopped() {
            match listener.accept() {
                Ok((stream, remote)) => self.admit(stream, remote.ip()),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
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
        if !inbound.addresses.contains(&ip) {
            return Err("not_a_peer");
        }
        let mut open = inbound.open.lock_recover();
        if open.total >= MAX_CONNECTIONS {
            return Err("connection_limit");
        }
        let from_address = open.per_address.entry(ip).or_default();
        if *from_address >= MAX_CONNECTIONS_PER_ADDRESS {
            return Err("per_ip_limit");
        }
        *from_address += 1;
        open.total += 1;
        drop(open);
        Ok(Self {
            inbound: inbound.clone(),
            ip,
        })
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
        let _ = stream.set_nonblocking(false);
        let mut stream = DeadlineTcp::new(stream, Instant::now()).stop_on(shared.stopped.clone());
        loop {
            stream.set_deadline(Instant::now() + FRAME_TIMEOUT);
            let mut buffer = Vec::new();
            let Some(frame) = keys.read(&mut stream, &mut buffer) else {
                return;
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
        let mut open = self.inbound.open.lock_recover();
        open.total -= 1;
        if let Some(from_address) = open.per_address.get_mut(&self.ip) {
            *from_address -= 1;
        }
    }
}

/// Connections from non-nodes are a misconfiguration or a port scan; either way the operator should
/// know. They can keep coming, so only every power-of-two rejection is logged.
fn log_rejection(ip: IpAddr, reason: &str) {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "raft.connection_rejected", peer_ip = %ip, reason = reason, count = count, "Did not accept a connection on the cluster port");
    }
}

/// Thinned out like the rejections.
fn log_replay(peer: NodeId) {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(
            event = "raft.replay_rejected",
            peer,
            count,
            "Rejected a frame in the Raft replay check"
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
