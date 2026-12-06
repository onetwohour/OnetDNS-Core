//! Raft RPC transport. Every frame is encrypted under the cluster secret and signed by the node
//! that sent it, so whoever holds only the secret can read cluster traffic but cannot pose as a
//! node. Leader and candidate fields in a message are checked against that sender.

mod codec;
mod contact;
mod frame;
mod listener;
mod proposal;
mod replay;
mod sender;
#[cfg(test)]
mod testing;
mod threads;

pub use codec::{decode_msg, encode_msg};
pub use frame::node_public_key;
pub use proposal::ProposalError;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::{SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::raft::{NodeId, RaftNode, MAX_APPEND_ENTRIES};
use contact::{peer_health, PeerContact};
use frame::{derive_cluster_context, product_version_valid, raft_cipher, MAX_PRODUCT_VERSION_LEN};
use listener::{
    handle_conn, reject_raft_connection, release_ip_slot, MAX_RAFT_CONNECTIONS,
    MAX_RAFT_CONNS_PER_IP,
};
use proposal::{run_proposal_worker, ProposalRequest, PROPOSAL_QUEUE, PROPOSAL_TIMEOUT};
use replay::ReplayCache;
use sender::Dispatcher;
use threads::{
    join_threads, lock, signal_progress, track_thread, wait_for_shutdown, RuntimeStartupGuard,
    RuntimeThreads,
};

#[derive(Clone)]
/// The data plane proposes config changes and checks leadership through this.
pub struct RaftHandle {
    node: Arc<Mutex<RaftNode>>,
    peers: Arc<HashMap<NodeId, String>>,
    contact: Arc<PeerContact>,
    /// A frame within this time means the peer is alive. Equal to the longest wait before a
    /// follower starts an election.
    contact_window: Duration,
    self_id: NodeId,
    version: &'static str,
    shutdown: Arc<AtomicBool>,
    progress: Arc<(Mutex<u64>, Condvar)>,
    accepting_proposals: Arc<AtomicBool>,
    proposal_tx: SyncSender<ProposalRequest>,
    pending_proposals: Arc<AtomicUsize>,
    threads: RuntimeThreads,
}

impl RaftHandle {
    pub fn status_json(&self, backend: &str, listeners: usize) -> String {
        let node = lock(&self.node);
        let role = match node.role() {
            crate::raft::Role::Leader => "leader",
            crate::raft::Role::Candidate => "candidate",
            crate::raft::Role::Follower => "follower",
        };
        let fatal = node
            .fatal_error()
            .map(onetdns_core::json::escape)
            .unwrap_or_else(|| "null".into());
        let healthy = node.fatal_error().is_none();
        let leader = node.leader();
        let leading = node.is_leader();
        let mut peers: Vec<(NodeId, &str)> = self
            .peers
            .iter()
            .map(|(id, url)| (*id, url.as_str()))
            .collect();
        peers.sort_unstable_by_key(|(id, _)| *id);
        let peers = peers
            .into_iter()
            .map(|(id, url)| {
                let peer_healthy = peer_health(
                    self.contact.since(id),
                    self.contact_window,
                    leading || leader == Some(id),
                );
                let peer_role = if leader == Some(id) {
                    "leader"
                } else {
                    "member"
                };
                format!(
                    "{{\"id\":{id},\"url\":{},\"healthy\":{},\"role\":\"{peer_role}\",\"rtt_ms\":null,\"version\":{}}}",
                    onetdns_core::json::escape(url),
                    peer_healthy.map_or("null", |value| if value { "true" } else { "false" }),
                    self.contact
                        .version(id)
                        .map_or_else(|| "null".to_string(), |version| onetdns_core::json::escape(&version))
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"self\":{{\"id\":{},\"role\":\"{}\",\"backend\":{},\"listeners\":{listeners},\"leader\":{},\"term\":{},\"commit_index\":{},\"last_applied\":{},\"last_index\":{},\"snapshot_index\":{},\"retained_log_entries\":{},\"fatal\":{},\"healthy\":{healthy},\"version\":{}}},\"peers\":[{peers}]}}",
            self.self_id,
            role,
            onetdns_core::json::escape(backend),
            node.leader().map(|id| id.to_string()).unwrap_or("null".into()),
            node.term(),
            node.commit_index(),
            node.last_applied(),
            node.last_index(),
            node.snapshot_index(),
            node.retained_log_len(),
            fatal,
            onetdns_core::json::escape(self.version),
        )
    }

    /// Only the leader accepts config changes.
    pub fn is_leader(&self) -> bool {
        lock(&self.node).is_leader()
    }

    /// `None` during an election.
    pub fn leader(&self) -> Option<u64> {
        lock(&self.node).leader()
    }

    /// Stops new proposals first, finishes those in flight, then stops the threads; in another
    /// order a waiting proposal would never get an answer.
    pub fn shutdown(&self) {
        self.accepting_proposals.store(false, Ordering::Release);
        let deadline = Instant::now() + PROPOSAL_TIMEOUT;
        loop {
            let pending = self.pending_proposals.load(Ordering::Acquire);
            let (log_drained, fatal, applied, last) = {
                let node = lock(&self.node);
                (
                    node.last_applied() >= node.last_index(),
                    node.fatal_error().is_some(),
                    node.last_applied(),
                    node.last_index(),
                )
            };
            if (pending == 0 && log_drained) || fatal {
                break;
            }
            if Instant::now() >= deadline {
                onetdns_core::warn!(
                    event = "raft.shutdown_drain_timeout",
                    node = self.self_id,
                    pending,
                    applied,
                    last,
                    "Timed out waiting for pending proposals to apply before Raft shutdown"
                );
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.shutdown.store(true, Ordering::Relaxed);
        signal_progress(&self.progress);
        join_threads(&self.threads);
    }
}

pub struct RaftServer;

impl RaftServer {
    #[allow(clippy::too_many_arguments)]
    /// Starts the listener, tick, apply and per-node sender threads.
    ///
    /// `version` is this node's product version. Only nodes on the same version exchange messages,
    /// since the replicated config keys and their meaning, the log and snapshot formats and the RPC
    /// messages may all change between versions. `listener` is already bound: binding again after
    /// announcing a port-0 address would let another socket take the port in between. `on_apply`
    /// applies committed entries; it is where config replication lands.
    ///
    /// A cluster secret shorter than 32 bytes is refused: a weak secret is as good as none. On a
    /// startup failure the threads already started are cleaned up.
    pub fn spawn(
        self_id: NodeId,
        version: &'static str,
        listener: TcpListener,
        peers: HashMap<NodeId, String>,
        node: RaftNode,
        tick_ms: u64,
        secret: Vec<u8>,
        node_signing_seed: [u8; 32],
        peer_keys: HashMap<NodeId, [u8; 32]>,
        on_apply: Box<dyn Fn(&[u8]) -> Result<(), String> + Send + Sync>,
        on_snapshot: Box<dyn Fn() -> Result<Vec<u8>, String> + Send + Sync>,
        on_install_snapshot: Box<dyn Fn(&[u8]) -> Result<(), String> + Send + Sync>,
    ) -> Result<RaftHandle, String> {
        let secret = Zeroizing::new(secret);
        let node_signing_seed = Zeroizing::new(node_signing_seed);
        if secret.len() < 32 {
            return Err("The Raft secret must be at least 32 bytes".into());
        }
        if tick_ms == 0 {
            return Err("Raft tick_ms cannot be 0".into());
        }
        if !product_version_valid(version.as_bytes()) {
            return Err(format!(
                "The product version must be 1..={MAX_PRODUCT_VERSION_LEN} visible ASCII characters"
            ));
        }
        if let Some(error) = node.fatal_error() {
            return Err(error.to_string());
        }

        if peers.contains_key(&self_id) {
            return Err("Raft peers cannot include this node's own ID".into());
        }
        if peer_keys.contains_key(&self_id) {
            return Err("Raft peer_keys cannot include this node's own ID".into());
        }
        if peers.len() != peer_keys.len()
            || peers.keys().any(|id| !peer_keys.contains_key(id))
            || peer_keys.keys().any(|id| !peers.contains_key(id))
        {
            return Err("Raft peers and peer_keys must list exactly the same node IDs".into());
        }

        let signing_key = Arc::new(SigningKey::from_bytes(&node_signing_seed));
        drop(node_signing_seed);
        let mut verifying = HashMap::new();
        for (&id, pk) in &peer_keys {
            let vk = VerifyingKey::from_bytes(pk).map_err(|_| {
                format!("The public key of Raft peer {id} is not a valid Ed25519 key")
            })?;
            verifying.insert(id, vk);
        }

        let own_public = signing_key.verifying_key();
        let mut unique_keys = HashSet::new();
        unique_keys.insert(own_public.to_bytes());
        for (&id, vk) in &verifying {
            if !unique_keys.insert(vk.to_bytes()) {
                return Err(format!(
                    "The public key of Raft node {id} is the same as another node's; use a different key on every node"
                ));
            }
        }

        let cluster_context = derive_cluster_context(&secret, self_id, &own_public, &verifying);
        let cipher = Arc::new(
            raft_cipher(&secret)
                .ok_or("Could not derive the frame encryption key from the Raft shared secret")?,
        );
        drop(secret);

        let mut node = node;
        let session_prefix = node
            .next_boot_session()
            .map_err(|error| format!("Could not prepare the Raft session counter: {error}"))?;
        let node = Arc::new(Mutex::new(node));
        let peers = Arc::new(peers);
        for id in peers.keys() {
            if !verifying.contains_key(id) {
                return Err(format!(
                    "Raft peer {id} has no public key; per-node authentication requires one"
                ));
            }
        }
        let peer_keys = Arc::new(verifying);
        let shutdown = Arc::new(AtomicBool::new(false));
        let progress = Arc::new((Mutex::new(0), Condvar::new()));
        let accepting_proposals = Arc::new(AtomicBool::new(true));
        let pending_proposals = Arc::new(AtomicUsize::new(0));
        let (proposal_tx, proposal_rx) = mpsc::sync_channel(PROPOSAL_QUEUE);
        let threads: RuntimeThreads = Arc::new(Mutex::new(Vec::new()));
        let mut startup = RuntimeStartupGuard {
            shutdown: shutdown.clone(),
            threads: threads.clone(),
            armed: true,
        };
        let dispatcher = Dispatcher::new(
            self_id,
            version,
            &peers,
            cipher.clone(),
            signing_key.clone(),
            cluster_context,
            session_prefix,
            shutdown.clone(),
            &threads,
        )?;
        let contact = Arc::new(PeerContact::new(&peers));
        let contact_window = Duration::from_millis(
            tick_ms.saturating_mul(u64::from(lock(&node).election_timeout_ceiling())),
        );
        let handle = RaftHandle {
            node: node.clone(),
            peers: peers.clone(),
            contact: contact.clone(),
            contact_window,
            self_id,
            version,
            shutdown: shutdown.clone(),
            progress: progress.clone(),
            accepting_proposals,
            proposal_tx,
            pending_proposals: pending_proposals.clone(),
            threads: threads.clone(),
        };

        listener
            .set_nonblocking(true)
            .map_err(|error| format!("Could not make the Raft socket non-blocking: {error}"))?;

        {
            let node = node.clone();
            let dispatcher = dispatcher.clone();
            let progress = progress.clone();
            let shutdown = shutdown.clone();
            let proposal_thread = std::thread::Builder::new()
                .name("raft-propose".into())
                .spawn(move || {
                    run_proposal_worker(proposal_rx, node, dispatcher, progress, shutdown);
                })
                .map_err(|error| error.to_string())?;
            track_thread(&threads, proposal_thread);
        }

        let peer_ips: Arc<std::collections::HashSet<IpAddr>> = Arc::new(
            peers
                .values()
                .filter_map(|a| a.parse::<SocketAddr>().ok().map(|s| s.ip()))
                .collect(),
        );
        let per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));

        {
            let node = node.clone();
            let peers = peers.clone();
            let peer_keys = peer_keys.clone();
            let shutdown = shutdown.clone();
            let cipher = cipher.clone();
            let dispatcher = dispatcher.clone();
            let progress = progress.clone();
            let active = Arc::new(AtomicUsize::new(0));
            let replay = Arc::new(Mutex::new(ReplayCache::default()));
            let contact = contact.clone();
            let listener_threads = threads.clone();
            let peer_ips = peer_ips.clone();
            let per_ip = per_ip.clone();
            let listener_thread = std::thread::Builder::new()
                .name("raft-listen".into())
                .spawn(move || loop {
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    match listener.accept() {
                        Ok((stream, remote)) => {
                            let ip = remote.ip();

                            if !peer_ips.contains(&ip) {
                                reject_raft_connection(ip, "not_a_peer");
                                drop(stream);
                                continue;
                            }

                            {
                                let mut counts = lock(&per_ip);
                                let entry = counts.entry(ip).or_insert(0);
                                if *entry >= MAX_RAFT_CONNS_PER_IP {
                                    drop(counts);
                                    reject_raft_connection(ip, "per_ip_limit");
                                    drop(stream);
                                    continue;
                                }
                                *entry += 1;
                            }
                            if active.fetch_add(1, Ordering::AcqRel) >= MAX_RAFT_CONNECTIONS {
                                active.fetch_sub(1, Ordering::Release);
                                release_ip_slot(&per_ip, ip);
                                reject_raft_connection(ip, "connection_limit");
                                drop(stream);
                                continue;
                            }
                            let node = node.clone();
                            let peers = peers.clone();
                            let peer_keys = peer_keys.clone();
                            let cipher = cipher.clone();
                            let dispatcher = dispatcher.clone();
                            let progress = progress.clone();
                            let active_connection = active.clone();
                            let replay = replay.clone();
                            let contact = contact.clone();
                            let connection_shutdown = shutdown.clone();
                            let conn_per_ip = per_ip.clone();
                            let spawned = std::thread::Builder::new()
                                .name("raft-connection".into())
                                .spawn(move || {
                                    /// Releases the connection's slots when it ends.
                                    struct Guard {
                                        active: Arc<AtomicUsize>,
                                        per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
                                        ip: IpAddr,
                                    }
                                    impl Drop for Guard {
                                        fn drop(&mut self) {
                                            self.active.fetch_sub(1, Ordering::Release);
                                            release_ip_slot(&self.per_ip, self.ip);
                                        }
                                    }
                                    let _guard = Guard {
                                        active: active_connection,
                                        per_ip: conn_per_ip,
                                        ip,
                                    };
                                    handle_conn(
                                        self_id,
                                        version,
                                        stream,
                                        &node,
                                        &peers,
                                        &peer_keys,
                                        &cipher,
                                        &cluster_context,
                                        &dispatcher,
                                        &progress,
                                        &replay,
                                        &contact,
                                        connection_shutdown,
                                    );
                                });
                            match spawned {
                                Ok(thread) => track_thread(&listener_threads, thread),
                                Err(_) => {
                                    active.fetch_sub(1, Ordering::Release);
                                    release_ip_slot(&per_ip, ip);
                                }
                            }
                        }
                        Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                })
                .map_err(|error| error.to_string())?;
            track_thread(&threads, listener_thread);
        }

        {
            let node = node.clone();
            let shutdown = shutdown.clone();
            let dispatcher = dispatcher.clone();
            let tick_thread = std::thread::Builder::new()
                .name("raft-tick".into())
                .spawn(move || loop {
                    if wait_for_shutdown(Duration::from_millis(tick_ms), &shutdown) {
                        break;
                    }
                    let outputs = {
                        let mut node = lock(&node);
                        node.tick()
                    };
                    dispatcher.dispatch(outputs);
                })
                .map_err(|error| error.to_string())?;
            track_thread(&threads, tick_thread);
        }

        {
            let node = node.clone();
            let shutdown = shutdown.clone();
            let progress = progress.clone();
            let dispatcher = dispatcher.clone();
            let pending_proposals = pending_proposals.clone();
            let apply_thread = std::thread::Builder::new()
                .name("raft-apply".into())
                .spawn(move || {
                    let (generation, condition) = &*progress;
                    let mut observed = *lock(generation);
                    loop {
                        'apply: loop {
                            let pending_snapshot = { lock(&node).pending_snapshot() };
                            if let Some(snapshot) = pending_snapshot {
                                if let Err(error) = on_install_snapshot(&snapshot.data) {
                                    lock(&node).fail_stop(format!(
                                        "Could not install Raft snapshot {} into the state machine: {error}",
                                        snapshot.index
                                    ));
                                    signal_progress(&progress);
                                    break 'apply;
                                }
                                let install_result =
                                    { lock(&node).finish_snapshot_install(snapshot.index) };
                                match install_result {
                                    Ok(response) => dispatcher.dispatch(vec![response]),
                                    Err(error) => {
                                        lock(&node).fail_stop(error);
                                        signal_progress(&progress);
                                        break 'apply;
                                    }
                                }
                                signal_progress(&progress);
                                continue;
                            }
                            if pending_proposals.load(Ordering::Acquire) == 0
                                && lock(&node).snapshot_due()
                            {
                                let snapshot = match on_snapshot() {
                                    Ok(snapshot) => snapshot,
                                    Err(error) => {
                                        lock(&node).fail_stop(format!(
                                            "Could not create a Raft state machine snapshot: {error}"
                                        ));
                                        signal_progress(&progress);
                                        break 'apply;
                                    }
                                };
                                let compact_result = { lock(&node).compact(snapshot) };
                                if let Err(error) = compact_result {
                                    lock(&node).fail_stop(error);
                                    signal_progress(&progress);
                                    break 'apply;
                                }
                                signal_progress(&progress);
                                continue;
                            }
                            let entries = { lock(&node).next_committed_batch(MAX_APPEND_ENTRIES) };
                            let Some(first) = entries.first().map(|entry| entry.index) else {
                                break;
                            };
                            for entry in &entries {
                                let apply_result = if entry.data.is_empty() {
                                    Ok(())
                                } else {
                                    on_apply(&entry.data)
                                };
                                if let Err(error) = apply_result {
                                    lock(&node).fail_stop(format!(
                                        "Could not apply Raft log entry {}: {error}",
                                        entry.index
                                    ));
                                    signal_progress(&progress);
                                    break 'apply;
                                }
                            }
                            let last = entries.last().expect("The apply batch is not empty").index;
                            let mark_result = { lock(&node).mark_applied_batch(first, last) };
                            if let Err(error) = mark_result {
                                lock(&node).fail_stop(error);
                                signal_progress(&progress);
                                break;
                            }
                            signal_progress(&progress);
                        }
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        let mut current = lock(generation);
                        if *current == observed {
                            current = condition
                                .wait_timeout(current, Duration::from_millis(tick_ms))
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .0;
                        }
                        observed = *current;
                    }
                })
                .map_err(|error| error.to_string())?;
            track_thread(&threads, apply_thread);
        }

        startup.disarm();
        Ok(handle)
    }
}

#[cfg(test)]
mod tests;
