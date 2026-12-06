//! Connections from peers: who may connect and what one connection may send.

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use onetdns_core::tcp::DeadlineTcp;

use super::codec::decode_msg;
use super::contact::PeerContact;
use super::frame::{
    frame_aad, split_versioned, MAX_RAFT_FRAME, RAFT_AEAD_TAG_LEN, RAFT_FRAME_VERSION,
    RAFT_NONCE_LEN, RAFT_SIG_LEN,
};
use super::replay::{ReplayCache, REPLAY_REJECTS};
use super::sender::Dispatcher;
use super::threads::{lock, signal_progress};
use crate::raft::{Msg, NodeId, RaftNode};

pub(super) const MAX_RAFT_CONNECTIONS: usize = 64;

/// So one node cannot take every slot.
pub(super) const MAX_RAFT_CONNS_PER_IP: usize = 8;

const RAFT_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// Connections from non-nodes are a misconfiguration or a port scan; either way the operator should
/// know. They can keep coming, so only every power-of-two rejection is logged.
pub(super) fn reject_raft_connection(ip: IpAddr, reason: &str) {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "raft.connection_rejected", peer_ip = %ip, reason = reason, count = count, "Did not accept a connection on the cluster port");
    }
}

/// Removes entries that reach zero so the map does not grow.
pub(super) fn release_ip_slot(per_ip: &Arc<Mutex<HashMap<IpAddr, usize>>>, ip: IpAddr) {
    let mut counts = lock(per_ip);
    if let Some(c) = counts.get_mut(&ip) {
        *c = c.saturating_sub(1);
        if *c == 0 {
            counts.remove(&ip);
        }
    }
}

#[allow(clippy::too_many_arguments)]
/// Opens the frame and checks the sender's signature and the replay window before anything reaches
/// the state machine; any failure closes the connection. A frame from a node on another product
/// version is dropped but the connection stays, or the sender would reconnect for every message.
///
/// The state machine gets the authenticated sender ID: trusting the leader and candidate fields in
/// the message body would let any node pose as leader.
pub(super) fn handle_conn(
    self_id: NodeId,
    version: &'static str,
    stream: TcpStream,
    node: &Arc<Mutex<RaftNode>>,
    peers: &HashMap<NodeId, String>,
    peer_keys: &HashMap<NodeId, VerifyingKey>,
    cipher: &XChaCha20Poly1305,
    cluster_context: &[u8; 32],
    dispatcher: &Dispatcher,
    progress: &Arc<(Mutex<u64>, Condvar)>,
    replay: &Arc<Mutex<ReplayCache>>,
    contact: &PeerContact,
    shutdown: Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_nodelay(true);
    let mut stream = DeadlineTcp::new(stream, Instant::now()).stop_on(shutdown.clone());
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        stream.set_deadline(Instant::now() + RAFT_FRAME_TIMEOUT);
        let mut length_bytes = [0u8; 4];
        if stream.read_exact(&mut length_bytes).is_err() {
            return;
        }
        let length = u32::from_be_bytes(length_bytes) as usize;
        let minimum = 1 + 8 + 8 + RAFT_NONCE_LEN + RAFT_AEAD_TAG_LEN + RAFT_SIG_LEN;
        if !(minimum..=MAX_RAFT_FRAME).contains(&length) {
            return;
        }
        let mut body = vec![0u8; length];
        if stream.read_exact(&mut body).is_err() {
            return;
        }
        if body.first().copied() != Some(RAFT_FRAME_VERSION) {
            return;
        }
        let sender_bytes: [u8; 8] = match body.get(1..9).and_then(|value| value.try_into().ok()) {
            Some(value) => value,
            None => return,
        };
        let receiver_bytes: [u8; 8] = match body.get(9..17).and_then(|value| value.try_into().ok())
        {
            Some(value) => value,
            None => return,
        };
        let from = u64::from_be_bytes(sender_bytes);
        let to = u64::from_be_bytes(receiver_bytes);
        if to != self_id || from == self_id || !peers.contains_key(&from) {
            return;
        }

        let Some(verifying) = peer_keys.get(&from) else {
            return;
        };
        let sig_start = body.len() - RAFT_SIG_LEN;
        let signed = &body[..sig_start];
        let sig_bytes: [u8; RAFT_SIG_LEN] = match body[sig_start..].try_into() {
            Ok(value) => value,
            Err(_) => return,
        };
        let mut signature_input = Vec::with_capacity(cluster_context.len() + signed.len());
        signature_input.extend_from_slice(cluster_context);
        signature_input.extend_from_slice(signed);
        if verifying
            .verify(&signature_input, &Signature::from_bytes(&sig_bytes))
            .is_err()
        {
            return;
        }
        let nonce_start = 17;
        let nonce: [u8; RAFT_NONCE_LEN] = match body
            .get(nonce_start..nonce_start + RAFT_NONCE_LEN)
            .and_then(|value| value.try_into().ok())
        {
            Some(value) => value,
            None => return,
        };
        let ciphertext = &body[nonce_start + RAFT_NONCE_LEN..sig_start];
        let header = &body[..nonce_start + RAFT_NONCE_LEN];
        let aad = frame_aad(cluster_context, header);
        let plaintext = match cipher.decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        ) {
            Ok(value) => value,
            Err(_) => return,
        };
        if !lock(replay).accept(from, nonce) {
            let count = REPLAY_REJECTS.fetch_add(1, Ordering::Relaxed) + 1;
            if count.is_power_of_two() {
                onetdns_core::warn!(
                    event = "raft.replay_rejected",
                    peer = from,
                    count,
                    "Rejected a frame in the Raft replay check"
                );
            }
            return;
        }
        let Some((peer_version, encoded)) = split_versioned(&plaintext) else {
            return;
        };
        if contact.note_version(from, peer_version) {
            if peer_version == version {
                onetdns_core::info!(
                    event = "raft.peer_version",
                    peer = from,
                    version = peer_version,
                    "A cluster node runs the same OnetDNS version"
                );
            } else {
                onetdns_core::warn!(
                    event = "raft.peer_version_mismatch",
                    peer = from,
                    version = peer_version,
                    own_version = version,
                    "A cluster node runs a different OnetDNS version; its cluster messages are ignored until both run the same version"
                );
            }
        }
        if peer_version != version {
            contact.record(from);
            continue;
        }
        let Some(message) = decode_msg(encoded) else {
            return;
        };
        match &message {
            Msg::RequestVote { candidate, .. } | Msg::PreVote { candidate, .. }
                if *candidate != from =>
            {
                return
            }
            Msg::AppendEntries { leader, .. } if *leader != from => return,
            _ => {}
        }
        let outputs = {
            let mut node = lock(node);
            node.step(from, message)
        };
        contact.record(from);
        dispatcher.dispatch(outputs);
        signal_progress(progress);
    }
}
