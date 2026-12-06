//! Sealed frames: the keys, the layout, and the product version each one carries.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::raft::NodeId;

/// Holds the session ID and the sequence number.
pub(super) const RAFT_NONCE_LEN: usize = 24;

pub(super) const RAFT_AEAD_TAG_LEN: usize = 16;

pub(super) const RAFT_SIG_LEN: usize = 64;

/// Snapshot chunks fit inside it too.
pub(super) const MAX_RAFT_FRAME: usize = 1024 * 1024;

/// Bump when the header or sealed body layout changes. Frames with another number are dropped
/// before authentication, so nodes on different numbers cannot even see each other's product
/// version.
pub(super) const RAFT_FRAME_VERSION: u8 = 2;

/// The length is one byte, so it cannot exceed 255.
pub(super) const MAX_PRODUCT_VERSION_LEN: usize = 64;

/// Other nodes list this key in `cluster_raft_peers`; the management API shows it so operators need
/// no external tool.
pub fn node_public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Seals the sender in with the frame; otherwise someone could relay another node's frame and pass
/// as that node.
pub(super) struct FrameSealer {
    cipher: Arc<XChaCha20Poly1305>,
    /// Changes on restart.
    session_id: [u8; 16],
    sequence: AtomicU64,
    signing_key: Arc<SigningKey>,
    /// Binds frames to this cluster so they cannot be replayed into another.
    cluster_context: [u8; 32],
    version: &'static str,
}

impl FrameSealer {
    pub(super) fn new(
        cipher: Arc<XChaCha20Poly1305>,
        signing_key: Arc<SigningKey>,
        cluster_context: [u8; 32],
        session_prefix: u64,
        version: &'static str,
    ) -> Option<Self> {
        let session_id = new_session_id(session_prefix)?;
        Some(Self {
            cipher,
            session_id,
            sequence: AtomicU64::new(0),
            signing_key,
            cluster_context,
            version,
        })
    }

    /// The sender ID goes into the AAD so a frame cannot be relabelled with another sender, and the
    /// signature binds the node identity on top. The product version travels inside the sealed body
    /// with a one-byte length: the receiver reads it only after decrypting, and in the header it
    /// would show the build version to anyone watching cluster traffic. The nonce is the session ID
    /// plus an increasing sequence number, so nonces never repeat within a session.
    pub(super) fn frame(&self, from: NodeId, to: NodeId, message: &[u8]) -> Option<Vec<u8>> {
        let version_len = u8::try_from(self.version.len()).ok()?;
        let mut plaintext = Vec::with_capacity(1 + self.version.len() + message.len());
        plaintext.push(version_len);
        plaintext.extend_from_slice(self.version.as_bytes());
        plaintext.extend_from_slice(message);
        let sequence = self
            .sequence
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |s| s.checked_add(1))
            .ok()?;
        let mut nonce = [0u8; RAFT_NONCE_LEN];
        nonce[..16].copy_from_slice(&self.session_id);
        nonce[16..].copy_from_slice(&sequence.to_be_bytes());
        let mut header = Vec::with_capacity(1 + 8 + 8 + RAFT_NONCE_LEN);
        header.push(RAFT_FRAME_VERSION);
        header.extend_from_slice(&from.to_be_bytes());
        header.extend_from_slice(&to.to_be_bytes());
        header.extend_from_slice(&nonce);
        let aad = frame_aad(&self.cluster_context, &header);
        let encrypted = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .ok()?;
        let payload_len = header
            .len()
            .checked_add(encrypted.len())?
            .checked_add(RAFT_SIG_LEN)?;
        if payload_len > MAX_RAFT_FRAME || payload_len > u32::MAX as usize {
            return None;
        }

        let mut signed = Vec::with_capacity(header.len() + encrypted.len());
        signed.extend_from_slice(&header);
        signed.extend_from_slice(&encrypted);
        let mut signature_input = Vec::with_capacity(self.cluster_context.len() + signed.len());
        signature_input.extend_from_slice(&self.cluster_context);
        signature_input.extend_from_slice(&signed);
        let signature = self.signing_key.sign(&signature_input).to_bytes();
        let mut framed = Vec::with_capacity(4 + payload_len);
        framed.extend_from_slice(&(payload_len as u32).to_be_bytes());
        framed.extend_from_slice(&signed);
        framed.extend_from_slice(&signature);
        Some(framed)
    }
}

/// Uses the starting session number as the prefix, which never rewinds across restarts, so frames
/// from an earlier session cannot pass in a new one.
fn new_session_id(session_prefix: u64) -> Option<[u8; 16]> {
    let mut random = [0u8; 8];
    onetdns_core::try_fill_random(&mut random).ok()?;
    let mut session = [0u8; 16];
    session[..8].copy_from_slice(&session_prefix.to_be_bytes());
    session[8..].copy_from_slice(&random);
    Some(session)
}

/// Binds the cluster context and the header (version, sender, receiver), so a frame cannot be
/// reused in another cluster or for another receiver.
pub(super) fn frame_aad(cluster_context: &[u8; 32], header: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(cluster_context.len() + header.len());
    aad.extend_from_slice(cluster_context);
    aad.extend_from_slice(header);
    aad
}

/// ASCII without spaces or control characters, 1 to 64 bytes. Received versions go into logs and
/// status responses as they are. The sender checks the same rule, so it never starts with a version
/// receivers would refuse.
pub(super) fn product_version_valid(version: &[u8]) -> bool {
    (1..=MAX_PRODUCT_VERSION_LEN).contains(&version.len())
        && version.iter().all(u8::is_ascii_graphic)
}

pub(super) fn split_versioned(plaintext: &[u8]) -> Option<(&str, &[u8])> {
    let (&length, rest) = plaintext.split_first()?;
    let (version, message) = rest.split_at_checked(usize::from(length))?;
    if !product_version_valid(version) {
        return None;
    }
    Some((std::str::from_utf8(version).ok()?, message))
}

/// Different cluster configurations give different contexts, so two clusters that share a secret by
/// mistake still cannot exchange frames.
pub(super) fn derive_cluster_context(
    secret: &[u8],
    self_id: NodeId,
    own_key: &VerifyingKey,
    peer_keys: &HashMap<NodeId, VerifyingKey>,
) -> [u8; 32] {
    let mut identities: Vec<(NodeId, [u8; 32])> = peer_keys
        .iter()
        .map(|(&id, key)| (id, key.to_bytes()))
        .collect();
    identities.push((self_id, own_key.to_bytes()));
    identities.sort_unstable_by_key(|(id, _)| *id);

    let mut hash = Sha256::new();
    hash.update(b"onetdns-raft-frame-v1");
    let secret_digest: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(secret).into());
    hash.update(secret_digest.as_slice());
    for (id, key) in identities {
        hash.update(id.to_be_bytes());
        hash.update(key);
    }
    hash.finalize().into()
}

/// `None` when the secret is too short.
pub(super) fn raft_cipher(secret: &[u8]) -> Option<XChaCha20Poly1305> {
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(secret).into());
    XChaCha20Poly1305::new_from_slice(key.as_slice()).ok()
}

#[cfg(test)]
mod tests;
