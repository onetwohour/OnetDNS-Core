//! Sealed frames: the keys, the layout, and the product version each one carries.
//!
//! On the wire a frame is its length, then a header (format number, sender, receiver, nonce), the
//! sealed body with its tag, and the sender's signature. The AAD and the signature cover the
//! cluster context before the frame, so both ends hold the frame behind the context.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::Arc;

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::Peer;
use crate::raft::NodeId;

const CONTEXT_LEN: usize = 32;

const LENGTH_LEN: usize = 4;

/// Holds the session ID and the sequence number.
pub(super) const NONCE_LEN: usize = 24;

const HEADER_LEN: usize = 1 + 8 + 8 + NONCE_LEN;

const TAG_LEN: usize = 16;

const SIGNATURE_LEN: usize = 64;

/// Where the sealed body starts behind the context and the header.
const BODY_AT: usize = CONTEXT_LEN + HEADER_LEN;

const MIN_FRAME: usize = HEADER_LEN + TAG_LEN + SIGNATURE_LEN;

/// Bump when the header or sealed body layout changes. Frames with another number are dropped
/// before authentication, so nodes on different numbers cannot even see each other's product
/// version.
const RAFT_FRAME_VERSION: u8 = 2;

/// Its length is one byte.
pub(super) const MAX_VERSION_LEN: usize = u8::MAX as usize;

/// Other nodes list this key in `cluster_raft_peers`; the management API shows it so operators need
/// no external tool.
pub fn node_public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// What this node seals and opens frames with. Not `Clone`: one copy of the key material serves
/// every thread.
pub(super) struct FrameKeys {
    id: NodeId,
    cipher: XChaCha20Poly1305,
    signing: SigningKey,
    peers: HashMap<NodeId, VerifyingKey>,
    /// Binds frames to this cluster so they cannot be replayed into another.
    context: [u8; CONTEXT_LEN],
    /// The longest message in a frame with the longest product version.
    max_frame: usize,
}

impl FrameKeys {
    /// Refuses a secret shorter than 32 bytes, since a weak one is as good as none, and two nodes
    /// with the same key.
    pub(super) fn new(
        id: NodeId,
        secret: &[u8],
        seed: &[u8; 32],
        peers: &HashMap<NodeId, Peer>,
        max_message: usize,
    ) -> Result<Self, String> {
        if secret.len() < 32 {
            return Err("The Raft secret must be at least 32 bytes".into());
        }
        if peers.contains_key(&id) {
            return Err("Raft peers cannot include this node's own ID".into());
        }
        let signing = SigningKey::from_bytes(seed);
        let own = signing.verifying_key();
        let mut distinct = HashSet::from([own.to_bytes()]);
        let mut verifying = HashMap::new();
        for (&peer, Peer { public_key, .. }) in peers {
            let key = VerifyingKey::from_bytes(public_key).map_err(|_| {
                format!("The public key of Raft peer {peer} is not a valid Ed25519 key")
            })?;
            if !distinct.insert(*public_key) {
                return Err(format!(
                    "The public key of Raft node {peer} is the same as another node's; use a different key on every node"
                ));
            }
            verifying.insert(peer, key);
        }
        let digest: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(secret).into());
        Ok(Self {
            context: cluster_context(&digest, id, &own, &verifying),
            cipher: XChaCha20Poly1305::new(Key::from_slice(digest.as_slice())),
            id,
            signing,
            peers: verifying,
            max_frame: MIN_FRAME + 1 + MAX_VERSION_LEN + max_message,
        })
    }

    /// Reads one frame into `buffer` and opens it. `None` when the connection failed or the frame
    /// is not one a peer sealed for this node.
    pub(super) fn read<'a>(
        &self,
        stream: &mut impl Read,
        buffer: &'a mut Vec<u8>,
    ) -> Option<Frame<'a>> {
        let mut length = [0u8; LENGTH_LEN];
        stream.read_exact(&mut length).ok()?;
        let length = u32::from_be_bytes(length) as usize;
        if !(MIN_FRAME..=self.max_frame).contains(&length) {
            return None;
        }
        buffer.clear();
        buffer.extend_from_slice(&self.context);
        buffer.resize(CONTEXT_LEN + length, 0);
        stream.read_exact(&mut buffer[CONTEXT_LEN..]).ok()?;
        self.open(buffer)
    }

    fn open<'a>(&self, buffer: &'a mut [u8]) -> Option<Frame<'a>> {
        let header = &buffer[CONTEXT_LEN..BODY_AT];
        let from = u64::from_be_bytes(header[1..9].try_into().ok()?);
        let to = u64::from_be_bytes(header[9..17].try_into().ok()?);
        let nonce: [u8; NONCE_LEN] = header[17..].try_into().ok()?;
        if header[0] != RAFT_FRAME_VERSION || to != self.id {
            return None;
        }
        let (signed, signature) = buffer.split_at_mut(buffer.len() - SIGNATURE_LEN);
        let signature = Signature::from_bytes((&*signature).try_into().ok()?);
        self.peers.get(&from)?.verify(signed, &signature).ok()?;
        let (sealed, tag) = signed.split_at_mut(signed.len() - TAG_LEN);
        let (aad, body) = sealed.split_at_mut(BODY_AT);
        self.cipher
            .decrypt_in_place_detached(XNonce::from_slice(&nonce), aad, body, Tag::from_slice(tag))
            .ok()?;
        let (version, message) = split_versioned(body)?;
        Some(Frame {
            from,
            nonce,
            version,
            message,
        })
    }
}

/// Different cluster configurations give different contexts, so two clusters that share a secret by
/// mistake still cannot exchange frames.
fn cluster_context(
    secret_digest: &[u8; 32],
    id: NodeId,
    own: &VerifyingKey,
    peers: &HashMap<NodeId, VerifyingKey>,
) -> [u8; CONTEXT_LEN] {
    let mut identities: Vec<(NodeId, &VerifyingKey)> =
        peers.iter().map(|(&id, key)| (id, key)).collect();
    identities.push((id, own));
    identities.sort_unstable_by_key(|(id, _)| *id);

    let mut hash = Sha256::new();
    hash.update(b"onetdns-raft-frame-v1");
    hash.update(secret_digest);
    for (id, key) in identities {
        hash.update(id.to_be_bytes());
        hash.update(key.as_bytes());
    }
    hash.finalize().into()
}

/// A frame that `from` signed and sealed for this node.
pub(super) struct Frame<'a> {
    pub(super) from: NodeId,
    pub(super) nonce: [u8; NONCE_LEN],
    /// The sender's product version.
    pub(super) version: &'a str,
    pub(super) message: &'a [u8],
}

/// Seals the frames this node sends to one peer.
pub(super) struct FrameSealer {
    keys: Arc<FrameKeys>,
    version: &'static str,
    /// Starts with a number that never rewinds across restarts, so frames from an earlier session
    /// cannot pass in a new one.
    session: [u8; 16],
    sequence: u64,
}

impl FrameSealer {
    pub(super) fn new(
        keys: Arc<FrameKeys>,
        version: &'static str,
        boot_session: u64,
    ) -> std::io::Result<Self> {
        let mut session = [0u8; 16];
        session[..8].copy_from_slice(&boot_session.to_be_bytes());
        onetdns_core::try_fill_random(&mut session[8..])?;
        Ok(Self {
            keys,
            version,
            session,
            sequence: 0,
        })
    }

    /// The product version travels inside the sealed body with a one-byte length: the receiver
    /// reads it only after decrypting, and in the header it would show the build version to anyone
    /// watching cluster traffic. The nonce is the session ID plus an increasing sequence number, so
    /// nonces never repeat within a session. `None` for a message too long to send, and once the
    /// sequence numbers run out.
    pub(super) fn seal(&mut self, to: NodeId, message: &[u8]) -> Option<Vec<u8>> {
        let sequence = self.sequence;
        self.sequence = sequence.checked_add(1)?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..16].copy_from_slice(&self.session);
        nonce[16..].copy_from_slice(&sequence.to_be_bytes());

        let body_len = 1 + self.version.len() + message.len();
        let frame_len = MIN_FRAME + body_len;
        if frame_len > self.keys.max_frame {
            return None;
        }
        let mut buffer = Vec::with_capacity(CONTEXT_LEN + frame_len);
        buffer.extend_from_slice(&self.keys.context);
        buffer.push(RAFT_FRAME_VERSION);
        buffer.extend_from_slice(&self.keys.id.to_be_bytes());
        buffer.extend_from_slice(&to.to_be_bytes());
        buffer.extend_from_slice(&nonce);
        buffer.push(u8::try_from(self.version.len()).ok()?);
        buffer.extend_from_slice(self.version.as_bytes());
        buffer.extend_from_slice(message);
        let (aad, body) = buffer.split_at_mut(BODY_AT);
        let tag = self
            .keys
            .cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), aad, body)
            .ok()?;
        buffer.extend_from_slice(&tag);
        let signature = self.keys.signing.sign(&buffer);
        buffer.extend_from_slice(&signature.to_bytes());
        // The context stays here; its last bytes make room for the length.
        let length = u32::try_from(frame_len).ok()?.to_be_bytes();
        buffer[CONTEXT_LEN - LENGTH_LEN..CONTEXT_LEN].copy_from_slice(&length);
        buffer.drain(..CONTEXT_LEN - LENGTH_LEN);
        Some(buffer)
    }
}

/// ASCII without spaces or control characters. Received versions go into logs and status responses
/// as they are. The sender checks the same rule, so it never starts with a version receivers would
/// refuse.
pub(super) fn product_version_valid(version: &[u8]) -> bool {
    (1..=MAX_VERSION_LEN).contains(&version.len()) && version.iter().all(u8::is_ascii_graphic)
}

fn split_versioned(body: &[u8]) -> Option<(&str, &[u8])> {
    let (&length, rest) = body.split_first()?;
    let (version, message) = rest.split_at_checked(usize::from(length))?;
    if !product_version_valid(version) {
        return None;
    }
    Some((std::str::from_utf8(version).ok()?, message))
}

#[cfg(test)]
mod tests;
