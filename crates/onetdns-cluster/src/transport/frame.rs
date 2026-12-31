//! The AAD and the signatures cover the cluster context, which is not sent.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::Arc;

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey, SIGNATURE_LENGTH};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::Peer;
use crate::raft::NodeId;

const CONTEXT_LEN: usize = 32;

const LENGTH_LEN: usize = 4;

pub(super) const NONCE_LEN: usize = 24;

const HEADER_LEN: usize = 1 + 8 + 8 + NONCE_LEN + 1;

const TAG_LEN: usize = 16;

/// Picks a signature to check; a node's two keys must not share one.
const KEY_ID_LEN: usize = 8;

const SIGNED_LEN: usize = KEY_ID_LEN + SIGNATURE_LENGTH;

const MAX_SIGNATURES: usize = 2;

const BODY_AT: usize = CONTEXT_LEN + HEADER_LEN;

const MIN_FRAME: usize = HEADER_LEN + TAG_LEN + SIGNED_LEN;

/// Other numbers are dropped unread, so nodes on different ones cannot see each other.
const RAFT_FRAME_VERSION: u8 = 3;

type KeyId = [u8; KEY_ID_LEN];

fn key_id(key: &VerifyingKey) -> KeyId {
    let mut id = [0; KEY_ID_LEN];
    id.copy_from_slice(&Sha256::digest(key.as_bytes())[..KEY_ID_LEN]);
    id
}

pub(super) const MAX_VERSION_LEN: usize = u8::MAX as usize;

pub fn node_public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

pub(super) struct FrameKeys {
    id: NodeId,
    cipher: XChaCha20Poly1305,
    signing: Box<[(KeyId, SigningKey)]>,
    peers: HashMap<NodeId, (KeyId, VerifyingKey)>,
    context: [u8; CONTEXT_LEN],
    max_frame: usize,
}

impl FrameKeys {
    pub(super) fn new(
        id: NodeId,
        secret: &[u8],
        seed: &[u8; 32],
        next_seed: Option<&[u8; 32]>,
        peers: &HashMap<NodeId, Peer>,
        max_message: usize,
    ) -> Result<Self, String> {
        if secret.len() < 32 {
            return Err("The Raft secret must be at least 32 bytes".into());
        }
        if peers.contains_key(&id) {
            return Err("Raft peers cannot include this node's own ID".into());
        }
        let mut distinct = HashSet::new();
        let mut signing = Vec::new();
        for seed in std::iter::once(seed).chain(next_seed) {
            let key = SigningKey::from_bytes(seed);
            if !distinct.insert(key.verifying_key().to_bytes()) {
                return Err("This node's next Raft key is the same as its current one".into());
            }
            signing.push((key_id(&key.verifying_key()), key));
        }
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
            verifying.insert(peer, (key_id(&key), key));
        }
        let digest: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(secret).into());
        Ok(Self {
            context: cluster_context(&digest, peers.keys().copied().chain([id])),
            cipher: XChaCha20Poly1305::new(Key::from_slice(digest.as_slice())),
            id,
            signing: signing.into(),
            peers: verifying,
            max_frame: HEADER_LEN
                + 1
                + MAX_VERSION_LEN
                + max_message
                + TAG_LEN
                + MAX_SIGNATURES * SIGNED_LEN,
        })
    }

    pub(super) fn read<'a>(
        &self,
        stream: &mut impl Read,
        buffer: &'a mut Vec<u8>,
    ) -> Result<Frame<'a>, Unopened> {
        let mut length = [0u8; LENGTH_LEN];
        stream
            .read_exact(&mut length)
            .map_err(|_| Unopened::Invalid)?;
        let length = u32::from_be_bytes(length) as usize;
        if !(MIN_FRAME..=self.max_frame).contains(&length) {
            return Err(Unopened::Invalid);
        }
        buffer.clear();
        buffer.extend_from_slice(&self.context);
        buffer.resize(CONTEXT_LEN + length, 0);
        stream
            .read_exact(&mut buffer[CONTEXT_LEN..])
            .map_err(|_| Unopened::Invalid)?;
        self.open(buffer)
    }

    fn open<'a>(&self, buffer: &'a mut [u8]) -> Result<Frame<'a>, Unopened> {
        use Unopened::Invalid;
        let header = Header::parse(&buffer[CONTEXT_LEN..BODY_AT]).ok_or(Invalid)?;
        if header.version != RAFT_FRAME_VERSION
            || header.to != self.id
            || !(1..=MAX_SIGNATURES).contains(&header.signatures)
        {
            return Err(Invalid);
        }
        let (key_id, key) = self.peers.get(&header.from).ok_or(Invalid)?;
        let signed_len = buffer
            .len()
            .checked_sub(header.signatures * SIGNED_LEN)
            .filter(|&length| length >= BODY_AT + TAG_LEN)
            .ok_or(Invalid)?;
        let (signed, signatures) = buffer.split_at_mut(signed_len);
        let signature = signatures
            .chunks_exact(SIGNED_LEN)
            .find_map(|entry| entry.strip_prefix(key_id.as_slice()))
            .ok_or(Unopened::UnlistedKey(header.from))?;
        let signature = Signature::from_slice(signature).map_err(|_| Invalid)?;
        key.verify(signed, &signature).map_err(|_| Invalid)?;
        let (sealed, tag) = signed.split_at_mut(signed.len() - TAG_LEN);
        let (aad, body) = sealed.split_at_mut(BODY_AT);
        self.cipher
            .decrypt_in_place_detached(
                XNonce::from_slice(&header.nonce),
                aad,
                body,
                Tag::from_slice(tag),
            )
            .map_err(|_| Invalid)?;
        let (version, message) = split_versioned(body).ok_or(Invalid)?;
        Ok(Frame {
            from: header.from,
            nonce: header.nonce,
            version,
            message,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Unopened {
    Invalid,
    UnlistedKey(NodeId),
}

struct Header {
    version: u8,
    from: NodeId,
    to: NodeId,
    nonce: [u8; NONCE_LEN],
    signatures: usize,
}

impl Header {
    fn parse(header: &[u8]) -> Option<Self> {
        let (&version, rest) = header.split_first()?;
        let (from, rest) = rest.split_first_chunk()?;
        let (to, rest) = rest.split_first_chunk()?;
        let (nonce, rest) = rest.split_first_chunk()?;
        let [signatures] = rest else {
            return None;
        };
        Some(Self {
            version,
            from: u64::from_be_bytes(*from),
            to: u64::from_be_bytes(*to),
            nonce: *nonce,
            signatures: usize::from(*signatures),
        })
    }
}

/// Keys stay out, or a node changing its key would cut off those yet to list it.
fn cluster_context(
    secret_digest: &[u8; 32],
    members: impl Iterator<Item = NodeId>,
) -> [u8; CONTEXT_LEN] {
    let mut members: Vec<NodeId> = members.collect();
    members.sort_unstable();

    let mut hash = Sha256::new();
    hash.update(b"onetdns-raft-frame-v1");
    hash.update(secret_digest);
    for id in members {
        hash.update(id.to_be_bytes());
    }
    hash.finalize().into()
}

pub(super) struct Frame<'a> {
    pub(super) from: NodeId,
    pub(super) nonce: [u8; NONCE_LEN],
    pub(super) version: &'a str,
    pub(super) message: &'a [u8],
}

pub(super) struct FrameSealer {
    keys: Arc<FrameKeys>,
    version: &'static str,
    /// Never goes back across restarts, so frames of an earlier session do not pass.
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

    /// The version is sealed: a header would show the build to anyone watching.
    pub(super) fn seal(&mut self, to: NodeId, message: &[u8]) -> Option<Vec<u8>> {
        let sequence = self.sequence;
        self.sequence = sequence.checked_add(1)?;
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..16].copy_from_slice(&self.session);
        nonce[16..].copy_from_slice(&sequence.to_be_bytes());

        let signing = &self.keys.signing;
        let body_len = 1 + self.version.len() + message.len();
        let frame_len = HEADER_LEN + body_len + TAG_LEN + signing.len() * SIGNED_LEN;
        if frame_len > self.keys.max_frame {
            return None;
        }
        let mut buffer = Vec::with_capacity(CONTEXT_LEN + frame_len);
        buffer.extend_from_slice(&self.keys.context);
        buffer.push(RAFT_FRAME_VERSION);
        buffer.extend_from_slice(&self.keys.id.to_be_bytes());
        buffer.extend_from_slice(&to.to_be_bytes());
        buffer.extend_from_slice(&nonce);
        buffer.push(u8::try_from(signing.len()).ok()?);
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
        let signed_len = buffer.len();
        for (key_id, key) in signing {
            let signature = key.sign(&buffer[..signed_len]);
            buffer.extend_from_slice(key_id);
            buffer.extend_from_slice(&signature.to_bytes());
        }
        // The context stays here; its last bytes make room for the length.
        let length = u32::try_from(frame_len).ok()?.to_be_bytes();
        buffer[CONTEXT_LEN - LENGTH_LEN..CONTEXT_LEN].copy_from_slice(&length);
        buffer.drain(..CONTEXT_LEN - LENGTH_LEN);
        Some(buffer)
    }
}

/// Received versions go into logs and status responses as they are.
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
#[path = "../../tests/unit/transport/frame.rs"]
mod tests;
