//! TLS 1.3 key schedule. One secret advances through the early, handshake, and application stages,
//! and each stage splits off keys per direction.
//!
//! Every derivation mixes in a label and the transcript hash, so the same key exchange gives
//! different keys when the handshake content differs.

use hmac::Mac;
use zeroize::Zeroizing;

use crate::handshake::HandshakeMsg;
use crate::msg::consts;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    pub const fn len(&self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
        }
    }

    pub fn digest(&self, data: &[u8]) -> Vec<u8> {
        use sha2::Digest as _;
        match self {
            Hash::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Hash::Sha384 => sha2::Sha384::digest(data).to_vec(),
        }
    }
}

pub fn suite_params(suite: u16) -> Option<(Hash, usize)> {
    match suite {
        consts::TLS_AES_128_GCM_SHA256 => Some((Hash::Sha256, 16)),
        consts::TLS_AES_256_GCM_SHA384 => Some((Hash::Sha384, 32)),
        consts::TLS_CHACHA20_POLY1305_SHA256 => Some((Hash::Sha256, 32)),
        _ => None,
    }
}

pub fn hkdf_extract(hash: Hash, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    match hash {
        Hash::Sha256 => hkdf::Hkdf::<sha2::Sha256>::extract(Some(salt), ikm)
            .0
            .to_vec(),
        Hash::Sha384 => hkdf::Hkdf::<sha2::Sha384>::extract(Some(salt), ikm)
            .0
            .to_vec(),
    }
}

pub fn hkdf_expand(hash: Hash, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut okm = vec![0u8; len];
    expand_into(hash, prk, &[info], &mut okm);
    okm
}

/// HKDF-Expand with the parts of `info` as one, filling `out`.
fn expand_into(hash: Hash, prk: &[u8], info: &[&[u8]], out: &mut [u8]) {
    match hash {
        Hash::Sha256 => hkdf::Hkdf::<sha2::Sha256>::from_prk(prk)
            .expect("PRK length")
            .expand_multi_info(info, out)
            .expect("OKM length"),
        Hash::Sha384 => hkdf::Hkdf::<sha2::Sha384>::from_prk(prk)
            .expect("PRK length")
            .expand_multi_info(info, out)
            .expect("OKM length"),
    }
}

/// A fixed prefix on the label makes keys for different uses come out of the same secret
/// differently.
pub fn hkdf_expand_label(
    hash: Hash,
    secret: &[u8],
    label: &str,
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut okm = vec![0u8; len];
    hkdf_expand_label_into(hash, secret, label, context, &mut okm);
    okm
}

/// [`hkdf_expand_label`] filling `out`.
pub fn hkdf_expand_label_into(
    hash: Hash,
    secret: &[u8],
    label: &str,
    context: &[u8],
    out: &mut [u8],
) {
    const PREFIX: &[u8] = b"tls13 ";
    let length = (out.len() as u16).to_be_bytes();
    let label_length = [(PREFIX.len() + label.len()) as u8];
    let context_length = [context.len() as u8];
    let info = [
        &length[..],
        &label_length,
        PREFIX,
        label.as_bytes(),
        &context_length,
        context,
    ];
    expand_into(hash, secret, &info, out);
}

pub fn derive_secret(hash: Hash, secret: &[u8], label: &str, transcript_hash: &[u8]) -> Vec<u8> {
    hkdf_expand_label(hash, secret, label, transcript_hash, hash.len())
}

pub fn traffic_keys(hash: Hash, secret: &[u8], key_len: usize) -> (Zeroizing<Vec<u8>>, [u8; 12]) {
    let key = hkdf_expand_label(hash, secret, "key", &[], key_len);
    let mut iv = [0; 12];
    hkdf_expand_label_into(hash, secret, "iv", &[], &mut iv);
    (Zeroizing::new(key), iv)
}

pub fn traffic_update(hash: Hash, secret: &[u8]) -> Vec<u8> {
    hkdf_expand_label(hash, secret, "traffic upd", &[], hash.len())
}

pub fn finished_key(hash: Hash, base_key: &[u8]) -> Vec<u8> {
    hkdf_expand_label(hash, base_key, "finished", &[], hash.len())
}

pub fn resumption_psk(hash: Hash, res_master: &[u8], nonce: &[u8]) -> Vec<u8> {
    hkdf_expand_label(hash, res_master, "resumption", nonce, hash.len())
}

/// Used for Finished comparisons; leaking timing would let the right value be guessed byte by byte.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

/// The last check against a forged handshake: if a man in the middle changed any message, this does
/// not match.
pub fn finished_verify_data(hash: Hash, finished_key: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    match hash {
        Hash::Sha256 => {
            let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(finished_key).expect("key");
            m.update(transcript_hash);
            m.finalize().into_bytes().to_vec()
        }
        Hash::Sha384 => {
            let mut m = hmac::Hmac::<sha2::Sha384>::new_from_slice(finished_key).expect("key");
            m.update(transcript_hash);
            m.finalize().into_bytes().to_vec()
        }
    }
}

/// The running hash of the handshake messages, so none of them is kept.
#[derive(Clone)]
pub struct Transcript(Running);

#[derive(Clone)]
enum Running {
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
}

impl Transcript {
    pub fn new(hash: Hash) -> Self {
        use sha2::Digest as _;
        Self(match hash {
            Hash::Sha256 => Running::Sha256(sha2::Sha256::new()),
            Hash::Sha384 => Running::Sha384(sha2::Sha384::new()),
        })
    }

    pub(crate) fn algorithm(&self) -> Hash {
        match &self.0 {
            Running::Sha256(_) => Hash::Sha256,
            Running::Sha384(_) => Hash::Sha384,
        }
    }

    /// Wire bytes as is.
    pub fn update(&mut self, msg_wire: &[u8]) {
        use sha2::Digest as _;
        match &mut self.0 {
            Running::Sha256(running) => running.update(msg_wire),
            Running::Sha384(running) => running.update(msg_wire),
        }
    }

    pub(crate) fn add(&mut self, message: &HandshakeMsg) {
        self.update(&message.header());
        self.update(&message.body);
    }

    pub fn hash(&self) -> Vec<u8> {
        use sha2::Digest as _;
        match &self.0 {
            Running::Sha256(running) => running.clone().finalize().to_vec(),
            Running::Sha384(running) => running.clone().finalize().to_vec(),
        }
    }

    /// Required when the server sends HelloRetryRequest; keeping the original would split the two
    /// sides' transcripts.
    pub fn replace_with_message_hash(&mut self) {
        let first_hello = self.hash();
        *self = Self::new(self.algorithm());
        self.update(&[254, 0, 0, first_hello.len() as u8]);
        self.update(&first_hello);
    }
}

pub struct KeySchedule {
    hash: Hash,
    secret: Vec<u8>,
}

impl Drop for KeySchedule {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

impl KeySchedule {
    /// Without a PSK.
    pub fn new(hash: Hash) -> Self {
        let zeros = vec![0u8; hash.len()];
        let early = hkdf_extract(hash, &zeros, &zeros);
        Self {
            hash,
            secret: early,
        }
    }

    pub(crate) fn retained_payload_bytes(&self) -> usize {
        self.secret.capacity()
    }

    /// With a PSK, for resumption.
    pub fn new_with_psk(hash: Hash, psk: &[u8]) -> Self {
        let zeros = vec![0u8; hash.len()];
        let early = hkdf_extract(hash, &zeros, psk);
        Self {
            hash,
            secret: early,
        }
    }

    /// Binds the resumption offer to the transcript; the intermediate secret is zeroed before
    /// returning.
    pub fn psk_binder(&self, truncated_ch_hash: &[u8]) -> Vec<u8> {
        let binder_key = Zeroizing::new(derive_secret(
            self.hash,
            &self.secret,
            "res binder",
            &self.empty_hash(),
        ));
        let finished = Zeroizing::new(finished_key(self.hash, &binder_key));
        finished_verify_data(self.hash, &finished, truncated_ch_hash)
    }

    pub fn client_early_traffic_secret(&self, ch_transcript_hash: &[u8]) -> Vec<u8> {
        derive_secret(self.hash, &self.secret, "c e traffic", ch_transcript_hash)
    }

    pub fn resumption_master_secret(&self, transcript_hash: &[u8]) -> Vec<u8> {
        derive_secret(self.hash, &self.secret, "res master", transcript_hash)
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }

    pub fn current_secret(&self) -> &[u8] {
        &self.secret
    }

    pub fn enter_handshake(&mut self, ecdhe: &[u8]) {
        use zeroize::Zeroize;
        let mut derived = derive_secret(self.hash, &self.secret, "derived", &self.empty_hash());
        let next = hkdf_extract(self.hash, &derived, ecdhe);
        derived.zeroize();
        self.secret.zeroize();
        self.secret = next;
    }

    pub fn enter_master(&mut self) {
        use zeroize::Zeroize;
        let mut derived = derive_secret(self.hash, &self.secret, "derived", &self.empty_hash());
        let zeros = vec![0u8; self.hash.len()];
        let next = hkdf_extract(self.hash, &derived, &zeros);
        derived.zeroize();
        self.secret.zeroize();
        self.secret = next;
    }

    pub fn client_handshake_traffic_secret(&self, transcript_hash: &[u8]) -> Vec<u8> {
        derive_secret(self.hash, &self.secret, "c hs traffic", transcript_hash)
    }
    pub fn server_handshake_traffic_secret(&self, transcript_hash: &[u8]) -> Vec<u8> {
        derive_secret(self.hash, &self.secret, "s hs traffic", transcript_hash)
    }
    pub fn client_application_traffic_secret(&self, transcript_hash: &[u8]) -> Vec<u8> {
        derive_secret(self.hash, &self.secret, "c ap traffic", transcript_hash)
    }
    pub fn server_application_traffic_secret(&self, transcript_hash: &[u8]) -> Vec<u8> {
        derive_secret(self.hash, &self.secret, "s ap traffic", transcript_hash)
    }

    /// Used in derivations between stages.
    fn empty_hash(&self) -> Vec<u8> {
        self.hash.digest(&[])
    }
}

#[cfg(test)]
#[path = "../tests/unit/keyschedule.rs"]
mod tests;
