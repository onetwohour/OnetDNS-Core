pub mod client;
pub mod relay;
pub mod server;
#[cfg(test)]
#[path = "../tests/unit/testing.rs"]
mod testing;

use std::sync::{Arc, Mutex};

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20Legacy;
use ed25519_dalek::{Signer, SigningKey};
use onetdns_core::{BoundedMap, Sharded};
use poly1305::universal_hash::KeyInit as _;
use poly1305::Poly1305;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const CERT_MAGIC: [u8; 4] = *b"DNSC";

pub const ES_VERSION_XCHACHA: u16 = 0x0002;

pub const RESOLVER_MAGIC: [u8; 8] = [0x72, 0x36, 0x66, 0x6e, 0x76, 0x57, 0x6a, 0x38];

/// Taken from the start of the resolver public key.
pub const CLIENT_MAGIC_LEN: usize = 8;

pub const CLIENT_NONCE_LEN: usize = 12;

pub const PUBKEY_LEN: usize = 32;

/// The key exchange costs far more than decrypting the query.
fn shared_key_capacity() -> usize {
    onetdns_core::memory::Holder::DnscryptKeys.bytes()
        / BoundedMap::<[u8; 32], Zeroizing<[u8; 32]>>::ENTRY_BYTES
}

#[derive(Clone)]
pub struct Provider {
    signing: SigningKey,

    resolver_sk: StaticSecret,

    pub resolver_pk: [u8; 32],

    pub client_magic: [u8; CLIENT_MAGIC_LEN],

    cert: Arc<Mutex<Vec<u8>>>,
    pub provider_name: String,

    shared_keys: Arc<Sharded<BoundedMap<[u8; 32], Zeroizing<[u8; 32]>>>>,
}

fn build_cert(
    signing: &SigningKey,
    resolver_pk: &[u8; 32],
    client_magic: &[u8; CLIENT_MAGIC_LEN],
    valid_secs: u32,
) -> Vec<u8> {
    let now = unix_now();

    let serial: u32 = now;
    let ts_start = now;
    let ts_end = now.saturating_add(valid_secs);

    let mut signed = Vec::with_capacity(52);
    signed.extend_from_slice(resolver_pk);
    signed.extend_from_slice(client_magic);
    signed.extend_from_slice(&serial.to_be_bytes());
    signed.extend_from_slice(&ts_start.to_be_bytes());
    signed.extend_from_slice(&ts_end.to_be_bytes());
    let sig = signing.sign(&signed).to_bytes();

    let mut cert = Vec::with_capacity(124);
    cert.extend_from_slice(&CERT_MAGIC);
    cert.extend_from_slice(&ES_VERSION_XCHACHA.to_be_bytes());
    cert.extend_from_slice(&0u16.to_be_bytes());
    cert.extend_from_slice(&sig);
    cert.extend_from_slice(&signed);
    cert
}

impl Provider {
    pub fn generate(provider_name: &str, valid_secs: u32) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        onetdns_core::fill_random(&mut *seed);
        Self::with_signing_seed(&seed, provider_name, valid_secs)
    }

    /// Some clients never fetch a certificate again, so the resolver key comes from the seed.
    pub fn with_signing_seed(seed: &[u8; 32], provider_name: &str, valid_secs: u32) -> Self {
        let mut rsk = Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<sha2::Sha256>::new(None, seed)
            .expand(b"onetdns dnscrypt resolver key", &mut *rsk)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        Self::from_keys(
            SigningKey::from_bytes(seed),
            StaticSecret::from(*rsk),
            provider_name,
            valid_secs,
        )
    }

    pub fn with_resolver_secret(&self, resolver_secret: &[u8; 32], valid_secs: u32) -> Self {
        Self::from_keys(
            self.signing.clone(),
            StaticSecret::from(*resolver_secret),
            &self.provider_name,
            valid_secs,
        )
    }

    fn from_keys(
        signing: SigningKey,
        resolver_sk: StaticSecret,
        provider_name: &str,
        valid_secs: u32,
    ) -> Self {
        let resolver_pk = PublicKey::from(&resolver_sk).to_bytes();

        let mut client_magic = [0u8; CLIENT_MAGIC_LEN];
        client_magic.copy_from_slice(&resolver_pk[..CLIENT_MAGIC_LEN]);

        let cert = build_cert(&signing, &resolver_pk, &client_magic, valid_secs);

        Self {
            signing,
            resolver_sk,
            resolver_pk,
            client_magic,
            cert: Arc::new(Mutex::new(cert)),
            provider_name: provider_name.to_string(),
            shared_keys: Arc::new(Sharded::maps(shared_key_capacity())),
        }
    }

    pub fn signing_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    pub fn resolver_secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.resolver_sk.to_bytes())
    }

    pub fn reissue_cert(&self, valid_secs: u32) {
        let fresh = build_cert(
            &self.signing,
            &self.resolver_pk,
            &self.client_magic,
            valid_secs,
        );
        *self.cert.lock().unwrap_or_else(|p| p.into_inner()) = fresh;
    }

    pub fn cert_bytes(&self) -> Vec<u8> {
        self.cert.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn provider_public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// X25519, then HChaCha20: libsodium's crypto_box_beforenm.
    pub fn shared_key(&self, client_pk: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        let hash = self.shared_keys.hash(client_pk);
        let cached = self
            .shared_keys
            .lock_hashed(hash)
            .get_hashed(hash, client_pk)
            .cloned();
        if let Some(key) = cached {
            return key;
        }
        let raw = Zeroizing::new(
            self.resolver_sk
                .diffie_hellman(&PublicKey::from(*client_pk))
                .to_bytes(),
        );
        let key = Zeroizing::new(box_beforenm(&raw));
        self.shared_keys
            .lock_hashed(hash)
            .put(*client_pk, key.clone());
        key
    }

    pub fn cert_txt_response(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < 12 {
            return None;
        }
        if u16::from_be_bytes([packet[4], packet[5]]) < 1 {
            return None;
        }
        let (name, after_name) = read_qname(packet, 12)?;
        if after_name + 4 > packet.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        if qtype != 16 {
            return None;
        }
        if name != configured_qname_key(&self.provider_name)? {
            return None;
        }

        let cert = self.cert_bytes();
        let question_end = after_name + 4;
        let mut resp = Vec::with_capacity(question_end + 16 + cert.len());
        resp.extend_from_slice(&packet[0..2]);
        resp.extend_from_slice(&[0x81, 0x80]);
        resp.extend_from_slice(&[0x00, 0x01]);
        resp.extend_from_slice(&[0x00, 0x01]);
        resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        resp.extend_from_slice(&packet[12..question_end]);
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&[0x00, 0x10]);
        resp.extend_from_slice(&[0x00, 0x01]);
        resp.extend_from_slice(&[0x00, 0x00, 0x0E, 0x10]);
        let rdlen = (cert.len() + 1) as u16;
        resp.extend_from_slice(&rdlen.to_be_bytes());
        resp.push(cert.len() as u8);
        resp.extend_from_slice(&cert);
        Some(resp)
    }
}

fn read_qname(buf: &[u8], mut i: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    loop {
        let len = *buf.get(i)? as usize;
        if len == 0 {
            i += 1;
            name.push(0);
            break;
        }
        if len > 63 || name.len().checked_add(len + 1)? >= 255 {
            return None;
        }
        i += 1;
        let label = buf.get(i..i + len)?;
        name.push(len as u8);
        name.extend(label.iter().map(u8::to_ascii_lowercase));
        i += len;
    }
    Some((name, i))
}

fn configured_qname_key(name: &str) -> Option<Vec<u8>> {
    let name = name.trim_end_matches('.');
    if name.is_empty() {
        return Some(vec![0]);
    }
    let mut key = Vec::new();
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || key.len().checked_add(label.len() + 1)? >= 255 {
            return None;
        }
        key.push(label.len() as u8);
        key.extend(label.as_bytes().iter().map(u8::to_ascii_lowercase));
    }
    key.push(0);
    Some(key)
}

/// The client fills the first 12 nonce bytes; the rest are zero.
pub fn decrypt_query<'a>(
    key: &[u8; 32],
    client_nonce: &[u8; 12],
    ciphertext: &'a mut [u8],
) -> Option<&'a mut [u8]> {
    let mut nonce = [0u8; 24];
    nonce[..12].copy_from_slice(client_nonce);
    let padded = secretbox_open(key, &nonce, ciphertext)?;
    let len = unpadded_len(padded)?;
    Some(&mut padded[..len])
}

fn box_beforenm(raw_shared: &[u8; 32]) -> [u8; 32] {
    let zero = chacha20::cipher::generic_array::GenericArray::from([0u8; 16]);
    chacha20::hchacha::<chacha20::cipher::consts::U10>(
        chacha20::cipher::generic_array::GenericArray::from_slice(raw_shared),
        &zero,
    )
    .into()
}

/// crypto_secretbox: block 0 starts with the Poly1305 key, and the message uses its rest.
struct SecretboxStream {
    head: Zeroizing<[u8; 32]>,
    cipher: ChaCha20Legacy,
}

impl SecretboxStream {
    fn apply(mut self, data: &mut [u8]) {
        let split = data.len().min(self.head.len());
        let (front, rest) = data.split_at_mut(split);
        for (byte, key) in front.iter_mut().zip(self.head.iter()) {
            *byte ^= key;
        }
        self.cipher.apply_keystream(rest);
    }
}

fn secretbox_parts(key: &[u8; 32], nonce: &[u8; 24]) -> (Poly1305, SecretboxStream) {
    let subkey = chacha20::hchacha::<chacha20::cipher::consts::U10>(
        chacha20::cipher::generic_array::GenericArray::from_slice(key),
        chacha20::cipher::generic_array::GenericArray::from_slice(&nonce[..16]),
    );
    let mut cipher = ChaCha20Legacy::new(&subkey, nonce[16..].into());
    let mut block0 = [0u8; 64];
    cipher.apply_keystream(&mut block0);
    let mac = Poly1305::new(poly1305::Key::from_slice(&block0[..32]));
    let mut head = Zeroizing::new([0u8; 32]);
    head.copy_from_slice(&block0[32..]);
    block0.zeroize();
    (mac, SecretboxStream { head, cipher })
}

fn seal_in_place(key: &[u8; 32], nonce: &[u8; 24], boxed: &mut [u8]) {
    let (tag, body) = boxed.split_at_mut(16);
    let (mac, stream) = secretbox_parts(key, nonce);
    stream.apply(body);
    tag.copy_from_slice(&mac.compute_unpadded(body));
}

fn secretbox_open<'a>(
    key: &[u8; 32],
    nonce: &[u8; 24],
    boxed: &'a mut [u8],
) -> Option<&'a mut [u8]> {
    if boxed.len() < 16 {
        return None;
    }
    let (tag, body) = boxed.split_at_mut(16);
    let (mac, stream) = secretbox_parts(key, nonce);
    if !ct_eq(&mac.compute_unpadded(body), tag) {
        return None;
    }
    stream.apply(body);
    Some(body)
}

/// Constant time: an early exit would give the MAC away byte by byte.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn encrypt_response(
    key: &[u8; 32],
    client_nonce: &[u8; 12],
    dns_response: &[u8],
    out: &mut Vec<u8>,
) {
    let mut nonce = [0u8; 24];
    nonce[..12].copy_from_slice(client_nonce);
    onetdns_core::fill_random(&mut nonce[12..]);

    let padded = padded_len(dns_response.len());
    out.reserve(nonce.len() + 16 + padded);
    out.extend_from_slice(&nonce);
    let boxed = out.len();
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(dns_response);
    out.push(0x80);
    out.resize(boxed + 16 + padded, 0);
    seal_in_place(key, &nonce, &mut out[boxed..]);
}

const PAD_BLOCK: usize = 64;

/// ISO/IEC 7816-4: 0x80, then zeros.
fn padded_len(message: usize) -> usize {
    (message + 1).next_multiple_of(PAD_BLOCK)
}

fn unpadded_len(padded: &[u8]) -> Option<usize> {
    let end = padded.iter().rposition(|byte| *byte != 0)?;
    (padded[end] == 0x80).then_some(end)
}

fn unix_now() -> u32 {
    onetdns_core::unix_now() as u32
}

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
