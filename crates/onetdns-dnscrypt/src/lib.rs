//! DNSCrypt v2: certificates and query encryption. A client fetches the signed certificate over TXT
//! to learn the resolver key, then seals queries with XChaCha20-Poly1305 under an X25519 shared
//! key. The signing key is the long-term trust anchor, and the resolver key is derived from it.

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

/// The only es-version this implementation supports.
pub const ES_VERSION_XCHACHA: u16 = 0x0002;

pub const RESOLVER_MAGIC: [u8; 8] = [0x72, 0x36, 0x66, 0x6e, 0x76, 0x57, 0x6a, 0x38];

/// Taken from the start of the resolver public key.
pub const CLIENT_MAGIC_LEN: usize = 8;

/// The client's half of the 24-byte nonce.
pub const CLIENT_NONCE_LEN: usize = 12;

pub const PUBKEY_LEN: usize = 32;

/// Clients whose shared key is kept: as many as fit the DNSCrypt keys' share of memory. A client
/// seals every query to the same key pair, and the key exchange costs far more than decrypting the
/// query.
fn shared_key_capacity() -> usize {
    onetdns_core::memory::Holder::DnscryptKeys.bytes()
        / BoundedMap::<[u8; 32], Zeroizing<[u8; 32]>>::ENTRY_BYTES
}

/// The keys never change. Clones share the certificate, which reissuing replaces, and the shared
/// keys of recent clients.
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

/// Signs the resolver public key, client magic, serial and validity window, so only the holder of
/// the signing key can substitute a resolver key.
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

    /// Restores a provider from a stored signing seed, so clients keep trusting it across restarts.
    /// The resolver key is derived from the seed: some clients keep using the certificate they
    /// fetched and never fetch it again when queries go unanswered.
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

    /// This provider answering with the resolver key `resolver_secret`, under a new certificate.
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

    /// The long-term private key: whoever holds it can forge a certificate for any resolver key.
    /// Use it only to persist the provider across restarts.
    pub fn signing_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// Clients seal their queries to the resolver key in the certificate they hold, so a process
    /// taking over this provider's addresses must answer with this one.
    pub fn resolver_secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.resolver_sk.to_bytes())
    }

    /// Re-signs with a new validity window; the keys stay the same.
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

    /// Clients must know this key in advance to verify the certificate.
    pub fn provider_public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// X25519 followed by HChaCha20, which is how DNSCrypt es-version 2 defines the key exchange
    /// (libsodium's crypto_box_beforenm). Without that step no standard client derives the same
    /// key.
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

    /// Compares the query name with the provider name as raw octets: converting to a string would
    /// map distinct non-UTF-8 names to the same text. Returns `None` for anything but this server's
    /// certificate query, which then takes the normal DNS path.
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

/// Does not follow compression pointers: the first name in the question section cannot be
/// compressed.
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

/// The client fills only the first 12 nonce bytes and the rest are zero; in the query direction the
/// client nonce alone is unique. Returns `None` on an authentication or padding failure, without
/// telling which.
pub fn decrypt_query(
    key: &[u8; 32],
    client_nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    let mut nonce = [0u8; 24];
    nonce[..12].copy_from_slice(client_nonce);
    let pt = secretbox_open(key, &nonce, ciphertext)?;
    unpad_checked(&pt)
}

fn box_beforenm(raw_shared: &[u8; 32]) -> [u8; 32] {
    let zero = chacha20::cipher::generic_array::GenericArray::from([0u8; 16]);
    chacha20::hchacha::<chacha20::cipher::consts::U10>(
        chacha20::cipher::generic_array::GenericArray::from_slice(raw_shared),
        &zero,
    )
    .into()
}

/// Poly1305 key and keystream of crypto_secretbox_xchacha20poly1305. The first 16 nonce bytes
/// derive the subkey and the last 8 are the ChaCha20 nonce. The first 32 bytes of block 0 are the
/// Poly1305 key, the first 32 message bytes use the rest of block 0, and the remainder starts at
/// block 1. Unlike the AEAD construction there is no length block and no AAD.
///
/// Starting the message at block 1 still round-trips between our own seal and open but fails
/// against libsodium and dnscrypt-proxy, so the tests check known answers from an external
/// implementation.
struct SecretboxStream {
    head: Zeroizing<[u8; 32]>,
    cipher: ChaCha20Legacy,
}

impl SecretboxStream {
    /// Sealing and opening are the same XOR.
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

/// The 16-byte MAC comes before the ciphertext.
fn secretbox_seal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    let (mac, stream) = secretbox_parts(key, nonce);
    let mut body = plaintext.to_vec();
    stream.apply(&mut body);
    let tag = mac.compute_unpadded(&body);
    let mut out = Vec::with_capacity(16 + body.len());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&body);
    out
}

fn secretbox_open(key: &[u8; 32], nonce: &[u8; 24], boxed: &[u8]) -> Option<Vec<u8>> {
    if boxed.len() < 16 {
        return None;
    }
    let (tag, body) = boxed.split_at(16);
    let (mac, stream) = secretbox_parts(key, nonce);
    if !ct_eq(&mac.compute_unpadded(body), tag) {
        return None;
    }
    let mut out = body.to_vec();
    stream.apply(&mut out);
    Some(out)
}

/// Constant time: an early exit would let an attacker guess the MAC byte by byte.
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

/// The server fills the last 12 nonce bytes at random, so several responses to one query nonce
/// never reuse a nonce. Returns the full nonce, which the response carries, and the ciphertext.
pub fn encrypt_response(
    key: &[u8; 32],
    client_nonce: &[u8; 12],
    dns_response: &[u8],
) -> ([u8; 24], Vec<u8>) {
    let mut server_nonce = [0u8; 12];
    onetdns_core::fill_random(&mut server_nonce);
    let mut nonce = [0u8; 24];
    nonce[..12].copy_from_slice(client_nonce);
    nonce[12..].copy_from_slice(&server_nonce);

    let padded = pad(dns_response, 64);
    (nonce, secretbox_seal(key, &nonce, &padded))
}

/// ISO/IEC 7816-4 padding: 0x80, then zeros up to a multiple of `block`.
pub fn pad(msg: &[u8], block: usize) -> Vec<u8> {
    let block = block.max(1);
    let mut v = msg.to_vec();
    v.push(0x80);
    while v.len() % block != 0 {
        v.push(0x00);
    }
    v
}

pub fn unpad(padded: &[u8]) -> Vec<u8> {
    unpad_checked(padded).unwrap_or_default()
}

/// Returns `None` when no 0x80 precedes the zeros or everything is zero; accepting bad padding
/// would let a tampered plaintext length through.
fn unpad_checked(padded: &[u8]) -> Option<Vec<u8>> {
    let mut i = padded.len();
    while i > 0 && padded[i - 1] == 0x00 {
        i -= 1;
    }
    if i == 0 || padded[i - 1] != 0x80 {
        return None;
    }
    Some(padded[..i - 1].to_vec())
}

fn unix_now() -> u32 {
    onetdns_core::unix_now() as u32
}

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
