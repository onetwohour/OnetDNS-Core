//! TLS 1.2 support. Key derivation, record protection, and handshake messages all differ from TLS
//! 1.3; it stays for peers that still use it.
//!
//! Suites without forward secrecy are left out entirely, so they cannot be negotiated.

use hmac::Mac;
use zeroize::Zeroizing;

use crate::aead::{Aead, AeadKey, TAG_LEN};
use crate::keyschedule::Hash;
use crate::msg::consts::{SECP256R1, X25519};
use crate::record::{self, ContentType, TlsRecord, LEGACY_VERSION, MAX_FRAGMENT};
use crate::wire::{Reader, Writer};
use crate::TlsError;

pub mod suites {
    pub const ECDHE_ECDSA_AES128_GCM_SHA256: u16 = 0xC02B;
    pub const ECDHE_ECDSA_AES256_GCM_SHA384: u16 = 0xC02C;
    pub const ECDHE_RSA_AES128_GCM_SHA256: u16 = 0xC02F;
    pub const ECDHE_RSA_AES256_GCM_SHA384: u16 = 0xC030;
    pub const ECDHE_ECDSA_CHACHA20_SHA256: u16 = 0xCCA9;
    pub const ECDHE_RSA_CHACHA20_SHA256: u16 = 0xCCA8;
}

/// Only the uncompressed format is used.
pub const EXT_EC_POINT_FORMATS: u16 = 11;
pub const EC_POINT_FORMAT_UNCOMPRESSED: u8 = 0;
/// Binds the transcript into key derivation, which stops session confusion attacks.
pub const EXT_EXTENDED_MASTER_SECRET: u16 = 23;
/// Sent empty; this side never renegotiates.
pub const EXT_RENEGOTIATION_INFO: u16 = 0xff01;
/// RFC 5746 treats it as an empty renegotiation_info extension.
pub const TLS_EMPTY_RENEGOTIATION_INFO_SCSV: u16 = 0x00ff;
pub const CERT_TYPE_RSA_SIGN: u8 = 1;
pub const CERT_TYPE_ECDSA_SIGN: u8 = 64;

const VERIFY_DATA_LEN: usize = 12;

/// The key a TLS 1.2 signature is made with, which both a suite and a client certificate type name.
/// RFC 8422 counts EdDSA keys as ECDSA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Ecdsa,
    Rsa,
}

impl KeyType {
    /// `None` for a scheme TLS 1.2 does not define, such as ML-DSA.
    pub fn of(scheme: u16) -> Option<Self> {
        use crate::msg::consts::*;
        match scheme {
            ED25519 | ECDSA_SECP256R1_SHA256 | ECDSA_SECP384R1_SHA384 => Some(Self::Ecdsa),
            RSA_PKCS1_SHA256 | RSA_PKCS1_SHA384 | RSA_PKCS1_SHA512 | RSA_PSS_RSAE_SHA256
            | RSA_PSS_RSAE_SHA384 | RSA_PSS_RSAE_SHA512 => Some(Self::Rsa),
            _ => None,
        }
    }

    fn certificate_type(self) -> u8 {
        match self {
            Self::Ecdsa => CERT_TYPE_ECDSA_SIGN,
            Self::Rsa => CERT_TYPE_RSA_SIGN,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Suite12 {
    pub aead: Aead,
    pub hash: Hash,
    pub key_len: usize,
    pub key_type: KeyType,
}

pub fn suite_info(suite: u16) -> Option<Suite12> {
    use suites::*;
    Some(match suite {
        ECDHE_ECDSA_AES128_GCM_SHA256 => Suite12 {
            aead: Aead::Aes128Gcm,
            hash: Hash::Sha256,
            key_len: 16,
            key_type: KeyType::Ecdsa,
        },
        ECDHE_RSA_AES128_GCM_SHA256 => Suite12 {
            aead: Aead::Aes128Gcm,
            hash: Hash::Sha256,
            key_len: 16,
            key_type: KeyType::Rsa,
        },
        ECDHE_ECDSA_AES256_GCM_SHA384 => Suite12 {
            aead: Aead::Aes256Gcm,
            hash: Hash::Sha384,
            key_len: 32,
            key_type: KeyType::Ecdsa,
        },
        ECDHE_RSA_AES256_GCM_SHA384 => Suite12 {
            aead: Aead::Aes256Gcm,
            hash: Hash::Sha384,
            key_len: 32,
            key_type: KeyType::Rsa,
        },
        ECDHE_ECDSA_CHACHA20_SHA256 => Suite12 {
            aead: Aead::ChaCha20Poly1305,
            hash: Hash::Sha256,
            key_len: 32,
            key_type: KeyType::Ecdsa,
        },
        ECDHE_RSA_CHACHA20_SHA256 => Suite12 {
            aead: Aead::ChaCha20Poly1305,
            hash: Hash::Sha256,
            key_len: 32,
            key_type: KeyType::Rsa,
        },
        _ => return None,
    })
}

pub fn client_suites() -> [u16; 6] {
    use suites::*;
    [
        ECDHE_ECDSA_AES128_GCM_SHA256,
        ECDHE_RSA_AES128_GCM_SHA256,
        ECDHE_ECDSA_CHACHA20_SHA256,
        ECDHE_RSA_CHACHA20_SHA256,
        ECDHE_ECDSA_AES256_GCM_SHA384,
        ECDHE_RSA_AES256_GCM_SHA384,
    ]
}

/// Picks an offered suite the local certificate can serve.
pub fn choose_server_suite(offered: &[u16], key_type: KeyType) -> Option<u16> {
    use suites::*;
    let pref = match key_type {
        KeyType::Ecdsa => [
            ECDHE_ECDSA_AES128_GCM_SHA256,
            ECDHE_ECDSA_CHACHA20_SHA256,
            ECDHE_ECDSA_AES256_GCM_SHA384,
        ],
        KeyType::Rsa => [
            ECDHE_RSA_AES128_GCM_SHA256,
            ECDHE_RSA_CHACHA20_SHA256,
            ECDHE_RSA_AES256_GCM_SHA384,
        ],
    };
    pref.into_iter().find(|s| offered.contains(s))
}

pub fn supported_groups() -> [u16; 2] {
    [X25519, SECP256R1]
}

pub fn group_supported(g: u16) -> bool {
    g == X25519 || g == SECP256R1
}

fn hmac(hash: Hash, key: &[u8], data: &[u8]) -> Vec<u8> {
    match hash {
        Hash::Sha256 => {
            let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(key)
                .expect("HMAC key length must match the algorithm");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        Hash::Sha384 => {
            let mut m = hmac::Hmac::<sha2::Sha384>::new_from_slice(key)
                .expect("HMAC key length must match the algorithm");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
    }
}

fn p_hash(hash: Hash, secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut a = Zeroizing::new(hmac(hash, secret, seed));
    while out.len() < out_len {
        let mut input = Zeroizing::new(a.to_vec());
        input.extend_from_slice(seed);
        let block = Zeroizing::new(hmac(hash, secret, &input));
        out.extend_from_slice(&block);
        a = Zeroizing::new(hmac(hash, secret, &a));
    }
    out.truncate(out_len);
    out
}

pub fn prf(hash: Hash, secret: &[u8], label: &str, seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut ls = label.as_bytes().to_vec();
    ls.extend_from_slice(seed);
    p_hash(hash, secret, &ls, out_len)
}

pub fn master_secret(
    hash: Hash,
    pms: &[u8],
    client_random: &[u8],
    server_random: &[u8],
) -> Vec<u8> {
    let mut seed = client_random.to_vec();
    seed.extend_from_slice(server_random);
    prf(hash, pms, "master secret", &seed, 48)
}

/// Use this one: the original derivation uses only the randoms, so different handshakes can reach
/// the same secret, which allows session confusion attacks.
pub fn extended_master_secret(hash: Hash, pms: &[u8], session_hash: &[u8]) -> Vec<u8> {
    prf(hash, pms, "extended master secret", session_hash, 48)
}

pub struct KeyMaterial {
    pub client_key: Vec<u8>,
    pub server_key: Vec<u8>,
    /// Fixed part of the nonce; `fixed_iv_len` sets its length.
    pub client_iv: Vec<u8>,
    pub server_iv: Vec<u8>,
}

/// Whether records carry the 8-byte explicit nonce part. AES-GCM does, per RFC 5288;
/// ChaCha20-Poly1305 does not, per RFC 7905, and XORs the sequence number into the fixed part
/// instead.
fn explicit_nonce(aead: Aead) -> bool {
    !matches!(aead, Aead::ChaCha20Poly1305)
}

fn fixed_iv_len(aead: Aead) -> usize {
    if explicit_nonce(aead) {
        4
    } else {
        12
    }
}

/// The fixed nonce length follows the suite's cipher.
pub fn key_material(
    suite: &Suite12,
    master: &[u8],
    client_random: &[u8],
    server_random: &[u8],
) -> KeyMaterial {
    let mut seed = server_random.to_vec();
    seed.extend_from_slice(client_random);
    let key_len = suite.key_len;
    let iv_len = fixed_iv_len(suite.aead);
    let need = 2 * key_len + 2 * iv_len;
    let kb = Zeroizing::new(prf(suite.hash, master, "key expansion", &seed, need));
    let (client_key, rest) = kb.split_at(key_len);
    let (server_key, rest) = rest.split_at(key_len);
    let (client_iv, server_iv) = rest.split_at(iv_len);
    KeyMaterial {
        client_key: client_key.to_vec(),
        server_key: server_key.to_vec(),
        client_iv: client_iv.to_vec(),
        server_iv: server_iv.to_vec(),
    }
}

pub fn finished_verify_data(hash: Hash, master: &[u8], label: &str, transcript: &[u8]) -> Vec<u8> {
    let session_hash = hash.digest(transcript);
    prf(hash, master, label, &session_hash, VERIFY_DATA_LEN)
}

/// The nonce layout differs by cipher; see `explicit_nonce`.
pub struct Tls12RecordCrypto {
    key: AeadKey,
    iv: Vec<u8>,
    seq: u64,
}

impl Drop for Tls12RecordCrypto {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.iv.zeroize();
    }
}

impl Tls12RecordCrypto {
    /// Wipes `key` once it is expanded. Internal when the key or the fixed part of the nonce does
    /// not fit the cipher.
    pub fn new(aead: Aead, mut key: Vec<u8>, iv: Vec<u8>) -> Result<Self, TlsError> {
        use zeroize::Zeroize;
        let expanded = AeadKey::new(aead, &key);
        key.zeroize();
        if iv.len() != fixed_iv_len(aead) {
            return Err(TlsError::Internal);
        }
        Ok(Self {
            key: expanded?,
            iv,
            seq: 0,
        })
    }

    /// The sequence number and the record header.
    fn aad(seq: u64, ct: ContentType, plaintext_len: usize) -> [u8; 13] {
        let s = seq.to_be_bytes();
        [
            s[0],
            s[1],
            s[2],
            s[3],
            s[4],
            s[5],
            s[6],
            s[7],
            ct.0,
            (LEGACY_VERSION >> 8) as u8,
            LEGACY_VERSION as u8,
            (plaintext_len >> 8) as u8,
            plaintext_len as u8,
        ]
    }

    /// `explicit` is the part carried in the record for AES-GCM, or the sequence number for
    /// ChaCha20-Poly1305.
    fn nonce(&self, explicit: &[u8; 8]) -> [u8; 12] {
        let mut n = [0u8; 12];
        if explicit_nonce(self.key.aead()) {
            n[..4].copy_from_slice(&self.iv);
            n[4..].copy_from_slice(explicit);
        } else {
            n.copy_from_slice(&self.iv);
            for (byte, seq) in n[4..].iter_mut().zip(explicit) {
                *byte ^= seq;
            }
        }
        n
    }

    fn explicit_len(&self) -> usize {
        if explicit_nonce(self.key.aead()) {
            8
        } else {
            0
        }
    }

    /// The protected record carrying `plaintext`, header included. Fails when the sequence number
    /// would overflow; wrapping would repeat the nonce. Internal when the plaintext exceeds the
    /// record limit: the caller failed to split it, so the peer must not be told record_overflow.
    pub fn seal(
        &mut self,
        content_type: ContentType,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        if plaintext.len() > MAX_FRAGMENT {
            return Err(TlsError::Internal);
        }
        if self.seq >= self.key.aead().encryption_limit() {
            return Err(TlsError::SeqExhausted);
        }
        let seq = self.seq.to_be_bytes();
        let explicit = &seq[..self.explicit_len()];
        let header = record::header(content_type, explicit.len() + plaintext.len() + TAG_LEN);
        let body = header.len() + explicit.len();
        let mut record = Vec::with_capacity(body + plaintext.len() + TAG_LEN);
        record.extend_from_slice(&header);
        record.extend_from_slice(explicit);
        record.extend_from_slice(plaintext);
        let aad = Self::aad(self.seq, content_type, plaintext.len());
        self.key
            .seal_in_place(&self.nonce(&seq), &aad, &mut record, body)?;
        self.seq = self.seq.checked_add(1).ok_or(TlsError::SeqExhausted)?;
        Ok(record)
    }

    /// Fails on a sequence mismatch. RecordOverflow when the plaintext exceeds 2^14 bytes; without
    /// compression, the plaintext limit RFC 5246 sets applies directly.
    pub fn open(&mut self, record: TlsRecord) -> Result<Vec<u8>, TlsError> {
        let explicit_len = self.explicit_len();
        let mut plain = record.fragment;
        let Some(plaintext_len) = plain.len().checked_sub(explicit_len + TAG_LEN) else {
            return Err(TlsError::Decrypt);
        };
        if plaintext_len > MAX_FRAGMENT {
            return Err(TlsError::RecordOverflow);
        }
        let explicit: [u8; 8] = if explicit_len == 0 {
            self.seq.to_be_bytes()
        } else {
            plain[..8].try_into().map_err(|_| TlsError::Decrypt)?
        };
        let nonce = self.nonce(&explicit);
        let aad = Self::aad(self.seq, record.content_type, plaintext_len);
        self.key
            .open_in_place(&nonce, &aad, &mut plain[explicit_len..])?;
        self.seq = self.seq.checked_add(1).ok_or(TlsError::SeqExhausted)?;
        plain.copy_within(explicit_len..explicit_len + plaintext_len, 0);
        plain.truncate(plaintext_len);
        Ok(plain)
    }
}

pub fn ecdh_params(group: u16, public: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(3);
    w.u16(group);
    w.vec8(|w| w.bytes(public));
    w.buf
}

pub fn server_key_exchange(params: &[u8], sig_scheme: u16, signature: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(params);
    w.u16(sig_scheme);
    w.vec16(|w| w.bytes(signature));
    w.buf
}

#[allow(clippy::type_complexity)]
pub fn parse_server_key_exchange(
    body: &[u8],
) -> Result<(u16, Vec<u8>, Vec<u8>, u16, Vec<u8>), TlsError> {
    let mut r = Reader::new(body);
    let curve_type = r.u8()?;
    if curve_type != 3 {
        return Err(TlsError::IllegalParameter);
    }
    let group = r.u16()?;
    let public = r.vec8()?.to_vec();

    let params_len = 1 + 2 + 1 + public.len();
    let params_bytes = body.get(..params_len).ok_or(TlsError::Decode)?.to_vec();
    let sig_scheme = r.u16()?;
    let signature = r.vec16()?.to_vec();
    if public.is_empty() || signature.is_empty() || !r.is_empty() {
        return Err(TlsError::Decode);
    }
    Ok((group, public, params_bytes, sig_scheme, signature))
}

pub fn client_key_exchange(public: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.vec8(|w| w.bytes(public));
    w.buf
}

pub fn parse_client_key_exchange(body: &[u8]) -> Result<Vec<u8>, TlsError> {
    let mut r = Reader::new(body);
    let public = r.vec8()?.to_vec();
    if public.is_empty() || !r.is_empty() {
        return Err(TlsError::Decode);
    }
    Ok(public)
}

pub fn certificate(chain: &[Vec<u8>]) -> Vec<u8> {
    let mut w = Writer::new();
    w.vec24(|w| {
        for cert in chain {
            w.vec24(|w| w.bytes(cert));
        }
    });
    w.buf
}

/// The parts of a TLS 1.2 CertificateRequest this side uses.
pub struct CertificateRequest12 {
    pub certificate_types: Vec<u8>,
    pub signature_algorithms: Vec<u16>,
}

impl CertificateRequest12 {
    /// Whether a signature with this scheme, and a certificate holding its key, is acceptable.
    pub fn accepts(&self, scheme: u16) -> bool {
        KeyType::of(scheme)
            .is_some_and(|key| self.certificate_types.contains(&key.certificate_type()))
            && self.signature_algorithms.contains(&scheme)
    }
}

/// The CA list is not used, so only its format is checked. Decode on malformed input or on an empty
/// list that must not be empty.
pub fn parse_certificate_request(body: &[u8]) -> Result<CertificateRequest12, TlsError> {
    let mut r = Reader::new(body);
    let certificate_types = r.vec8()?.to_vec();
    let algorithms = r.vec16()?;
    let authorities = r.vec16()?;
    if certificate_types.is_empty()
        || algorithms.is_empty()
        || algorithms.len() % 2 != 0
        || !r.is_empty()
    {
        return Err(TlsError::Decode);
    }
    let mut names = Reader::new(authorities);
    while !names.is_empty() {
        if names.vec16()?.is_empty() {
            return Err(TlsError::Decode);
        }
    }
    let signature_algorithms = algorithms
        .chunks_exact(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect();
    Ok(CertificateRequest12 {
        certificate_types,
        signature_algorithms,
    })
}

/// Both randoms followed by the parameters. The randoms keep the signature from being reused in
/// another handshake.
pub fn ske_signed_content(
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    params: &[u8],
) -> Vec<u8> {
    let mut c = Vec::with_capacity(64 + params.len());
    c.extend_from_slice(client_random);
    c.extend_from_slice(server_random);
    c.extend_from_slice(params);
    c
}

pub fn ext_ec_point_formats() -> crate::msg::Extension {
    let mut w = Writer::new();
    w.vec8(|w| w.u8(EC_POINT_FORMAT_UNCOMPRESSED));
    crate::msg::Extension::new(EXT_EC_POINT_FORMATS, w.buf)
}

pub fn ext_extended_master_secret() -> crate::msg::Extension {
    crate::msg::Extension::new(EXT_EXTENDED_MASTER_SECRET, Vec::new())
}

pub fn ext_renegotiation_info() -> crate::msg::Extension {
    let mut w = Writer::new();
    w.vec8(|_w| {});
    crate::msg::Extension::new(EXT_RENEGOTIATION_INFO, w.buf)
}

#[cfg(test)]
#[path = "../tests/unit/tls12.rs"]
mod tests;
