use ed25519_dalek::{Signature, VerifyingKey};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{
    box_beforenm, seal_in_place, secretbox_open, unpadded_len, CERT_MAGIC, CLIENT_MAGIC_LEN,
    CLIENT_NONCE_LEN, ES_VERSION_XCHACHA, PAD_BLOCK, PUBKEY_LEN, RESOLVER_MAGIC,
};

const CERT_LEN: usize = 124;

/// Client magic, client public key and client nonce.
const QUERY_HEADER_LEN: usize = CLIENT_MAGIC_LEN + PUBKEY_LEN + CLIENT_NONCE_LEN;

const TAG_LEN: usize = 16;

pub const QUERY_OVERHEAD: usize = QUERY_HEADER_LEN + TAG_LEN;

/// Resolver magic and the full nonce.
const RESPONSE_HEADER_LEN: usize = RESOLVER_MAGIC.len() + 24;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub resolver_pk: [u8; 32],
    pub client_magic: [u8; CLIENT_MAGIC_LEN],
    pub serial: u32,
    pub ts_start: u32,
    pub ts_end: u32,
}

impl Certificate {
    /// All 0xff nests an anonymized packet, and seven zeros look like QUIC.
    pub fn verify(bytes: &[u8], provider_pk: &[u8; 32], now: u32) -> Option<Self> {
        if bytes.len() < CERT_LEN
            || bytes[..4] != CERT_MAGIC
            || u16::from_be_bytes([bytes[4], bytes[5]]) != ES_VERSION_XCHACHA
        {
            return None;
        }
        let key = VerifyingKey::from_bytes(provider_pk).ok()?;
        let signature = Signature::from_slice(&bytes[8..72]).ok()?;
        key.verify_strict(&bytes[72..], &signature).ok()?;

        let field = |at: usize| {
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let mut resolver_pk = [0u8; 32];
        resolver_pk.copy_from_slice(&bytes[72..104]);
        let mut client_magic = [0u8; CLIENT_MAGIC_LEN];
        client_magic.copy_from_slice(&bytes[104..112]);
        let cert = Certificate {
            resolver_pk,
            client_magic,
            serial: field(112),
            ts_start: field(116),
            ts_end: field(120),
        };
        let usable_magic = client_magic != [0xff; CLIENT_MAGIC_LEN] && client_magic[..7] != [0; 7];
        (usable_magic
            && cert.ts_start < cert.ts_end
            && (cert.ts_start..=cert.ts_end).contains(&now))
        .then_some(cert)
    }
}

pub fn best_certificate<'a>(
    candidates: impl IntoIterator<Item = &'a [u8]>,
    provider_pk: &[u8; 32],
    now: u32,
) -> Option<Certificate> {
    candidates
        .into_iter()
        .filter_map(|bytes| Certificate::verify(bytes, provider_pk, now))
        .max_by_key(|cert| cert.serial)
}

pub struct Session {
    client_magic: [u8; CLIENT_MAGIC_LEN],
    client_pk: [u8; PUBKEY_LEN],
    shared: Zeroizing<[u8; 32]>,
}

impl Session {
    /// A low-order point would make the shared key known to anyone.
    pub fn new(cert: &Certificate) -> Option<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        onetdns_core::fill_random(&mut *seed);
        let secret = StaticSecret::from(*seed);
        let raw = secret.diffie_hellman(&PublicKey::from(cert.resolver_pk));
        if !raw.was_contributory() {
            return None;
        }
        Some(Session {
            client_magic: cert.client_magic,
            client_pk: PublicKey::from(&secret).to_bytes(),
            shared: Zeroizing::new(box_beforenm(raw.as_bytes())),
        })
    }

    pub fn seal(&self, query: &[u8], min_len: usize) -> (Vec<u8>, [u8; CLIENT_NONCE_LEN]) {
        let nonce = onetdns_core::random_array::<CLIENT_NONCE_LEN>();
        let mut full_nonce = [0u8; 24];
        full_nonce[..CLIENT_NONCE_LEN].copy_from_slice(&nonce);

        let packet_len = min_len
            .max(QUERY_OVERHEAD + query.len() + 1)
            .next_multiple_of(PAD_BLOCK);
        let mut packet = Vec::with_capacity(packet_len);
        packet.extend_from_slice(&self.client_magic);
        packet.extend_from_slice(&self.client_pk);
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(&[0; TAG_LEN]);
        packet.extend_from_slice(query);
        packet.push(0x80);
        packet.resize(packet_len, 0);
        seal_in_place(&self.shared, &full_nonce, &mut packet[QUERY_HEADER_LEN..]);
        (packet, nonce)
    }

    pub fn open(&self, packet: &[u8], nonce: &[u8; CLIENT_NONCE_LEN]) -> Option<Vec<u8>> {
        if packet.len() < RESPONSE_HEADER_LEN + TAG_LEN
            || packet[..RESOLVER_MAGIC.len()] != RESOLVER_MAGIC
            || packet[RESOLVER_MAGIC.len()..RESOLVER_MAGIC.len() + CLIENT_NONCE_LEN] != nonce[..]
        {
            return None;
        }
        let mut full_nonce = [0u8; 24];
        full_nonce.copy_from_slice(&packet[RESOLVER_MAGIC.len()..RESPONSE_HEADER_LEN]);
        let mut message = packet[RESPONSE_HEADER_LEN..].to_vec();
        let padded = secretbox_open(&self.shared, &full_nonce, &mut message)?;
        let len = unpadded_len(padded)?;
        message.truncate(TAG_LEN + len);
        message.drain(..TAG_LEN);
        Some(message)
    }
}

#[cfg(test)]
#[path = "../tests/unit/client.rs"]
mod tests;
