//! The client side: checking a provider's certificates and sealing queries to the resolver key the
//! chosen one carries.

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

/// What a sealed query adds to its padded plaintext.
pub const QUERY_OVERHEAD: usize = QUERY_HEADER_LEN + TAG_LEN;

/// Resolver magic and the full nonce.
const RESPONSE_HEADER_LEN: usize = RESOLVER_MAGIC.len() + 24;

/// A certificate whose signature, es-version and validity window checked out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub resolver_pk: [u8; 32],
    pub client_magic: [u8; CLIENT_MAGIC_LEN],
    pub serial: u32,
    pub ts_start: u32,
    pub ts_end: u32,
}

impl Certificate {
    /// The signature covers everything after it, extensions included. The window includes both
    /// ends. A client magic of all 0xff or seven leading zeros is refused: a relay could not tell
    /// such a query from an anonymized one or from QUIC.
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

/// The valid certificate with the highest serial; invalid ones are skipped, not fatal.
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

/// A client key pair and the key it shares with one certificate's resolver key.
pub struct Session {
    client_magic: [u8; CLIENT_MAGIC_LEN],
    client_pk: [u8; PUBKEY_LEN],
    shared: Zeroizing<[u8; 32]>,
}

impl Session {
    /// A new client key pair for `cert`. None when the resolver key is a low-order point, which
    /// would make the shared key known to anyone.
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

    /// Seals `query` into a packet of at least `min_len` bytes, padded to a multiple of 64, so a
    /// `min_len` that is one is the packet's size whenever the query fits. Returns the packet and
    /// the nonce its response must echo. Every call draws a new nonce, as each sealed query must
    /// have its own.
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

    /// The DNS message in a response to the query sealed with `nonce`; None for anything else,
    /// including a response to another query.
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
