use zeroize::Zeroizing;

use crate::{
    decrypt_query, encrypt_response, padded_len, Provider, CLIENT_MAGIC_LEN, CLIENT_NONCE_LEN,
    PAD_BLOCK, PUBKEY_LEN, RESOLVER_MAGIC,
};

const HEADER_LEN: usize = CLIENT_MAGIC_LEN + PUBKEY_LEN + CLIENT_NONCE_LEN;

const AEAD_TAG_LEN: usize = 16;

const RESPONSE_OVERHEAD: usize = RESOLVER_MAGIC.len() + 24 + AEAD_TAG_LEN;

/// Padded to a multiple of 64 with at least one byte.
fn response_budget(largest: usize) -> usize {
    let room = largest.saturating_sub(RESPONSE_OVERHEAD);
    (room / PAD_BLOCK * PAD_BLOCK).saturating_sub(1)
}

pub struct Envelope {
    budget: usize,
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; CLIENT_NONCE_LEN],
}

impl Envelope {
    pub fn longest_answer(&self) -> usize {
        self.budget
    }

    #[must_use]
    pub fn seal(&self, answer: &[u8], out: &mut Vec<u8>) -> bool {
        if answer.len() > self.budget {
            onetdns_core::debug!(
                event = "dnscrypt.response_over_budget",
                len = answer.len(),
                budget = self.budget,
                "Response exceeds the size budget; not sent"
            );
            return false;
        }
        out.reserve(RESPONSE_OVERHEAD + padded_len(answer.len()));
        out.extend_from_slice(&RESOLVER_MAGIC);
        encrypt_response(&self.key, &self.nonce, answer, out);
        true
    }
}

pub enum Packet<'a> {
    Query(&'a [u8], Envelope),
    Certificate(Vec<u8>),
}

pub fn open<'a>(
    provider: &Provider,
    packet: &'a mut [u8],
    largest: usize,
    allowed: impl FnOnce() -> bool,
) -> Option<Packet<'a>> {
    if packet.starts_with(&provider.client_magic) {
        if packet.len() < HEADER_LEN + AEAD_TAG_LEN {
            return None;
        }
        // Before the key exchange, which costs a scalar multiplication.
        let budget = response_budget(largest);
        if budget == 0 {
            return None;
        }
        let mut client_pk = [0u8; PUBKEY_LEN];
        client_pk.copy_from_slice(&packet[CLIENT_MAGIC_LEN..CLIENT_MAGIC_LEN + PUBKEY_LEN]);
        let mut nonce = [0u8; CLIENT_NONCE_LEN];
        nonce.copy_from_slice(&packet[CLIENT_MAGIC_LEN + PUBKEY_LEN..HEADER_LEN]);

        let key = provider.shared_key(&client_pk);
        let message = decrypt_query(&key, &nonce, &mut packet[HEADER_LEN..])?;
        let envelope = Envelope { budget, key, nonce };
        Some(Packet::Query(message, envelope))
    } else if allowed() {
        provider.cert_txt_response(packet).map(Packet::Certificate)
    } else {
        None
    }
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;
