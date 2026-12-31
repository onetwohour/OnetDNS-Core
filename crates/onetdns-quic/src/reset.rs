use crate::retry::hmac_sha256;

pub const TOKEN_LEN: usize = 16;
/// RFC 9000: a header byte, 38 unpredictable bits, and the token.
const MIN_RESET_LEN: usize = 21;
/// RFC 9000 asks for one byte less than the packet, up to this.
const MAX_RESET_LEN: usize = 43;

/// Clients from before a restart accept a reset only if the key is the same.
#[derive(Clone)]
pub struct ResetKey([u8; 32]);

impl ResetKey {
    pub fn derive(secret: &[u8]) -> Self {
        Self(hmac_sha256(secret, b"OnetDNS QUIC stateless reset key"))
    }

    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        onetdns_tls::sys::fill_random(&mut key);
        Self(key)
    }

    /// A packet that reaches another socket than its own draws a reset nobody accepts.
    pub fn for_socket(&self, socket: usize) -> Self {
        Self(hmac_sha256(&self.0, &(socket as u64).to_be_bytes()))
    }

    pub fn token(&self, cid: &[u8]) -> [u8; TOKEN_LEN] {
        let mut token = [0u8; TOKEN_LEN];
        token.copy_from_slice(&hmac_sha256(&self.0, cid)[..TOKEN_LEN]);
        token
    }

    /// Shorter than the packet, so two endpoints cannot reset each other in a loop.
    pub fn reset_for(&self, cid: &[u8], received_len: usize, out: &mut Vec<u8>) -> bool {
        if received_len <= MIN_RESET_LEN {
            return false;
        }
        let len = (received_len - 1).min(MAX_RESET_LEN);
        out.resize(len - TOKEN_LEN, 0);
        onetdns_tls::sys::fill_random(out);
        out[0] = 0x40 | (out[0] & 0x3f);
        out.extend_from_slice(&self.token(cid));
        true
    }
}

#[cfg(test)]
#[path = "../tests/unit/reset.rs"]
mod tests;
