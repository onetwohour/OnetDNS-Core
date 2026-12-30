//! Stateless reset (RFC 9000). A server that no longer has a connection, for example after a
//! restart, tells the client to stop with a packet only the key holder can make for that
//! connection ID.

use crate::retry::hmac_sha256;

pub const TOKEN_LEN: usize = 16;
/// A header byte, 38 unpredictable bits, and the token.
const MIN_RESET_LEN: usize = 21;
/// RFC 9000 asks for one byte less than a packet up to this size; larger ones get this size.
const MAX_RESET_LEN: usize = 43;

/// Derives the reset token of each connection ID. Clients of connections made before a restart
/// accept a reset only if the key is the same.
#[derive(Clone)]
pub struct ResetKey([u8; 32]);

impl ResetKey {
    /// The same secret gives the same key in every process. The tokens do not reveal the secret.
    pub fn derive(secret: &[u8]) -> Self {
        Self(hmac_sha256(secret, b"OnetDNS QUIC stateless reset key"))
    }

    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        onetdns_tls::sys::fill_random(&mut key);
        Self(key)
    }

    /// The key for one of the sockets that share an address. A packet that the system hands to
    /// another socket than its connection's then draws a reset the client does not accept.
    pub fn for_socket(&self, socket: usize) -> Self {
        Self(hmac_sha256(&self.0, &(socket as u64).to_be_bytes()))
    }

    /// Announced in the transport parameters of the connection that uses `cid`.
    pub fn token(&self, cid: &[u8]) -> [u8; TOKEN_LEN] {
        let mut token = [0u8; TOKEN_LEN];
        token.copy_from_slice(&hmac_sha256(&self.0, cid)[..TOKEN_LEN]);
        token
    }

    /// Writes to `out` the reset for a short header packet of `received_len` bytes sent to `cid`.
    /// It is shorter than that packet, so two endpoints cannot reset each other in a loop and a
    /// spoofed source gets back less than it sent. False when no valid reset is that short.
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
