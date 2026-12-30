//! DNS Cookies (RFC 7873): a cheap round-trip proof against spoofed source addresses. The server
//! keeps no state: the server cookie is a keyed hash of the client cookie and the source address,
//! so a returned cookie that matches proves the address received our response. This keeps the
//! server from being reflected in amplification attacks.

use std::net::IpAddr;

use crate::siphash::SipHasher24;
use zeroize::Zeroize;

/// RFC 9018 layout: version 1, reserved 3, timestamp 4, hash 8.
pub const SERVER_COOKIE_LEN: usize = 16;

/// A client cookie and the longest server cookie RFC 7873 allows; another server's may be that long.
pub const MAX_COOKIE_LEN: usize = 40;

const COOKIE_VERSION: u8 = 1;

/// RFC 9018 recommends one hour.
const ACCEPT_PAST_SECS: i64 = 3600;

/// RFC 9018 recommends five minutes, for servers of one anycast set whose clocks differ.
const ACCEPT_FUTURE_SECS: i64 = 300;

/// RFC 9018 recommends rotating the server secret monthly.
const SECRET_EPOCH_SECS: u32 = 30 * 24 * 60 * 60;

/// Domain separation for the per-epoch SipHash keys.
const EPOCH_KEY_CONTEXT: &[u8] = b"OnetDNS DNS Cookie epoch key v1";

pub struct CookieKeeper {
    k0: u64,
    k1: u64,
    /// Derive a 30-day epoch key from `k0` and `k1` for each cookie's timestamp.
    rotating: bool,
}

pub struct CookieCheck {
    /// Echoed back in the response.
    pub client: [u8; 8],

    /// False means the round trip is not proven yet.
    pub valid: bool,
}

impl CookieKeeper {
    /// Cookie keys rotate every 30 days.
    pub fn random() -> Self {
        let mut secret = onetdns_core::random_array::<16>();
        let keeper = Self::from_master_secret(&secret);
        secret.zeroize();
        keeper
    }

    /// Instances must share the secret to accept each other's cookies; otherwise a client repeats
    /// the round trip every time it reaches another node.
    pub fn from_secret(secret: &[u8; 16]) -> Self {
        Self {
            k0: u64::from_le_bytes([
                secret[0], secret[1], secret[2], secret[3], secret[4], secret[5], secret[6],
                secret[7],
            ]),
            k1: u64::from_le_bytes([
                secret[8], secret[9], secret[10], secret[11], secret[12], secret[13], secret[14],
                secret[15],
            ]),
            rotating: false,
        }
    }

    /// Derives the server secret for each 30-day epoch from `secret` and the timestamp in the
    /// cookie, without state or locks. A cookie from just before a boundary still validates with
    /// the previous epoch key inside the acceptance window, and nodes sharing the root accept each
    /// other's cookies.
    pub fn from_master_secret(secret: &[u8; 16]) -> Self {
        let mut keeper = Self::from_secret(secret);
        keeper.rotating = true;
        keeper
    }

    #[inline]
    fn keys_at(&self, stamp: u32) -> (u64, u64) {
        if !self.rotating {
            return (self.k0, self.k1);
        }
        let epoch = stamp / SECRET_EPOCH_SECS;
        let derive = |domain: u8| {
            let mut h = SipHasher24::new_with_keys(self.k0, self.k1);
            h.write(EPOCH_KEY_CONTEXT);
            h.write(&epoch.to_be_bytes());
            h.write(&[domain]);
            h.finish()
        };
        (derive(0), derive(1))
    }

    /// RFC 9018 layout: version (1), reserved (3), timestamp (4), then a SipHash-2-4 (8) over the
    /// rest. The source address must be part of the hash, or a cookie received once could be
    /// attached to any spoofed address. When validating, `stamp` is the timestamp read from the
    /// received cookie.
    pub fn server_cookie_at(&self, client_cookie: &[u8], ip: IpAddr, stamp: u32) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0] = COOKIE_VERSION;
        out[4..8].copy_from_slice(&stamp.to_be_bytes());

        let (k0, k1) = self.keys_at(stamp);
        let mut h = SipHasher24::new_with_keys(k0, k1);
        h.write(client_cookie);
        h.write(&out[0..8]);
        match ip {
            IpAddr::V4(v4) => h.write(&v4.octets()),
            IpAddr::V6(v6) => h.write(&v6.octets()),
        }
        out[8..].copy_from_slice(&h.finish().to_le_bytes());
        out
    }

    pub fn server_cookie(&self, client_cookie: &[u8], ip: IpAddr) -> [u8; 16] {
        self.server_cookie_at(client_cookie, ip, unix_now())
    }

    /// Client cookie (8) followed by server cookie (16).
    pub fn response_cookie(&self, client_cookie: &[u8; 8], ip: IpAddr) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + SERVER_COOKIE_LEN);
        out.extend_from_slice(client_cookie);
        out.extend_from_slice(&self.server_cookie(client_cookie, ip));
        out
    }

    /// Only 8 bytes (client cookie only) or 16 to 40 bytes are well-formed; anything else returns
    /// `None`. An invalid server cookie still returns the client cookie, so the caller can answer
    /// with a fresh cookie and invite a retry.
    pub fn parse_and_validate(&self, cookie: &[u8], ip: IpAddr) -> Option<CookieCheck> {
        self.parse_and_validate_at(cookie, ip, unix_now())
    }

    /// Takes `now` so tests can pin the epoch and window boundaries.
    fn parse_and_validate_at(&self, cookie: &[u8], ip: IpAddr, now: u32) -> Option<CookieCheck> {
        if cookie.len() != 8 && !(16..=MAX_COOKIE_LEN).contains(&cookie.len()) {
            return None;
        }
        let mut client = [0u8; 8];
        client.copy_from_slice(&cookie[0..8]);

        let valid = self.server_part_is_ours_at(&cookie[8..], &client, ip, now);
        Some(CookieCheck { client, valid })
    }

    /// Recomputes the hash with the timestamp read from the cookie and rejects the cookie outside
    /// the window even when the hash matches: without a window a leaked cookie would stay valid
    /// forever.
    fn server_part_is_ours_at(
        &self,
        server: &[u8],
        client: &[u8; 8],
        ip: IpAddr,
        now: u32,
    ) -> bool {
        if server.len() != SERVER_COOKIE_LEN || server[0] != COOKIE_VERSION {
            return false;
        }
        let stamp = u32::from_be_bytes([server[4], server[5], server[6], server[7]]);
        let age = i64::from(now.wrapping_sub(stamp) as i32);
        if !(-ACCEPT_FUTURE_SECS..=ACCEPT_PAST_SECS).contains(&age) {
            return false;
        }
        ct_eq(server, &self.server_cookie_at(client, ip, stamp))
    }
}

impl Drop for CookieKeeper {
    fn drop(&mut self) {
        self.k0.zeroize();
        self.k1.zeroize();
    }
}

fn unix_now() -> u32 {
    onetdns_core::unix_now() as u32
}

/// Constant time, even for short inputs: an early exit would let an attacker guess the server
/// cookie byte by byte.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

#[cfg(test)]
#[path = "../tests/unit/cookie.rs"]
mod tests;
