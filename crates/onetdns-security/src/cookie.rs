use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::siphash::SipHasher24;
use zeroize::Zeroize;

const CLIENT_COOKIE_LEN: usize = 8;

/// RFC 9018 layout: version 1, reserved 3, timestamp 4, hash 8.
pub const SERVER_COOKIE_LEN: usize = 16;

/// A client cookie and the longest server cookie RFC 7873 allows.
pub const MAX_COOKIE_LEN: usize = 40;

const COOKIE_VERSION: u8 = 1;

/// RFC 9018 recommends one hour.
const ACCEPT_PAST_SECS: i64 = 3600;

/// RFC 9018 recommends five minutes, for anycast servers whose clocks differ.
const ACCEPT_FUTURE_SECS: i64 = 300;

/// RFC 9018 recommends rotating the server secret monthly.
const SECRET_EPOCH_SECS: u32 = 30 * 24 * 60 * 60;

const EPOCH_KEY_CONTEXT: &[u8] = b"OnetDNS DNS Cookie epoch key v1";

type Keys = [u64; 2];

pub struct CookieKeeper {
    root: Keys,
    rotating: Option<[EpochKeys; 2]>,
}

struct EpochKeys([AtomicU64; 3]);

impl EpochKeys {
    fn unset() -> Self {
        const NO_EPOCH: u64 = u64::MAX;
        Self([0, 0, NO_EPOCH].map(AtomicU64::new))
    }

    fn get(&self, epoch: u32) -> Option<Keys> {
        let words = self.0.each_ref().map(|word| word.load(Ordering::Relaxed));
        let [k0, k1, epoch_xor_keys] = words;
        (k0 ^ k1 ^ epoch_xor_keys == u64::from(epoch)).then_some([k0, k1])
    }

    fn set(&self, epoch: u32, [k0, k1]: Keys) {
        let epoch_xor_keys = k0 ^ k1 ^ u64::from(epoch);
        for (word, value) in self.0.iter().zip([k0, k1, epoch_xor_keys]) {
            word.store(value, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Copy)]
pub struct Cookie<'a> {
    pub client: &'a [u8; CLIENT_COOKIE_LEN],
    server: &'a [u8],
}

impl<'a> Cookie<'a> {
    pub fn parse(option: &'a [u8]) -> Option<Self> {
        let (client, server) = option.split_first_chunk()?;
        let allowed = matches!(option.len(), CLIENT_COOKIE_LEN | 16..=MAX_COOKIE_LEN);
        allowed.then_some(Self { client, server })
    }
}

impl CookieKeeper {
    pub fn random() -> Self {
        let mut secret = onetdns_core::random_array::<16>();
        let keeper = Self::from_master_secret(&secret);
        secret.zeroize();
        keeper
    }

    pub fn from_secret(secret: &[u8; 16]) -> Self {
        let root = u128::from_le_bytes(*secret);
        Self {
            root: [root as u64, (root >> 64) as u64],
            rotating: None,
        }
    }

    pub fn from_master_secret(secret: &[u8; 16]) -> Self {
        let mut keeper = Self::from_secret(secret);
        keeper.rotating = Some([EpochKeys::unset(), EpochKeys::unset()]);
        keeper
    }

    fn keys_at(&self, stamp: u32) -> Keys {
        let Some(slots) = &self.rotating else {
            return self.root;
        };
        let epoch = stamp / SECRET_EPOCH_SECS;
        let slot = &slots[epoch as usize % slots.len()];
        slot.get(epoch).unwrap_or_else(|| {
            let keys = self.derive(epoch);
            slot.set(epoch, keys);
            keys
        })
    }

    #[cold]
    fn derive(&self, epoch: u32) -> Keys {
        [0, 1].map(|domain| {
            let [k0, k1] = self.root;
            let mut h = SipHasher24::new_with_keys(k0, k1);
            h.write(EPOCH_KEY_CONTEXT);
            h.write(&epoch.to_be_bytes());
            h.write(&[domain]);
            h.finish()
        })
    }

    pub fn server_cookie_at(
        &self,
        client_cookie: &[u8; CLIENT_COOKIE_LEN],
        ip: IpAddr,
        stamp: u32,
    ) -> [u8; SERVER_COOKIE_LEN] {
        let mut out = [0; SERVER_COOKIE_LEN];
        out[0] = COOKIE_VERSION;
        out[4..8].copy_from_slice(&stamp.to_be_bytes());

        let [k0, k1] = self.keys_at(stamp);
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

    pub fn server_cookie(
        &self,
        client_cookie: &[u8; CLIENT_COOKIE_LEN],
        ip: IpAddr,
    ) -> [u8; SERVER_COOKIE_LEN] {
        self.server_cookie_at(client_cookie, ip, unix_now())
    }

    pub fn issued(&self, cookie: &Cookie<'_>, ip: IpAddr) -> bool {
        self.issued_by(cookie, ip, unix_now())
    }

    fn issued_by(&self, cookie: &Cookie<'_>, ip: IpAddr, now: u32) -> bool {
        let Ok(server) = <&[u8; SERVER_COOKIE_LEN]>::try_from(cookie.server) else {
            return false;
        };
        let [_, _, _, _, s0, s1, s2, s3, ..] = *server;
        let stamp = u32::from_be_bytes([s0, s1, s2, s3]);
        let age = i64::from(now.wrapping_sub(stamp) as i32);
        (-ACCEPT_FUTURE_SECS..=ACCEPT_PAST_SECS).contains(&age)
            && onetdns_core::ct_eq(server, &self.server_cookie_at(cookie.client, ip, stamp))
    }
}

impl Drop for CookieKeeper {
    fn drop(&mut self) {
        self.root.zeroize();
        for EpochKeys(words) in self.rotating.iter_mut().flatten() {
            words.iter_mut().for_each(|word| word.get_mut().zeroize());
        }
    }
}

fn unix_now() -> u32 {
    onetdns_core::unix_now() as u32
}

#[cfg(test)]
#[path = "../tests/unit/cookie.rs"]
mod tests;
