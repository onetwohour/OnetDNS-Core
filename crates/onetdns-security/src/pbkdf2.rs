use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// RFC 8018 with HMAC-SHA-256, for a key as long as one hash.
pub struct Pbkdf2 {
    keyed: Hmac<Sha256>,
    last: Zeroizing<[u8; 32]>,
    key: Zeroizing<[u8; 32]>,
}

impl Pbkdf2 {
    /// This is the first iteration.
    pub fn start(password: &[u8], salt: &[u8]) -> Self {
        let keyed =
            <Hmac<Sha256> as Mac>::new_from_slice(password).expect("HMAC accepts any key length");
        let mut mac = keyed.clone();
        mac.update(salt);
        mac.update(&1u32.to_be_bytes());
        let first = Zeroizing::<[u8; 32]>::new(mac.finalize().into_bytes().into());
        Self {
            keyed,
            last: first.clone(),
            key: first,
        }
    }

    pub fn iterate(&mut self, times: u32) {
        for _ in 0..times {
            let mut mac = self.keyed.clone();
            mac.update(&self.last[..]);
            *self.last = mac.finalize().into_bytes().into();
            for (key, byte) in self.key.iter_mut().zip(self.last.iter()) {
                *key ^= byte;
            }
        }
    }

    pub fn finish(self) -> Zeroizing<[u8; 32]> {
        self.key
    }
}

#[cfg(test)]
#[path = "../tests/unit/pbkdf2.rs"]
mod tests;
