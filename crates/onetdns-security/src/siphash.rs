//! SipHash, used for the server part of DNS Cookies. The standard library hasher neither takes our
//! key nor promises stable output, and cookies must hash the same across restarts and nodes.
//!
//! It is a keyed PRF, not a cryptographic hash: enough for cookies, not for signatures or
//! integrity. Variants with other round counts give other values; RFC 9018 fixes 2-4 for server
//! cookies, so using 1-3 there breaks interoperability.

#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// `C` rounds per block and `D` rounds at finalization. Only the low `ntail` bytes of `tail` are
/// valid; a full 8 bytes is compressed and cleared.
pub struct SipHasher<const C: usize, const D: usize> {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    tail: u64,
    ntail: usize,
    length: usize,
}

/// Default variant for internal use.
pub type SipHasher13 = SipHasher<1, 3>;

/// The variant RFC 9018 fixes for server cookies.
pub type SipHasher24 = SipHasher<2, 4>;

impl<const C: usize, const D: usize> SipHasher<C, D> {
    pub fn new_with_keys(k0: u64, k1: u64) -> Self {
        Self {
            v0: k0 ^ 0x736f_6d65_7073_6575,
            v1: k1 ^ 0x646f_7261_6e64_6f6d,
            v2: k0 ^ 0x6c79_6765_6e65_7261,
            v3: k1 ^ 0x7465_6462_7974_6573,
            tail: 0,
            ntail: 0,
            length: 0,
        }
    }

    fn compress(&mut self, m: u64) {
        self.v3 ^= m;
        for _ in 0..C {
            sipround(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
        }
        self.v0 ^= m;
    }

    /// Splitting the input across calls gives the same result.
    pub fn write(&mut self, msg: &[u8]) {
        let len = msg.len();
        self.length += len;

        let mut consumed = 0;
        if self.ntail != 0 {
            let needed = 8 - self.ntail;
            let take = needed.min(len);
            let mut add = 0u64;
            for (i, &b) in msg[..take].iter().enumerate() {
                add |= (b as u64) << (8 * (self.ntail + i));
            }
            self.tail |= add;
            if take < needed {
                self.ntail += take;
                return;
            }
            let t = self.tail;
            self.compress(t);
            self.ntail = 0;
            self.tail = 0;
            consumed = take;
        }

        let rest = &msg[consumed..];
        let nchunks = rest.len() / 8;
        for chunk in rest[..nchunks * 8].chunks_exact(8) {
            let mut word = [0u8; 8];
            word.copy_from_slice(chunk);
            self.compress(u64::from_le_bytes(word));
        }
        let leftover = &rest[nchunks * 8..];
        let mut t = 0u64;
        for (i, &b) in leftover.iter().enumerate() {
            t |= (b as u64) << (8 * i);
        }
        self.tail = t;
        self.ntail = leftover.len();
    }

    /// Leaves the state usable. The last block carries the low 8 bits of the total length.
    pub fn finish(&self) -> u64 {
        let (mut v0, mut v1, mut v2, mut v3) = (self.v0, self.v1, self.v2, self.v3);
        let b = ((self.length as u64 & 0xff) << 56) | self.tail;
        v3 ^= b;
        for _ in 0..C {
            sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        }
        v0 ^= b;
        v2 ^= 0xff;
        for _ in 0..D {
            sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        }
        v0 ^ v1 ^ v2 ^ v3
    }
}

#[cfg(test)]
#[path = "../tests/unit/siphash.rs"]
mod tests;
