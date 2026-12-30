//! RSA signature verification, built in-tree because the dependency allowlist has no RSA crate.
//! DNSSEC algorithms 8 and 10 and TLS certificate signatures use it. There is no signing outside
//! tests.
//!
//! Deliberately not constant-time: verification handles only public data, so timing leaks no
//! secret. Do not reuse this code for private-key operations.
//!
//! Key constraints follow ring's RSA_*_2048_8192_* with lower floors for exponent and modulus: n
//! odd with no leading zero, e odd in 3..=2^33-1, signature length equal to the modulus length.
//! Exponent 3 is accepted for older root certificates still in wide use; its safety rests on
//! verify_pkcs1 comparing the whole EM.

use std::cmp::Ordering;

/// Matches MAX_LIMBS.
pub const MAX_MODULUS_BITS: u32 = 8192;

/// Default floor, used for TLS certificate signatures. Public CAs no longer issue keys below 2048
/// bits.
pub const MIN_MODULUS_BITS: u32 = 2048;

/// Floor for DNSSEC verification. Many zones, org and nl among them, still sign with 1024-bit ZSKs;
/// a 2048 floor would make all of them Bogus. Signing is unaffected: this implementation signs only
/// with algorithm 13.
pub const MIN_MODULUS_BITS_DNSSEC: u32 = 1024;

/// Only the three hashes DNSSEC and TLS use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaHash {
    Sha256,
    Sha384,
    Sha512,
}

impl RsaHash {
    pub fn digest_len(self) -> usize {
        match self {
            RsaHash::Sha256 => 32,
            RsaHash::Sha384 => 48,
            RsaHash::Sha512 => 64,
        }
    }

    /// Hashes the parts in sequence without joining them into one buffer.
    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        use sha2::Digest as _;
        match self {
            RsaHash::Sha256 => {
                let mut h = sha2::Sha256::new();
                parts.iter().for_each(|p| h.update(p));
                h.finalize().to_vec()
            }
            RsaHash::Sha384 => {
                let mut h = sha2::Sha384::new();
                parts.iter().for_each(|p| h.update(p));
                h.finalize().to_vec()
            }
            RsaHash::Sha512 => {
                let mut h = sha2::Sha512::new();
                parts.iter().for_each(|p| h.update(p));
                h.finalize().to_vec()
            }
        }
    }

    /// DigestInfo DER prefix for PKCS#1 v1.5. Verification builds the expected encoding from it
    /// instead of parsing the DER in the signature; parsing would admit several encodings of the
    /// same hash.
    fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            RsaHash::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            RsaHash::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            RsaHash::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaError {
    BadKey,
    BadSignature,
}

/// Verifies an RSASSA-PKCS1-v1_5 signature. The block from raising the signature to the public
/// exponent is compared in full against the expected encoding built from scratch; never parsing the
/// DER back is what keeps this safe. `n` and `e` are big-endian, and `n` must have no leading zero.
pub fn verify_pkcs1(
    hash: RsaHash,
    n: &[u8],
    e: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Result<(), RsaError> {
    verify_pkcs1_min_bits(hash, n, e, msg, sig, MIN_MODULUS_BITS)
}

/// verify_pkcs1 with an explicit modulus floor; DNSSEC passes MIN_MODULUS_BITS_DNSSEC.
pub fn verify_pkcs1_min_bits(
    hash: RsaHash,
    n: &[u8],
    e: &[u8],
    msg: &[u8],
    sig: &[u8],
    min_bits: u32,
) -> Result<(), RsaError> {
    let modulus = Modulus::parse(n, min_bits)?;
    let exponent = parse_exponent(e)?;
    let em = modulus.pow(sig, &exponent)?;
    let expected = emsa_pkcs1(hash, msg, modulus.bytes)?;
    if em == expected {
        Ok(())
    } else {
        Err(RsaError::BadSignature)
    }
}

/// Verifies an RSASSA-PSS signature (RFC 8017). Checks, in order: zero leading padding, trailing
/// 0xbc, zero unused top bits, the 0x00…0x01 separator in place after MGF1 unmasking, and the hash
/// rebuilt from the salt matching the one in the signature. Skipping any check lets a forgery
/// through; without the unused-bit check one signature has several encodings.
pub fn verify_pss(
    hash: RsaHash,
    n: &[u8],
    e: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Result<(), RsaError> {
    let modulus = Modulus::parse(n, MIN_MODULUS_BITS)?;
    let exponent = parse_exponent(e)?;
    let em_full = modulus.pow(sig, &exponent)?;

    let hlen = hash.digest_len();
    let em_bits = modulus.bits as usize - 1;
    let em_len = em_bits.div_ceil(8);

    let skip = em_full.len() - em_len;
    if em_full[..skip].iter().any(|&b| b != 0) {
        return Err(RsaError::BadSignature);
    }
    let em = &em_full[skip..];
    if em_len < 2 * hlen + 2 || em[em_len - 1] != 0xbc {
        return Err(RsaError::BadSignature);
    }
    let db_len = em_len - hlen - 1;
    let (masked_db, rest) = em.split_at(db_len);
    let h = &rest[..hlen];
    let unused_bits = 8 * em_len - em_bits;
    if unused_bits > 0 && masked_db[0] >> (8 - unused_bits) != 0 {
        return Err(RsaError::BadSignature);
    }

    let db_mask = mgf1(hash, h, db_len);
    let mut db: Vec<u8> = masked_db
        .iter()
        .zip(db_mask.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    db[0] &= 0xff >> unused_bits;

    let ps_len = em_len - 2 * hlen - 2;
    if db[..ps_len].iter().any(|&b| b != 0) || db[ps_len] != 0x01 {
        return Err(RsaError::BadSignature);
    }
    let salt = &db[ps_len + 1..];
    let mhash = hash.digest(&[msg]);
    let expected_h = hash.digest(&[&[0u8; 8], &mhash, salt]);
    if expected_h == h {
        Ok(())
    } else {
        Err(RsaError::BadSignature)
    }
}

/// Builds the expected `k`-byte PKCS#1 v1.5 block: 0x00 0x01 0xff… 0x00 DigestInfo hash. Padding
/// must be at least 8 bytes, so a modulus shorter than t_len + 11 is rejected.
fn emsa_pkcs1(hash: RsaHash, msg: &[u8], k: usize) -> Result<Vec<u8>, RsaError> {
    let prefix = hash.digest_info_prefix();
    let t_len = prefix.len() + hash.digest_len();
    if k < t_len + 11 {
        return Err(RsaError::BadSignature);
    }
    let mut em = vec![0xff; k];
    em[0] = 0x00;
    em[1] = 0x01;
    em[k - t_len - 1] = 0x00;
    em[k - t_len..k - hash.digest_len()].copy_from_slice(prefix);
    em[k - hash.digest_len()..].copy_from_slice(&hash.digest(&[msg]));
    Ok(em)
}

/// MGF1 from RFC 8017.
fn mgf1(hash: RsaHash, seed: &[u8], mask_len: usize) -> Vec<u8> {
    let mut mask = Vec::with_capacity(mask_len + hash.digest_len());
    let mut counter = 0u32;
    while mask.len() < mask_len {
        mask.extend_from_slice(&hash.digest(&[seed, &counter.to_be_bytes()]));
        counter += 1;
    }
    mask.truncate(mask_len);
    mask
}

/// Accepts only odd exponents in 3..=2^33-1. Even values are not valid RSA exponents, and 1 makes
/// the signature the message itself.
///
/// Small exponents such as 3 make forgery easy against verifiers that check padding loosely.
/// verify_pkcs1 rebuilds the full-length EM and compares all of it, so that forgery has no path
/// here.
fn parse_exponent(e: &[u8]) -> Result<Vec<u8>, RsaError> {
    if e.is_empty() || e[0] == 0 || e.len() > 5 {
        return Err(RsaError::BadKey);
    }
    let value = e
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    if !(3..=(1u64 << 33) - 1).contains(&value) || value & 1 == 0 {
        return Err(RsaError::BadKey);
    }
    Ok(e.to_vec())
}

/// 8192 bits in 64-bit limbs. A fixed size means no heap allocation and puts the key size bound in
/// the type.
const MAX_LIMBS: usize = 128;

/// Modulus preprocessed for Montgomery arithmetic. n is odd and only the low k limbs are used;
/// n0inv is -n^-1 mod 2^64.
struct Modulus {
    n: [u64; MAX_LIMBS],

    n0inv: u64,

    k: usize,

    bits: u32,

    /// The signature length must equal this.
    bytes: usize,
}

impl Modulus {
    /// Rejects a leading zero byte: if one key had several lengths, the signature length check
    /// would mean nothing. Rejects an even modulus, which has no Montgomery inverse.
    fn parse(n: &[u8], min_bits: u32) -> Result<Self, RsaError> {
        let Some(&first) = n.first() else {
            return Err(RsaError::BadKey);
        };
        if first == 0 || n.last().is_none_or(|byte| byte & 1 == 0) {
            return Err(RsaError::BadKey);
        }
        let bits = (n.len() as u32 - 1) * 8 + (8 - first.leading_zeros());
        if !(min_bits..=MAX_MODULUS_BITS).contains(&bits) {
            return Err(RsaError::BadKey);
        }
        let k = n.len().div_ceil(8);
        let limbs = be_to_limbs(n);

        Ok(Modulus {
            n: limbs,
            n0inv: neg_inv64(limbs[0]),
            k,
            bits,
            bytes: n.len(),
        })
    }

    /// Raises the signature to the public exponent to recover the encoded block, with left-to-right
    /// square-and-multiply. The leading doublings move the base into Montgomery form (multiplying
    /// by 2^(64k)); multiplying by 1 at the end moves it back.
    ///
    /// Rejects a signature whose length differs from the modulus or whose value is not below it;
    /// otherwise one signature would have several representations.
    fn pow(&self, base: &[u8], exp: &[u8]) -> Result<Vec<u8>, RsaError> {
        if base.len() != self.bytes {
            return Err(RsaError::BadSignature);
        }
        let mut base_m = be_to_limbs(base);
        if cmp(&base_m[..self.k], &self.n[..self.k]) != Ordering::Less {
            return Err(RsaError::BadSignature);
        }

        for _ in 0..(64 * self.k) {
            double_mod(&mut base_m[..self.k], &self.n[..self.k]);
        }

        let mut acc: Option<[u64; MAX_LIMBS]> = None;
        for &byte in exp {
            for shift in (0..8).rev() {
                let bit = byte >> shift & 1 == 1;
                acc = match acc {
                    Some(a) => {
                        let sq = self.mont_mul(&a, &a);
                        Some(if bit { self.mont_mul(&sq, &base_m) } else { sq })
                    }
                    None if bit => Some(base_m),
                    None => None,
                };
            }
        }
        let mut one = [0u64; MAX_LIMBS];
        one[0] = 1;
        let result = match acc {
            Some(a) => self.mont_mul(&a, &one),
            None => one,
        };
        let mut out = vec![0u8; self.bytes];
        limbs_to_be(&result, &mut out);
        Ok(out)
    }

    /// CIOS Montgomery multiplication: a·b·R^-1 mod n. Multiply and reduce share one outer loop, so
    /// there is no double-length intermediate. The final conditional subtraction is not
    /// constant-time, which is fine for public data.
    fn mont_mul(&self, a: &[u64; MAX_LIMBS], b: &[u64; MAX_LIMBS]) -> [u64; MAX_LIMBS] {
        let k = self.k;
        let n = &self.n;
        let mut t = [0u64; MAX_LIMBS + 2];
        for &a_limb in a.iter().take(k) {
            let ai = a_limb as u128;
            let mut carry = 0u128;
            for j in 0..k {
                let v = t[j] as u128 + ai * b[j] as u128 + carry;
                t[j] = v as u64;
                carry = v >> 64;
            }
            let v = t[k] as u128 + carry;
            t[k] = v as u64;
            t[k + 1] = (v >> 64) as u64;

            let m = t[0].wrapping_mul(self.n0inv) as u128;
            let mut carry = (t[0] as u128 + m * n[0] as u128) >> 64;
            for j in 1..k {
                let v = t[j] as u128 + m * n[j] as u128 + carry;
                t[j - 1] = v as u64;
                carry = v >> 64;
            }
            let v = t[k] as u128 + carry;
            t[k - 1] = v as u64;
            t[k] = t[k + 1] + ((v >> 64) as u64);
        }
        let mut out = [0u64; MAX_LIMBS];
        out[..k].copy_from_slice(&t[..k]);
        if t[k] != 0 || cmp(&out[..k], &n[..k]) != Ordering::Less {
            sub_in_place(&mut out[..k], &n[..k]);
        }
        out
    }
}

/// Big-endian bytes to little-endian 64-bit limbs.
fn be_to_limbs(bytes: &[u8]) -> [u64; MAX_LIMBS] {
    let mut limbs = [0u64; MAX_LIMBS];
    for (i, &byte) in bytes.iter().rev().enumerate() {
        limbs[i / 8] |= u64::from(byte) << (8 * (i % 8));
    }
    limbs
}

/// Writes only out.len() bytes.
fn limbs_to_be(limbs: &[u64; MAX_LIMBS], out: &mut [u8]) {
    let len = out.len();
    for i in 0..len {
        out[len - 1 - i] = (limbs[i / 8] >> (8 * (i % 8))) as u8;
    }
}

fn cmp(a: &[u64], b: &[u64]) -> Ordering {
    for i in (0..a.len()).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

/// a -= b; requires a >= b.
fn sub_in_place(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0u64;
    for (x, &y) in a.iter_mut().zip(b.iter()) {
        let (d1, b1) = x.overflowing_sub(y);
        let (d2, b2) = d1.overflowing_sub(borrow);
        *x = d2;
        borrow = u64::from(b1 | b2);
    }
}

/// t = 2t mod n, used to move the base into Montgomery form. Counts the bit carried out of the top
/// limb; ignoring it breaks values near 2n.
fn double_mod(t: &mut [u64], n: &[u64]) {
    let mut carry = 0u64;
    for limb in t.iter_mut() {
        let next = *limb >> 63;
        *limb = (*limb << 1) | carry;
        carry = next;
    }
    if carry != 0 || cmp(t, n) != Ordering::Less {
        sub_in_place(t, n);
    }
}

/// -n0^-1 mod 2^64, the Montgomery reduction factor. For odd n0, x = n0 is already its own inverse
/// to 3 bits, and each Newton step doubles the correct bits, so 5 steps pass 64.
fn neg_inv64(n0: u64) -> u64 {
    let mut x = n0;
    for _ in 0..5 {
        x = x.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(x)));
    }
    x.wrapping_neg()
}

/// Test-only RSA signer, exposed only through the rsa-test-sign feature. Not constant-time and
/// handles private keys: never use it in a production path.
#[cfg(any(test, feature = "rsa-test-sign"))]
pub mod testsign {
    use super::{emsa_pkcs1, mgf1, Modulus, RsaHash, MIN_MODULUS_BITS};

    pub struct TestRsaKey {
        pub n: Vec<u8>,
        pub e: Vec<u8>,
        d: Vec<u8>,
    }

    impl TestRsaKey {
        pub fn from_components(n: Vec<u8>, e: Vec<u8>, d: Vec<u8>) -> Self {
            TestRsaKey { n, e, d }
        }

        /// Minimal checks: reads test fixtures only, never untrusted input.
        pub fn from_pkcs8(der: &[u8]) -> Option<Self> {
            let (body, rest) = read_tlv(der, 0x30)?;
            if !rest.is_empty() {
                return None;
            }
            let (version, body) = read_tlv(body, 0x02)?;
            if version != [0] {
                return None;
            }
            let (_alg, body) = read_tlv(body, 0x30)?;
            let (keys, _) = read_tlv(body, 0x04)?;
            let (rsa, rest) = read_tlv(keys, 0x30)?;
            if !rest.is_empty() {
                return None;
            }
            let (version, rsa) = read_tlv(rsa, 0x02)?;
            if version != [0] {
                return None;
            }
            let (n, rsa) = read_tlv(rsa, 0x02)?;
            let (e, rsa) = read_tlv(rsa, 0x02)?;
            let (d, _) = read_tlv(rsa, 0x02)?;
            Some(TestRsaKey {
                n: strip_leading_zero(n).to_vec(),
                e: strip_leading_zero(e).to_vec(),
                d: strip_leading_zero(d).to_vec(),
            })
        }

        /// Equals the signature length.
        pub fn modulus_len(&self) -> usize {
            self.n.len()
        }

        /// RSAPublicKey DER.
        pub fn public_key_der(&self) -> Vec<u8> {
            let mut body = der_integer(&self.n);
            body.extend_from_slice(&der_integer(&self.e));
            let mut out = vec![0x30];
            out.extend_from_slice(&der_len(body.len()));
            out.extend_from_slice(&body);
            out
        }

        pub fn sign_pkcs1(&self, hash: RsaHash, msg: &[u8]) -> Vec<u8> {
            let em = emsa_pkcs1(hash, msg, self.n.len())
                .expect("RSA public key modulus is shorter than the minimum size");
            self.raw_sign(&em)
        }

        /// `salt` must be the hash length; verification assumes it.
        pub fn sign_pss(&self, hash: RsaHash, msg: &[u8], salt: &[u8]) -> Vec<u8> {
            let hlen = hash.digest_len();
            assert_eq!(salt.len(), hlen, "PSS salt must match the hash length");
            let modulus = Modulus::parse(&self.n, MIN_MODULUS_BITS).expect("Invalid test key");
            let em_bits = modulus.bits as usize - 1;
            let em_len = em_bits.div_ceil(8);
            assert!(
                em_len >= 2 * hlen + 2,
                "RSA public key modulus is shorter than the minimum size"
            );

            let mhash = hash.digest(&[msg]);
            let h = hash.digest(&[&[0u8; 8], &mhash, salt]);
            let ps_len = em_len - 2 * hlen - 2;
            let mut db = vec![0u8; ps_len];
            db.push(0x01);
            db.extend_from_slice(salt);
            let mask = mgf1(hash, &h, db.len());
            for (b, m) in db.iter_mut().zip(mask.iter()) {
                *b ^= m;
            }
            db[0] &= 0xff >> (8 * em_len - em_bits);

            let mut em = vec![0u8; self.n.len() - em_len];
            em.extend_from_slice(&db);
            em.extend_from_slice(&h);
            em.push(0xbc);
            self.raw_sign(&em)
        }

        fn raw_sign(&self, em: &[u8]) -> Vec<u8> {
            let modulus = Modulus::parse(&self.n, MIN_MODULUS_BITS).expect("Invalid test key");
            modulus
                .pow(em, &self.d)
                .expect("EM is outside the modulus range")
        }
    }

    /// Reads one DER TLV with the expected tag; returns its contents and the rest.
    fn read_tlv(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&t, rest) = input.split_first()?;
        if t != tag {
            return None;
        }
        let (&l, rest) = rest.split_first()?;
        let (len, rest) = match l {
            0x81 => {
                let (&l1, rest) = rest.split_first()?;
                (usize::from(l1), rest)
            }
            0x82 => {
                let (l2, rest) = rest.split_at_checked(2)?;
                (usize::from(u16::from_be_bytes([l2[0], l2[1]])), rest)
            }
            short if short < 0x80 => (usize::from(short), rest),
            _ => return None,
        };
        let (value, rest) = rest.split_at_checked(len)?;
        Some((value, rest))
    }

    /// Drops the sign byte of a DER INTEGER; RSA values are positive.
    fn strip_leading_zero(v: &[u8]) -> &[u8] {
        v.strip_prefix(&[0]).unwrap_or(v)
    }

    /// Prepends 0 when the top bit is set, so the value does not read as negative.
    fn der_integer(v: &[u8]) -> Vec<u8> {
        let sign_pad = usize::from(v.first().is_some_and(|&b| b & 0x80 != 0));
        let mut out = vec![0x02];
        out.extend_from_slice(&der_len(v.len() + sign_pad));
        if sign_pad == 1 {
            out.push(0x00);
        }
        out.extend_from_slice(v);
        out
    }

    /// Short form and 1- or 2-byte long forms only.
    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len < 0x100 {
            vec![0x81, len as u8]
        } else {
            vec![0x82, (len >> 8) as u8, len as u8]
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/rsa.rs"]
mod tests;
