//! TLS key exchange over X25519 and P-256, and the hybrids of RFC 10024, which join a curve with
//! ML-KEM.

use ml_kem::{ml_kem_1024, ml_kem_768, Decapsulate, Key, KeyExport, B32};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::ToSec1Point;
use zeroize::{Zeroize, Zeroizing};

use crate::msg::consts::{
    SECP256R1, SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519, X25519MLKEM768,
};

const ML_KEM_SEED_LEN: usize = 64;
const ML_KEM_RANDOMNESS_LEN: usize = 32;
/// Seed length that covers every group: an ML-KEM seed and a P-384 scalar.
pub const SEED_LEN: usize = ML_KEM_SEED_LEN + Curve::P384.scalar_len();

#[derive(Clone, Copy)]
enum Curve {
    X25519,
    P256,
    P384,
}

impl Curve {
    const fn scalar_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::P256 => size_of::<p256::FieldBytes>(),
            Self::P384 => size_of::<p384::FieldBytes>(),
        }
    }

    /// A NIST curve point is uncompressed: RFC 8446 defines no other form, and it is the only point
    /// format this side advertises in TLS 1.2.
    const fn public_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::P256 | Self::P384 => 1 + 2 * self.scalar_len(),
        }
    }
}

enum Ecdh {
    X25519(x25519_dalek::StaticSecret),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

impl Ecdh {
    /// A NIST curve scalar is the seed reduced to a nonzero value. Refusing a seed above the group
    /// order would fail one P-256 handshake in 2^32, and the bias of the reduction is as small and
    /// harmless for an ephemeral key.
    fn from_seed(curve: Curve, seed: &[u8]) -> Option<Self> {
        let seed = seed.get(..curve.scalar_len())?;
        Some(match curve {
            Curve::X25519 => {
                let mut bytes: [u8; 32] = seed.try_into().ok()?;
                let secret = x25519_dalek::StaticSecret::from(bytes);
                bytes.zeroize();
                Self::X25519(secret)
            }
            Curve::P256 => {
                let bytes = Zeroizing::new(p256::FieldBytes::try_from(seed).ok()?);
                Self::P256(p256::NonZeroScalar::reduce(&*bytes).into())
            }
            Curve::P384 => {
                let bytes = Zeroizing::new(p384::FieldBytes::try_from(seed).ok()?);
                Self::P384(p384::NonZeroScalar::reduce(&*bytes).into())
            }
        })
    }

    fn public(&self) -> Vec<u8> {
        match self {
            Self::X25519(secret) => x25519_dalek::PublicKey::from(secret).as_bytes().to_vec(),
            Self::P256(secret) => secret.public_key().to_sec1_point(false).as_bytes().to_vec(),
            Self::P384(secret) => secret.public_key().to_sec1_point(false).as_bytes().to_vec(),
        }
    }

    /// Rejects a low-order X25519 point, which would fix the shared secret, and a NIST curve point
    /// that is not uncompressed or not on the curve.
    fn agree(&self, peer: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let uncompressed = |curve: Curve| {
            (peer.len() == curve.public_len() && peer.first() == Some(&0x04)).then_some(peer)
        };
        let secret = match self {
            Self::X25519(secret) => {
                let peer: [u8; 32] = peer.try_into().ok()?;
                let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
                if !shared.was_contributory() {
                    return None;
                }
                shared.as_bytes().to_vec()
            }
            Self::P256(secret) => {
                let peer = p256::PublicKey::from_sec1_bytes(uncompressed(Curve::P256)?).ok()?;
                p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine())
                    .raw_secret_bytes()
                    .to_vec()
            }
            Self::P384(secret) => {
                let peer = p384::PublicKey::from_sec1_bytes(uncompressed(Curve::P384)?).ok()?;
                p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine())
                    .raw_secret_bytes()
                    .to_vec()
            }
        };
        Some(Zeroizing::new(secret))
    }
}

#[derive(Clone, Copy)]
enum MlKem {
    MlKem768,
    MlKem1024,
}

impl MlKem {
    fn decapsulation_key(self, seed: &[u8]) -> Option<KemKey> {
        let seed = ml_kem::Seed::try_from(seed.get(..ML_KEM_SEED_LEN)?).ok()?;
        Some(match self {
            Self::MlKem768 => {
                KemKey::MlKem768(Box::new(ml_kem_768::DecapsulationKey::from_seed(seed)))
            }
            Self::MlKem1024 => {
                KemKey::MlKem1024(Box::new(ml_kem_1024::DecapsulationKey::from_seed(seed)))
            }
        })
    }

    /// The ciphertext and the shared secret for the peer's encapsulation key, which
    /// `EncapsulationKey::new` checks is fully reduced, as FIPS 203 requires.
    fn encapsulate(
        self,
        encapsulation_key: &[u8],
        randomness: &[u8],
    ) -> Option<(Vec<u8>, Zeroizing<B32>)> {
        let m = B32::try_from(randomness.get(..ML_KEM_RANDOMNESS_LEN)?).ok()?;
        let (ciphertext, secret) = match self {
            Self::MlKem768 => {
                let key = Key::<ml_kem_768::EncapsulationKey>::try_from(encapsulation_key).ok()?;
                let (ciphertext, secret) = ml_kem_768::EncapsulationKey::new(&key)
                    .ok()?
                    .encapsulate_deterministic(&m);
                (ciphertext.to_vec(), secret)
            }
            Self::MlKem1024 => {
                let key = Key::<ml_kem_1024::EncapsulationKey>::try_from(encapsulation_key).ok()?;
                let (ciphertext, secret) = ml_kem_1024::EncapsulationKey::new(&key)
                    .ok()?
                    .encapsulate_deterministic(&m);
                (ciphertext.to_vec(), secret)
            }
        };
        Some((ciphertext, Zeroizing::new(secret)))
    }
}

/// Boxed: a decapsulation key is several kilobytes.
enum KemKey {
    MlKem768(Box<ml_kem_768::DecapsulationKey>),
    MlKem1024(Box<ml_kem_1024::DecapsulationKey>),
}

impl KemKey {
    fn encapsulation_key(&self) -> Vec<u8> {
        match self {
            Self::MlKem768(key) => key.encapsulation_key().to_bytes().to_vec(),
            Self::MlKem1024(key) => key.encapsulation_key().to_bytes().to_vec(),
        }
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Option<Zeroizing<B32>> {
        let secret = match self {
            Self::MlKem768(key) => {
                key.decapsulate(&ml_kem_768::Ciphertext::try_from(ciphertext).ok()?)
            }
            Self::MlKem1024(key) => {
                key.decapsulate(&ml_kem_1024::Ciphertext::try_from(ciphertext).ok()?)
            }
        };
        Some(Zeroizing::new(secret))
    }
}

#[derive(Clone, Copy)]
struct Group {
    id: u16,
    curve: Curve,
    kem: Option<MlKem>,
}

impl Group {
    fn of(id: u16) -> Option<Self> {
        let (curve, kem) = match id {
            X25519 => (Curve::X25519, None),
            SECP256R1 => (Curve::P256, None),
            X25519MLKEM768 => (Curve::X25519, Some(MlKem::MlKem768)),
            SECP256R1MLKEM768 => (Curve::P256, Some(MlKem::MlKem768)),
            SECP384R1MLKEM1024 => (Curve::P384, Some(MlKem::MlKem1024)),
            _ => return None,
        };
        Some(Self { id, curve, kem })
    }

    /// RFC 10024 puts the ML-KEM half first only in X25519MLKEM768, in each share and in the
    /// secret.
    fn kem_first(self) -> bool {
        self.id == X25519MLKEM768
    }

    fn join(self, curve: &[u8], kem: &[u8]) -> Vec<u8> {
        if self.kem_first() {
            [kem, curve].concat()
        } else {
            [curve, kem].concat()
        }
    }

    /// The curve half and the ML-KEM half of a hybrid share. Only the curve half has a fixed
    /// length here; ml-kem checks the other's.
    fn split(self, share: &[u8]) -> Option<(&[u8], &[u8])> {
        let curve_len = self.curve.public_len();
        if self.kem_first() {
            let (kem, curve) = share.split_at_checked(share.len().checked_sub(curve_len)?)?;
            Some((curve, kem))
        } else {
            share.split_at_checked(curve_len)
        }
    }
}

pub struct KeyExchange {
    group: Group,
    ecdh: Ecdh,
    kem: Option<KemKey>,
}

impl KeyExchange {
    /// Returns `None` for an unknown group or a seed shorter than the group needs. A hybrid's seed
    /// is the ML-KEM seed followed by the curve's.
    pub fn from_seed(group: u16, seed: &[u8]) -> Option<KeyExchange> {
        let group = Group::of(group)?;
        let (kem, curve_seed) = match group.kem {
            Some(kem) => (
                Some(kem.decapsulation_key(seed)?),
                seed.get(ML_KEM_SEED_LEN..)?,
            ),
            None => (None, seed),
        };
        let ecdh = Ecdh::from_seed(group.curve, curve_seed)?;
        Some(KeyExchange { group, ecdh, kem })
    }

    /// The server's key share and the shared secret for the client's share. A key encapsulation
    /// has no key pair on this side, so this replaces `from_seed` followed by `shared_secret`. A
    /// hybrid's seed is the encapsulation's randomness followed by the curve's seed.
    pub fn respond(group: u16, peer: &[u8], seed: &[u8]) -> Option<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let group = Group::of(group)?;
        let Some(kem) = group.kem else {
            let kx = KeyExchange::from_seed(group.id, seed)?;
            let secret = kx.shared_secret(peer)?;
            return Some((kx.public_bytes(), secret));
        };
        let (peer_curve, encapsulation_key) = group.split(peer)?;
        let ecdh = Ecdh::from_seed(group.curve, seed.get(ML_KEM_RANDOMNESS_LEN..)?)?;
        let curve_secret = ecdh.agree(peer_curve)?;
        let (ciphertext, kem_secret) = kem.encapsulate(encapsulation_key, seed)?;
        Some((
            group.join(&ecdh.public(), &ciphertext),
            Zeroizing::new(group.join(&curve_secret, &kem_secret)),
        ))
    }

    pub fn group(&self) -> u16 {
        self.group.id
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        let curve = self.ecdh.public();
        match &self.kem {
            Some(kem) => self.group.join(&curve, &kem.encapsulation_key()),
            None => curve,
        }
    }

    pub fn shared_secret(&self, peer: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let Some(kem) = &self.kem else {
            return self.ecdh.agree(peer);
        };
        let (peer_curve, ciphertext) = self.group.split(peer)?;
        let curve_secret = self.ecdh.agree(peer_curve)?;
        let kem_secret = kem.decapsulate(ciphertext)?;
        Some(Zeroizing::new(self.group.join(&curve_secret, &kem_secret)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ops::Range;

    const HYBRIDS: [u16; 3] = [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024];

    fn ecdh_roundtrip(group: u16, sa: &[u8], sb: &[u8]) {
        let a = KeyExchange::from_seed(group, sa).unwrap();
        let b = KeyExchange::from_seed(group, sb).unwrap();
        let s1 = a.shared_secret(&b.public_bytes()).unwrap();
        let s2 = b.shared_secret(&a.public_bytes()).unwrap();
        assert_eq!(s1, s2, "양방향 공유 비밀 일치");
        assert_eq!(s1.len(), 32);
        assert_eq!(a.group(), group);
    }

    /// The ML-KEM half's place in a share or secret of `len` bytes.
    fn kem_half(group: u16, len: usize, kem_len: usize) -> Range<usize> {
        if group == X25519MLKEM768 {
            0..kem_len
        } else {
            len - kem_len..len
        }
    }

    /// The encapsulation key, ciphertext and secret ml-kem makes from the seeds the hybrid tests
    /// use, without `KeyExchange`.
    fn ml_kem_halves(group: u16) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let seed = ml_kem::Seed::from([0x11; ML_KEM_SEED_LEN]);
        let m = B32::from([0x22; ML_KEM_RANDOMNESS_LEN]);
        if group == SECP384R1MLKEM1024 {
            let key = ml_kem_1024::DecapsulationKey::from_seed(seed);
            let (ciphertext, secret) = key.encapsulation_key().encapsulate_deterministic(&m);
            let key = key.encapsulation_key().to_bytes();
            (key.to_vec(), ciphertext.to_vec(), secret.to_vec())
        } else {
            let key = ml_kem_768::DecapsulationKey::from_seed(seed);
            let (ciphertext, secret) = key.encapsulation_key().encapsulate_deterministic(&m);
            let key = key.encapsulation_key().to_bytes();
            (key.to_vec(), ciphertext.to_vec(), secret.to_vec())
        }
    }

    #[test]
    fn x25519_rejects_low_order_points() {
        let a = KeyExchange::from_seed(X25519, &[7u8; 32]).unwrap();

        let all_zero = [0u8; 32];
        let one = {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        };
        assert!(a.shared_secret(&all_zero).is_none(), "0 point 거부");
        assert!(a.shared_secret(&one).is_none(), "order-1 point 거부");
    }

    #[test]
    fn x25519_ecdh() {
        ecdh_roundtrip(X25519, &[1u8; 32], &[2u8; 32]);

        assert_eq!(
            KeyExchange::from_seed(X25519, &[3u8; 32])
                .unwrap()
                .public_bytes()
                .len(),
            32
        );
    }

    #[test]
    fn p256_ecdh() {
        ecdh_roundtrip(SECP256R1, &[0x42u8; 32], &[0x37u8; 32]);

        let pk = KeyExchange::from_seed(SECP256R1, &[5u8; 32])
            .unwrap()
            .public_bytes();
        assert_eq!(pk.len(), 65);
        assert_eq!(pk[0], 0x04);
    }

    #[test]
    /// A seed above the group order is reduced, not refused, so no handshake fails on it.
    fn nist_curve_seeds_above_the_order_make_keys() {
        let seed = [0xff; SEED_LEN];
        for group in [SECP256R1, SECP256R1MLKEM768, SECP384R1MLKEM1024] {
            let peer = KeyExchange::from_seed(group, &[0x42; SEED_LEN])
                .unwrap()
                .public_bytes();
            assert!(
                KeyExchange::from_seed(group, &seed).is_some(),
                "{group:#06x}"
            );
            assert!(
                KeyExchange::respond(group, &peer, &seed).is_some(),
                "{group:#06x}"
            );
        }
    }

    #[test]
    /// Share and secret lengths follow RFC 10024, and the ML-KEM half sits where it puts it: first
    /// in X25519MLKEM768, last in the others.
    fn hybrids_agree_and_order_their_halves() {
        for (group, client_len, server_len, secret_len) in [
            (X25519MLKEM768, 1216, 1120, 64),
            (SECP256R1MLKEM768, 1249, 1153, 64),
            (SECP384R1MLKEM1024, 1665, 1665, 80),
        ] {
            let client = KeyExchange::from_seed(group, &[0x11; SEED_LEN]).unwrap();
            let share = client.public_bytes();
            let (reply, secret) = KeyExchange::respond(group, &share, &[0x22; SEED_LEN]).unwrap();
            assert_eq!(
                (share.len(), reply.len(), secret.len()),
                (client_len, server_len, secret_len),
                "{group:#06x}"
            );
            assert_eq!(client.shared_secret(&reply), Some(secret.clone()));

            let (key, ciphertext, kem_secret) = ml_kem_halves(group);
            assert_eq!(share[kem_half(group, share.len(), key.len())], key);
            assert_eq!(
                reply[kem_half(group, reply.len(), ciphertext.len())],
                ciphertext
            );
            assert_eq!(secret[kem_half(group, secret.len(), 32)], kem_secret);
        }
    }

    #[test]
    fn hybrids_reject_malformed_shares() {
        for group in HYBRIDS {
            let client = KeyExchange::from_seed(group, &[0x11; SEED_LEN]).unwrap();
            let share = client.public_bytes();
            let seed = [0x22; SEED_LEN];
            let respond = |share: &[u8]| KeyExchange::respond(group, share, &seed);
            let (key, ciphertext, _) = ml_kem_halves(group);
            let key_half = kem_half(group, share.len(), key.len());
            let curve_half = if key_half.start == 0 {
                key_half.end..share.len()
            } else {
                0..key_half.start
            };

            assert!(respond(&share[1..]).is_none(), "{group:#06x} 짧은 키 공유");
            let mut no_curve = share.clone();
            no_curve[curve_half.clone()].fill(0);
            assert!(respond(&no_curve).is_none(), "{group:#06x} 곡선 절반이 0");
            let mut unreduced = share.clone();
            unreduced[key_half.start..key_half.end - 32].fill(0xff);
            assert!(
                respond(&unreduced).is_none(),
                "{group:#06x} q 이상인 계수가 든 캡슐화 키는 거부해야 합니다"
            );

            let (reply, _) = respond(&share).unwrap();
            assert!(client.shared_secret(&reply[1..]).is_none());
            let mut reply_no_curve = reply.clone();
            let kem_in_reply = kem_half(group, reply.len(), ciphertext.len());
            let reply_curve = if kem_in_reply.start == 0 {
                kem_in_reply.end..reply.len()
            } else {
                0..kem_in_reply.start
            };
            reply_no_curve[reply_curve].fill(0);
            assert!(client.shared_secret(&reply_no_curve).is_none());
        }
    }

    #[test]
    fn unknown_group_none() {
        assert!(KeyExchange::from_seed(0x9999, &[0u8; 32]).is_none());
    }

    #[test]
    fn p256_rejects_compressed_points() {
        let a = KeyExchange::from_seed(SECP256R1, &[0x42u8; 32]).unwrap();
        let b = p256::SecretKey::from_slice(&[0x37u8; 32]).unwrap();
        let compressed = b.public_key().to_sec1_point(true);
        assert_eq!(compressed.as_bytes().len(), 33);
        assert!(
            a.shared_secret(compressed.as_bytes()).is_none(),
            "압축한 점은 받지 않아야 합니다"
        );
        let uncompressed = b.public_key().to_sec1_point(false);
        assert!(a.shared_secret(uncompressed.as_bytes()).is_some());
    }
}
