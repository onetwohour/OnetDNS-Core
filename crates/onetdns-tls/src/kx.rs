use ml_kem::{ml_kem_1024, ml_kem_768, Decapsulate, Key, KeyExport, B32};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::ToSec1Point;
use zeroize::{Zeroize, Zeroizing};

use crate::msg::consts::{
    SECP256R1, SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519, X25519MLKEM768,
};

const ML_KEM_SEED_LEN: usize = 64;
const ML_KEM_RANDOMNESS_LEN: usize = 32;
/// An ML-KEM seed and a P-384 scalar.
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

    /// RFC 8446 defines only the uncompressed form.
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
    /// Reduced: refusing a seed above the order would fail one P-256 handshake in 2^32.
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

    /// A low-order X25519 point would fix the shared secret.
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

    /// FIPS 203: `EncapsulationKey::new` checks that the key is fully reduced.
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

    /// RFC 10024 puts the ML-KEM half first only in X25519MLKEM768.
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

    /// ml-kem checks the length of its half.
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
    /// A hybrid's seed is the ML-KEM seed, then the curve's.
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

    /// A hybrid's seed is the encapsulation's randomness, then the curve's.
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
#[path = "../tests/unit/kx.rs"]
mod tests;
