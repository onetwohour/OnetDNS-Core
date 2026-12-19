//! ML-DSA-44 zone keys: the RFC 9881 private key forms and hedged signing.

use ml_dsa::{ExpandedSigningKey, MlDsa44, Seed};
use p256::pkcs8::der::asn1::OctetStringRef;
use p256::pkcs8::{
    AlgorithmIdentifierRef, EncodePrivateKey, Error, KeyError, ObjectIdentifier, PrivateKeyInfoRef,
    SecretDocument,
};
use zeroize::Zeroizing;

const ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");

const SEED_LEN: usize = 32;
const EXPANDED_LEN: usize = 2560;
/// DER headers of the RFC 9881 private key choices, fixed by the two lengths above: the seed alone,
/// and the sequence holding the seed and then the expanded key.
const SEED_ALONE: [u8; 2] = [0x80, SEED_LEN as u8];
const SEED_THEN_EXPANDED: [u8; 6] = [0x30, 0x82, 0x0a, 0x26, 0x04, SEED_LEN as u8];
const EXPANDED: [u8; 4] = [0x04, 0x82, 0x0a, 0x00];

/// Keeps the seed to save the key with, and the public key because every signature names its key
/// by a tag computed over it.
pub(super) struct MlDsa44Key {
    seed: Zeroizing<Seed>,
    key: Box<ExpandedSigningKey<MlDsa44>>,
    public_key: Box<[u8]>,
}

impl MlDsa44Key {
    pub(super) fn from_seed(seed: Zeroizing<Seed>) -> Self {
        let key = Box::new(ExpandedSigningKey::from_seed(&seed));
        let public_key = key.verifying_key().encode().to_vec().into_boxed_slice();
        Self {
            seed,
            key,
            public_key,
        }
    }

    /// Hedged, as FIPS 204 recommends: a fault while signing cannot be compared with another
    /// signature over the same data. The two zero bytes open a pure ML-DSA message with an empty
    /// context.
    pub(super) fn sign(&self, data: &[u8]) -> Vec<u8> {
        let rnd = onetdns_core::rng::random_array::<32>();
        self.key
            .sign_internal(&[&[0, 0], data], &rnd.into())
            .encode()
            .to_vec()
    }

    pub(super) fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// RFC 9881 makes a key malformed when the expanded key it carries is not the one its seed
    /// expands to.
    fn expands_to(&self, expanded: &[u8]) -> bool {
        #[expect(
            deprecated,
            reason = "the expanded form is read only to check it against the seed"
        )]
        let ours = Zeroizing::new(self.key.to_expanded());
        ours.as_slice() == expanded
    }
}

/// The seed alone, or the seed and the expanded key that follows it. The expanded key alone
/// carries no seed to save the key with.
fn seed_of(choice: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    if let Some(seed) = choice.strip_prefix(&SEED_ALONE) {
        return Some((seed, None));
    }
    let (seed, expanded) = choice
        .strip_prefix(&SEED_THEN_EXPANDED)?
        .split_at_checked(SEED_LEN)?;
    let expanded = expanded.strip_prefix(&EXPANDED)?;
    (expanded.len() == EXPANDED_LEN).then_some((seed, Some(expanded)))
}

impl TryFrom<PrivateKeyInfoRef<'_>> for MlDsa44Key {
    type Error = Error;

    fn try_from(info: PrivateKeyInfoRef<'_>) -> Result<Self, Error> {
        info.algorithm.assert_algorithm_oid(ML_DSA_44)?;
        if info.algorithm.parameters.is_some() {
            return Err(Error::ParametersMalformed);
        }
        let (seed, expanded) = seed_of(info.private_key.as_bytes()).ok_or(KeyError::Invalid)?;
        let seed = Seed::try_from(seed).map_err(|_| KeyError::Invalid)?;
        let key = Self::from_seed(Zeroizing::new(seed));
        if expanded.is_some_and(|expanded| !key.expands_to(expanded)) {
            return Err(KeyError::Invalid.into());
        }
        Ok(key)
    }
}

/// Saves the seed alone.
impl EncodePrivateKey for MlDsa44Key {
    fn to_pkcs8_der(&self) -> Result<SecretDocument, Error> {
        let mut choice = Zeroizing::new([0u8; SEED_ALONE.len() + SEED_LEN]);
        choice[..SEED_ALONE.len()].copy_from_slice(&SEED_ALONE);
        choice[SEED_ALONE.len()..].copy_from_slice(&self.seed);
        let algorithm = AlgorithmIdentifierRef {
            oid: ML_DSA_44,
            parameters: None,
        };
        let info = PrivateKeyInfoRef::new(algorithm, OctetStringRef::new(&*choice)?);
        Ok(SecretDocument::encode_msg(&info)?)
    }
}
