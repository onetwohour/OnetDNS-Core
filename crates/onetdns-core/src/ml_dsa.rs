//! ML-DSA (FIPS 204) for every signer and verifier in the tree: DNSSEC, TLS certificates and
//! update manifests. Signatures are pure ML-DSA with an empty context, and private keys take the
//! RFC 9881 forms.

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes,
    MlDsaParams, Seed, Signature, VerifyingKey,
};
pub use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
use zeroize::Zeroizing;

/// A parameter set and its algorithm identifier.
pub trait ParameterSet: MlDsaParams {
    /// Contents of the DER object identifier (RFC 9881).
    const OID: &'static [u8];
}

impl ParameterSet for MlDsa44 {
    const OID: &'static [u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
}

impl ParameterSet for MlDsa65 {
    const OID: &'static [u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
}

impl ParameterSet for MlDsa87 {
    const OID: &'static [u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
}

pub const fn public_key_len<P: ParameterSet>() -> usize {
    size_of::<EncodedVerifyingKey<P>>()
}

pub const fn signature_len<P: ParameterSet>() -> usize {
    size_of::<EncodedSignature<P>>()
}

const SEED_LEN: usize = 32;
/// The RFC 9881 private key holding the seed alone.
const SEED_ALONE: [u8; 2] = [0x80, SEED_LEN as u8];

/// Keeps the seed to save the key with, the expanded key so signing does not expand it again, and
/// the encoded public key, which DNSSEC needs for every signature's key tag.
pub struct SigningKey<P: ParameterSet> {
    seed: Zeroizing<Seed>,
    key: Box<ExpandedSigningKey<P>>,
    public_key: Box<[u8]>,
}

impl<P: ParameterSet> SigningKey<P> {
    /// Expands on a thread of its own with the standard stack: ml-dsa builds the whole key on the
    /// stack, and in unoptimized builds ML-DSA-87's outgrows the threads that load keys. Panics, as
    /// `std::thread::spawn` does, when no thread can be started.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let seed = Zeroizing::new(Seed::from(*seed));
        std::thread::scope(|scope| scope.spawn(|| Self::expand(seed)).join())
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    fn expand(seed: Zeroizing<Seed>) -> Self {
        let key = Box::new(ExpandedSigningKey::from_seed(&seed));
        let public_key = key.verifying_key().encode().to_vec().into_boxed_slice();
        Self {
            seed,
            key,
            public_key,
        }
    }

    /// The `privateKey` of an RFC 9881 key: the seed alone, or the seed and the expanded key it must
    /// expand to. RFC 9881 calls a key whose two halves disagree malformed. The expanded key alone
    /// carries no seed to save the key with.
    pub fn from_private_key(private_key: &[u8]) -> Option<Self> {
        let (seed, expanded) = seed_of::<P>(private_key)?;
        let key = Self::from_seed(seed.try_into().ok()?);
        expanded
            .is_none_or(|expanded| key.expands_to(expanded))
            .then_some(key)
    }

    /// The seed alone, the form RFC 9881 recommends.
    pub fn private_key(&self) -> Zeroizing<[u8; SEED_ALONE.len() + SEED_LEN]> {
        let mut out = Zeroizing::new([0u8; SEED_ALONE.len() + SEED_LEN]);
        out[..SEED_ALONE.len()].copy_from_slice(&SEED_ALONE);
        out[SEED_ALONE.len()..].copy_from_slice(&self.seed);
        out
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Hedged, as FIPS 204 recommends: a fault while signing cannot be compared with another
    /// signature over the same message. The two zero bytes open a pure ML-DSA message with an empty
    /// context.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let rnd = crate::rng::random_array::<32>();
        self.key
            .sign_internal(&[&[0, 0], message], &rnd.into())
            .encode()
            .to_vec()
    }

    fn expands_to(&self, expanded: &[u8]) -> bool {
        #[expect(
            deprecated,
            reason = "the expanded form is read only to check it against the seed"
        )]
        let ours = Zeroizing::new(self.key.to_expanded());
        ours.as_slice() == expanded
    }
}

/// The seed alone, or the seed and the expanded key that follows it.
fn seed_of<P: ParameterSet>(private_key: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    if let Some(seed) = private_key.strip_prefix(&SEED_ALONE) {
        return Some((seed, None));
    }
    let expanded_len = size_of::<ExpandedSigningKeyBytes<P>>();
    let both_len = 2 + SEED_LEN + 4 + expanded_len;
    let (seed, expanded) = private_key
        .strip_prefix(&der_header(0x30, both_len))?
        .strip_prefix(&[0x04, SEED_LEN as u8])?
        .split_at_checked(SEED_LEN)?;
    let expanded = expanded.strip_prefix(&der_header(0x04, expanded_len))?;
    (expanded.len() == expanded_len).then_some((seed, Some(expanded)))
}

/// A tag and a length DER writes in two bytes, as every expanded key's is.
fn der_header(tag: u8, len: usize) -> [u8; 4] {
    let [high, low] = u16::try_from(len)
        .expect("expanded keys are shorter than 64 KiB")
        .to_be_bytes();
    [tag, 0x82, high, low]
}

#[derive(Debug, PartialEq, Eq)]
pub enum Invalid {
    PublicKey,
    Signature,
}

pub fn verify<P: ParameterSet>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Invalid> {
    let key = EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| Invalid::PublicKey)?;
    let signature = EncodedSignature::<P>::try_from(signature)
        .ok()
        .and_then(|signature| Signature::<P>::decode(&signature))
        .ok_or(Invalid::Signature)?;
    VerifyingKey::<P>::decode(&key)
        .verify_with_context(message, &[], &signature)
        .then_some(())
        .ok_or(Invalid::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip<P: ParameterSet>(public_key_len: usize, signature_len: usize) {
        let key = SigningKey::<P>::from_seed(&[7; 32]);
        assert_eq!(key.public_key().len(), public_key_len);
        let signature = key.sign(b"message");
        assert_eq!(signature.len(), signature_len);
        assert_eq!(
            verify::<P>(key.public_key(), b"message", &signature),
            Ok(())
        );
        assert_eq!(
            verify::<P>(key.public_key(), b"massage", &signature),
            Err(Invalid::Signature)
        );
        assert_ne!(
            key.sign(b"message"),
            signature,
            "the same message must be signed with fresh randomness"
        );

        let loaded = SigningKey::<P>::from_private_key(&key.private_key()[..]).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
    }

    #[test]
    fn every_parameter_set_signs_verifies_and_saves() {
        round_trip::<MlDsa44>(1312, 2420);
        round_trip::<MlDsa65>(1952, 3309);
        round_trip::<MlDsa87>(2592, 4627);
    }

    #[test]
    fn lengths_are_checked_before_verifying() {
        let key = SigningKey::<MlDsa44>::from_seed(&[8; 32]);
        let signature = key.sign(b"m");
        assert_eq!(
            verify::<MlDsa44>(&key.public_key()[1..], b"m", &signature),
            Err(Invalid::PublicKey)
        );
        assert_eq!(
            verify::<MlDsa44>(key.public_key(), b"m", &signature[1..]),
            Err(Invalid::Signature)
        );
        assert_eq!(
            verify::<MlDsa65>(key.public_key(), b"m", &signature),
            Err(Invalid::PublicKey)
        );
    }

    /// The seed and the expanded key, as OpenSSL writes them by default.
    fn both(seed: &[u8; 32], expanded: &[u8]) -> Vec<u8> {
        [
            &der_header(0x30, 2 + 32 + 4 + expanded.len())[..],
            &[0x04, 0x20],
            seed,
            &der_header(0x04, expanded.len()),
            expanded,
        ]
        .concat()
    }

    fn expanded<P: ParameterSet>(seed: &[u8; 32]) -> Vec<u8> {
        #[expect(deprecated, reason = "the RFC 9881 form with both halves")]
        let expanded = ExpandedSigningKey::<P>::from_seed(&Seed::from(*seed)).to_expanded();
        expanded.to_vec()
    }

    fn private_key_forms<P: ParameterSet>() {
        let seed = [9u8; 32];
        let key = SigningKey::<P>::from_seed(&seed);
        let expanded = expanded::<P>(&seed);
        let load = |private_key: &[u8]| {
            SigningKey::<P>::from_private_key(private_key).map(|key| key.public_key().to_vec())
        };
        assert_eq!(
            load(&both(&seed, &expanded)),
            Some(key.public_key().to_vec())
        );
        let mut mismatched = expanded.clone();
        mismatched[expanded.len() - 1] ^= 1;
        assert_eq!(
            load(&both(&seed, &mismatched)),
            None,
            "an expanded key its seed does not expand to"
        );
        let both = both(&seed, &expanded);
        assert_eq!(load(&both[..both.len() - 1]), None, "a truncated key");
        assert_eq!(
            load(&[&der_header(0x04, expanded.len())[..], &expanded].concat()),
            None,
            "the expanded key alone"
        );
        assert_eq!(load(&key.private_key()[..33]), None, "a short seed");
    }

    #[test]
    fn private_keys_load_only_with_a_seed_their_expanded_key_agrees_with() {
        private_key_forms::<MlDsa44>();
        private_key_forms::<MlDsa65>();
        private_key_forms::<MlDsa87>();
    }
}
