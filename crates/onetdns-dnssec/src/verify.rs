//! One signature or digest against one key: the algorithms, the key and signature formats,
//! and the validity period.

use onetdns_proto::{Name, Record};

use crate::canonical::{canonical_name_into, canonical_rdata};
use crate::p256fast;
use crate::records::{digest, ds_digest_input, Dnskey, Ds, Rrsig};
use crate::DnssecError;

/// The signed data is the RRSIG header and the canonical RRset: lowercase owner, original TTL,
/// RDATA order. This runs the public-key operation, so callers must cap the attempts.
pub fn verify_rrsig(rrset: &[Record], rrsig: &Rrsig, key: &Dnskey) -> Result<(), DnssecError> {
    let first = validate_rrset_shape(rrset)?;
    if rrsig.algorithm != key.algorithm || !rrsig_applies_to_rrset(rrsig, first) {
        return Err(DnssecError::Invalid);
    }
    verify_rrsig_crypto(rrset, rrsig, key)
}

pub(crate) fn validate_rrset_shape(rrset: &[Record]) -> Result<&Record, DnssecError> {
    let Some(first) = rrset.first() else {
        return Err(DnssecError::Invalid);
    };
    if rrset.iter().any(|record| {
        record.rtype != first.rtype
            || record.class != first.class
            || !record.name.eq_ignore_case(&first.name)
    }) {
        return Err(DnssecError::Invalid);
    }
    Ok(first)
}

/// Cheap checks before any public-key operation.
pub(crate) fn rrsig_applies_to_rrset(rrsig: &Rrsig, first: &Record) -> bool {
    rrsig.type_covered == first.rtype.0
        && usize::from(rrsig.labels) <= first.name.num_labels()
        && first.name.ends_with_ignore_case(&rrsig.signer)
}

pub(crate) fn signature_algorithm_supported(algorithm: u8) -> bool {
    matches!(algorithm, 8 | 10 | 13 | 14 | 15 | 18)
}

/// ML-DSA-44.
pub(crate) fn is_post_quantum(algorithm: u8) -> bool {
    algorithm == 18
}

/// The public-key operation for one candidate that passed the structural checks.
pub(crate) fn verify_rrsig_crypto(
    rrset: &[Record],
    rrsig: &Rrsig,
    key: &Dnskey,
) -> Result<(), DnssecError> {
    let data = signed_data(rrsig, rrset);
    match key.algorithm {
        8 => verify_rsa(&key.public_key, &data, &rrsig.signature, false),
        10 => verify_rsa(&key.public_key, &data, &rrsig.signature, true),
        13 => verify_ecdsa_p256(&key.public_key, &data, &rrsig.signature),
        14 => verify_ecdsa_p384(&key.public_key, &data, &rrsig.signature),
        15 => verify_ed25519(&key.public_key, &data, &rrsig.signature),
        18 => verify_ml_dsa_44(&key.public_key, &data, &rrsig.signature),
        other => Err(DnssecError::Unsupported(other)),
    }
}

pub fn verify_ds(ds: &Ds, key: &Dnskey, owner: &Name) -> Result<(), DnssecError> {
    if ds.key_tag != key.key_tag() || ds.algorithm != key.algorithm {
        return Err(DnssecError::Invalid);
    }
    let input = ds_digest_input(key, owner);
    let digest = digest(ds.digest_type, &input)?;
    if digest == ds.digest {
        Ok(())
    } else {
        Err(DnssecError::BadDigest)
    }
}

fn verify_ed25519(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), DnssecError> {
    let pk: [u8; 32] = pubkey.try_into().map_err(|_| DnssecError::BadKey)?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|_| DnssecError::BadKey)?;
    let sigb: [u8; 64] = sig.try_into().map_err(|_| DnssecError::BadSignature)?;
    let signature = ed25519_dalek::Signature::from_bytes(&sigb);
    vk.verify_strict(msg, &signature)
        .map_err(|_| DnssecError::BadSignature)
}

/// Pure ML-DSA with an empty context.
fn verify_ml_dsa_44(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), DnssecError> {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
    let pk = EncodedVerifyingKey::<MlDsa44>::try_from(pubkey).map_err(|_| DnssecError::BadKey)?;
    let sig = EncodedSignature::<MlDsa44>::try_from(sig).map_err(|_| DnssecError::BadSignature)?;
    let sig = Signature::<MlDsa44>::decode(&sig).ok_or(DnssecError::BadSignature)?;
    if VerifyingKey::<MlDsa44>::decode(&pk).verify_with_context(msg, &[], &sig) {
        Ok(())
    } else {
        Err(DnssecError::BadSignature)
    }
}

fn verify_ecdsa_p256(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), DnssecError> {
    if pubkey.len() != 64 {
        return Err(DnssecError::BadKey);
    }
    let digest: [u8; 32] = {
        use sha2::Digest as _;
        sha2::Sha256::digest(msg).into()
    };

    p256fast::verify(pubkey, &digest, sig).map_err(|()| DnssecError::BadSignature)
}

/// The modulus floor is below TLS's, since org, nl and other zones still sign with 1024-bit ZSKs.
fn verify_rsa(pubkey: &[u8], msg: &[u8], sig: &[u8], sha512: bool) -> Result<(), DnssecError> {
    use onetdns_core::rsa::{verify_pkcs1_min_bits, RsaError, RsaHash, MIN_MODULUS_BITS_DNSSEC};
    let (e, n) = parse_rfc3110(pubkey).ok_or(DnssecError::BadKey)?;
    let hash = if sha512 {
        RsaHash::Sha512
    } else {
        RsaHash::Sha256
    };
    verify_pkcs1_min_bits(hash, n, e, msg, sig, MIN_MODULUS_BITS_DNSSEC).map_err(|err| match err {
        RsaError::BadKey => DnssecError::BadKey,
        RsaError::BadSignature => DnssecError::BadSignature,
    })
}

/// 1024 bits. org, nl and other zones still sign with 1024-bit ZSKs; a 2048-bit floor as in TLS
/// would make them all bogus. Raising this breaks every zone that signs at that size.
const MIN_RSA_MODULUS_BYTES: usize = 128;

/// RFC 3110: an exponent length that does not fit one byte comes as 0 and two bytes. A zero length
/// or one past the end is rejected.
fn parse_rfc3110(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if raw.is_empty() {
        return None;
    }
    let (explen, rest) = if raw[0] == 0 {
        if raw.len() < 3 {
            return None;
        }
        let len = u16::from_be_bytes([raw[1], raw[2]]) as usize;
        if len < 256 {
            return None;
        }
        (len, &raw[3..])
    } else {
        (raw[0] as usize, &raw[1..])
    };
    if explen == 0 || rest.len() <= explen || rest[0] == 0 || rest[explen] == 0 {
        return None;
    }
    let e = &rest[..explen];
    let n = &rest[explen..];
    if e.len() > 5
        || n.len() < MIN_RSA_MODULUS_BYTES
        || n.len() > 1024
        || n[0] == 0
        || n.last().is_none_or(|byte| byte & 1 == 0)
    {
        return None;
    }
    let exponent = e
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    if !(3..=(1u64 << 33) - 1).contains(&exponent) || exponent & 1 == 0 {
        return None;
    }
    Some((e, n))
}

fn verify_ecdsa_p384(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), DnssecError> {
    use p384::ecdsa::signature::Verifier;
    if pubkey.len() != 96 {
        return Err(DnssecError::BadKey);
    }
    let mut sec1 = Vec::with_capacity(97);
    sec1.push(0x04);
    sec1.extend_from_slice(pubkey);
    let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| DnssecError::BadKey)?;
    let signature =
        p384::ecdsa::Signature::from_slice(sig).map_err(|_| DnssecError::BadSignature)?;
    vk.verify(msg, &signature)
        .map_err(|_| DnssecError::BadSignature)
}

/// RFC 1982 serial comparison. A plain comparison would treat a wrapped time as forever past and
/// every signature as expired.
fn serial_le(a: u32, b: u32) -> bool {
    b.wrapping_sub(a) < 0x8000_0000
}

/// Also honours the global accept-expired setting.
pub fn rrsig_time_valid(rrsig: &Rrsig, now: u32) -> bool {
    rrsig_time_valid_accepting(rrsig, now, false)
}

/// `accept_expired` passes expired signatures; it is a stopgap for bad clocks and does not stop
/// replay.
pub fn rrsig_time_valid_accepting(rrsig: &Rrsig, now: u32, accept_expired: bool) -> bool {
    serial_le(rrsig.inception, now) && (accept_expired || serial_le(now, rrsig.expiration))
}

/// For machines with badly wrong clocks; it weakens the defense.
static ACCEPT_EXPIRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// An escape hatch for hosts without clock sync: expired, long-revoked signatures pass. Not for
/// production.
pub fn set_accept_expired(v: bool) {
    ACCEPT_EXPIRED.store(v, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn accept_expired_now() -> bool {
    ACCEPT_EXPIRED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The algorithms `verify_rrsig` supports, with digests 2 and 4. SHA-1 is excluded for its
/// collisions. A delegation with only unsupported DS records is Insecure, not Bogus.
pub fn ds_is_supported(ds: &Ds) -> bool {
    signature_algorithm_supported(ds.algorithm) && matches!(ds.digest_type, 2 | 4)
}

/// RFC 4034 signed data, byte-identical for signer and validator: lowercase owner, RDATA in
/// canonical order, the RRSIG's original TTL rather than the received one, and type_covered as
/// the type.
pub fn signed_data(rrsig: &Rrsig, rrset: &[Record]) -> Vec<u8> {
    let mut out = Vec::new();

    out.extend_from_slice(&rrsig.type_covered.to_be_bytes());
    out.push(rrsig.algorithm);
    out.push(rrsig.labels);
    out.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
    out.extend_from_slice(&rrsig.expiration.to_be_bytes());
    out.extend_from_slice(&rrsig.inception.to_be_bytes());
    out.extend_from_slice(&rrsig.key_tag.to_be_bytes());
    canonical_name_into(&rrsig.signer, &mut out);

    let mut items: Vec<(Vec<u8>, &Record)> = rrset
        .iter()
        .map(|r| (canonical_rdata(&r.rdata), r))
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));

    for (crdata, rec) in &items {
        let owner = owner_for_signing(&rec.name, rrsig.labels);
        canonical_name_into(&owner, &mut out);
        out.extend_from_slice(&rrsig.type_covered.to_be_bytes());
        out.extend_from_slice(&rec.class.0.to_be_bytes());
        out.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
        out.extend_from_slice(&(crdata.len() as u16).to_be_bytes());
        out.extend_from_slice(crdata);
    }
    out
}

/// Fewer RRSIG labels than the name means wildcard expansion, and the signature covers
/// `*.<encloser>`. On failure the name is returned unchanged and validation fails closed.
pub(crate) fn owner_for_signing(name: &Name, labels: u8) -> Name {
    let labels = labels as usize;
    if name.num_labels() > labels {
        let suffix = name.suffix(labels);
        let mut owner_labels = Vec::with_capacity(suffix.labels().len() + 1);
        owner_labels.push(b"*".to_vec());
        owner_labels.extend(suffix.labels().map(<[u8]>::to_vec));
        Name::from_labels(owner_labels).unwrap_or_else(|_| name.clone())
    } else {
        name.clone()
    }
}

#[cfg(test)]
mod tests;
