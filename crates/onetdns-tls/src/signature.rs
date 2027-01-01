use onetdns_core::ml_dsa;
use onetdns_core::rsa::{verify_pkcs1, verify_pss, RsaError, RsaHash};

use crate::der::{self, Der};
use crate::msg::consts;
use crate::TlsError;

pub fn verify_signature(
    scheme: u16,
    public_key: &[u8],
    content: &[u8],
    signature: &[u8],
) -> Result<(), TlsError> {
    match scheme {
        consts::ED25519 => verify_ed25519(public_key, content, signature),
        consts::MLDSA44 => verify_ml_dsa::<ml_dsa::MlDsa44>(public_key, content, signature),
        consts::MLDSA65 => verify_ml_dsa::<ml_dsa::MlDsa65>(public_key, content, signature),
        consts::MLDSA87 => verify_ml_dsa::<ml_dsa::MlDsa87>(public_key, content, signature),
        consts::ECDSA_SECP256R1_SHA256 => verify_ecdsa_p256(public_key, content, signature),
        consts::ECDSA_SECP384R1_SHA384 => verify_ecdsa_p384(public_key, content, signature),
        consts::RSA_PSS_RSAE_SHA256 => verify_rsa_pss_sha256(public_key, content, signature),
        consts::RSA_PSS_RSAE_SHA384 => verify_rsa_pss_sha384(public_key, content, signature),
        consts::RSA_PSS_RSAE_SHA512 => verify_rsa_pss_sha512(public_key, content, signature),
        consts::RSA_PKCS1_SHA256 => verify_rsa_pkcs1_sha256(public_key, content, signature),
        consts::RSA_PKCS1_SHA384 => verify_rsa_pkcs1_sha384(public_key, content, signature),
        consts::RSA_PKCS1_SHA512 => verify_rsa_pkcs1_sha512(public_key, content, signature),
        other => Err(TlsError::UnsupportedSig(other)),
    }
}

fn verify_ed25519(pk: &[u8], content: &[u8], sig: &[u8]) -> Result<(), TlsError> {
    let pk: [u8; 32] = pk.try_into().map_err(|_| TlsError::BadCert)?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|_| TlsError::BadCert)?;
    let sig: [u8; 64] = sig.try_into().map_err(|_| TlsError::BadSignature)?;
    vk.verify_strict(content, &ed25519_dalek::Signature::from_bytes(&sig))
        .map_err(|_| TlsError::BadSignature)
}

/// RFC 9881: pure, with an empty context.
fn verify_ml_dsa<P: ml_dsa::ParameterSet>(
    pk: &[u8],
    content: &[u8],
    sig: &[u8],
) -> Result<(), TlsError> {
    ml_dsa::verify::<P>(pk, content, sig).map_err(|invalid| match invalid {
        ml_dsa::Invalid::PublicKey => TlsError::BadCert,
        ml_dsa::Invalid::Signature => TlsError::BadSignature,
    })
}

fn verify_ecdsa_p256(pk: &[u8], content: &[u8], sig: &[u8]) -> Result<(), TlsError> {
    use p256::ecdsa::signature::Verifier;
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(pk).map_err(|_| TlsError::BadCert)?;
    let sig = p256::ecdsa::Signature::from_der(sig).map_err(|_| TlsError::BadSignature)?;
    vk.verify(content, &sig).map_err(|_| TlsError::BadSignature)
}

fn verify_ecdsa_p384(pk: &[u8], content: &[u8], sig: &[u8]) -> Result<(), TlsError> {
    use p384::ecdsa::signature::Verifier;
    let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(pk).map_err(|_| TlsError::BadCert)?;
    let sig = p384::ecdsa::Signature::from_der(sig).map_err(|_| TlsError::BadSignature)?;
    vk.verify(content, &sig).map_err(|_| TlsError::BadSignature)
}

/// Only canonical forms, or one key could have several fingerprints.
pub(crate) fn rsa_public_key_components(key: &[u8]) -> Result<(&[u8], &[u8]), TlsError> {
    fn positive_integer(raw: &[u8]) -> Result<&[u8], TlsError> {
        let (&first, rest) = raw.split_first().ok_or(TlsError::BadCert)?;
        if first == 0 {
            let (&next, _) = rest.split_first().ok_or(TlsError::BadCert)?;
            if next & 0x80 == 0 {
                return Err(TlsError::BadCert);
            }
            Ok(rest)
        } else if first & 0x80 != 0 {
            Err(TlsError::BadCert)
        } else {
            Ok(raw)
        }
    }

    let mut outer = Der::new(key);
    let mut sequence = Der::new(outer.expect(der::SEQUENCE)?);
    if !outer.is_empty() {
        return Err(TlsError::BadCert);
    }
    let modulus = positive_integer(sequence.expect(der::INTEGER)?)?;
    let exponent = positive_integer(sequence.expect(der::INTEGER)?)?;
    if !sequence.is_empty()
        || modulus.len() < 256
        || modulus.len() > 1024
        || (modulus.len() == 256 && modulus[0] & 0x80 == 0)
        || modulus.last().is_none_or(|byte| byte & 1 == 0)
        || exponent.len() > 5
    {
        return Err(TlsError::BadCert);
    }
    let exponent_value = exponent
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    // 3 is still used by older roots such as Go Daddy Class 2.
    if !(3..=(1u64 << 33) - 1).contains(&exponent_value) || exponent_value & 1 == 0 {
        return Err(TlsError::BadCert);
    }
    Ok((modulus, exponent))
}

macro_rules! rsa_verify {
    ($name:ident, $verify:path, $hash:expr) => {
        fn $name(pk: &[u8], content: &[u8], sig: &[u8]) -> Result<(), TlsError> {
            let (n, e) = rsa_public_key_components(pk)?;
            $verify($hash, n, e, content, sig).map_err(|err| match err {
                RsaError::BadKey => TlsError::BadCert,
                RsaError::BadSignature => TlsError::BadSignature,
            })
        }
    };
}
rsa_verify!(verify_rsa_pss_sha256, verify_pss, RsaHash::Sha256);
rsa_verify!(verify_rsa_pss_sha384, verify_pss, RsaHash::Sha384);
rsa_verify!(verify_rsa_pss_sha512, verify_pss, RsaHash::Sha512);
rsa_verify!(verify_rsa_pkcs1_sha256, verify_pkcs1, RsaHash::Sha256);
rsa_verify!(verify_rsa_pkcs1_sha384, verify_pkcs1, RsaHash::Sha384);
rsa_verify!(verify_rsa_pkcs1_sha512, verify_pkcs1, RsaHash::Sha512);

#[cfg(test)]
#[path = "../tests/unit/signature.rs"]
mod tests;
