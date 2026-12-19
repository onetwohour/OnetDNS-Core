//! Key and signature algorithms: the AlgorithmIdentifiers this side reads, which TLS
//! signature schemes each key allows, and the checks on RSA keys and RSASSA-PSS parameters.

use onetdns_core::ml_dsa::{self, MlDsa44, MlDsa65, MlDsa87, ParameterSet};

use crate::der::{self, Der};
use crate::msg::consts;
use crate::TlsError;

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
/// A key exchange key; it cannot sign.
const OID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// The curve comes separately as a parameter.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_EC_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_EC_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_SHA512_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
/// Hash and salt come as parameters.
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_HASH_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_HASH_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_HASH_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyAlgorithm {
    Ed25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    X25519,
    EcP256,
    EcP384,
    RsaEncryption,
    RsaPss { scheme: u16 },
}

impl PublicKeyAlgorithm {
    /// Without this check, an RSA key could verify an ECDSA signature and similar confusions.
    pub fn allows_signature_scheme(self, scheme: u16) -> bool {
        match self {
            PublicKeyAlgorithm::Ed25519 => scheme == consts::ED25519,
            PublicKeyAlgorithm::MlDsa44 => scheme == consts::MLDSA44,
            PublicKeyAlgorithm::MlDsa65 => scheme == consts::MLDSA65,
            PublicKeyAlgorithm::MlDsa87 => scheme == consts::MLDSA87,
            PublicKeyAlgorithm::X25519 => false,
            PublicKeyAlgorithm::EcP256 => scheme == consts::ECDSA_SECP256R1_SHA256,
            PublicKeyAlgorithm::EcP384 => scheme == consts::ECDSA_SECP384R1_SHA384,
            PublicKeyAlgorithm::RsaEncryption => matches!(
                scheme,
                consts::RSA_PSS_RSAE_SHA256
                    | consts::RSA_PSS_RSAE_SHA384
                    | consts::RSA_PSS_RSAE_SHA512
                    | consts::RSA_PKCS1_SHA256
                    | consts::RSA_PKCS1_SHA384
                    | consts::RSA_PKCS1_SHA512
            ),
            PublicKeyAlgorithm::RsaPss { scheme: required } => scheme == required,
        }
    }
}

pub(super) fn public_key_algorithm_from_algid(
    algid: &[u8],
) -> Result<PublicKeyAlgorithm, TlsError> {
    let mut d = Der::new(algid);
    let oid = d.expect(der::OID)?;
    let algorithm = match oid {
        x if x == OID_ED25519 => PublicKeyAlgorithm::Ed25519,
        x if x == MlDsa44::OID => PublicKeyAlgorithm::MlDsa44,
        x if x == MlDsa65::OID => PublicKeyAlgorithm::MlDsa65,
        x if x == MlDsa87::OID => PublicKeyAlgorithm::MlDsa87,
        x if x == OID_X25519 => PublicKeyAlgorithm::X25519,
        x if x == OID_EC_PUBLIC_KEY => {
            let curve = d.expect(der::OID)?;
            if curve == OID_EC_P256 {
                PublicKeyAlgorithm::EcP256
            } else if curve == OID_EC_P384 {
                PublicKeyAlgorithm::EcP384
            } else {
                return Err(TlsError::BadCert);
            }
        }
        x if x == OID_RSA_ENCRYPTION => {
            d.end_with_optional_null()?;
            PublicKeyAlgorithm::RsaEncryption
        }
        x if x == OID_RSA_PSS => {
            let scheme = pss_scheme_from_params(&mut d)?;
            if scheme == 0 {
                return Err(TlsError::BadCert);
            }
            PublicKeyAlgorithm::RsaPss { scheme }
        }
        _ => return Err(TlsError::BadCert),
    };
    if !d.is_empty() {
        return Err(TlsError::BadCert);
    }
    Ok(algorithm)
}

pub(super) fn public_key_encoding_valid(algorithm: PublicKeyAlgorithm, key: &[u8]) -> bool {
    match algorithm {
        PublicKeyAlgorithm::Ed25519 | PublicKeyAlgorithm::X25519 => key.len() == 32,
        PublicKeyAlgorithm::MlDsa44 => key.len() == ml_dsa::public_key_len::<MlDsa44>(),
        PublicKeyAlgorithm::MlDsa65 => key.len() == ml_dsa::public_key_len::<MlDsa65>(),
        PublicKeyAlgorithm::MlDsa87 => key.len() == ml_dsa::public_key_len::<MlDsa87>(),
        PublicKeyAlgorithm::EcP256 => p256::PublicKey::from_sec1_bytes(key).is_ok(),
        PublicKeyAlgorithm::EcP384 => p384::PublicKey::from_sec1_bytes(key).is_ok(),
        PublicKeyAlgorithm::RsaEncryption | PublicKeyAlgorithm::RsaPss { .. } => {
            rsa_public_key_components(key).is_ok()
        }
    }
}

/// Only canonical encodings: allowing forms such as integers with leading zeros would let one key
/// have several encodings with different fingerprints.
pub(crate) fn rsa_public_key_components(key: &[u8]) -> Result<(&[u8], &[u8]), TlsError> {
    /// Strips the sign byte but rejects non-canonical forms.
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
    // Exponent 3 is still used by older roots such as Go Daddy Class 2. `onetdns_core::rsa`, which
    // verifies those signatures, rebuilds the whole EM and compares it, so a small exponent offers
    // no forgery path.
    if !(3..=(1u64 << 33) - 1).contains(&exponent_value) || exponent_value & 1 == 0 {
        return Err(TlsError::BadCert);
    }
    Ok((modulus, exponent))
}

pub fn scheme_from_sig_algid(algid: &[u8]) -> Result<u16, TlsError> {
    let mut d = Der::new(algid);
    let oid = d.expect(der::OID)?;
    let scheme = match oid {
        x if x == OID_ED25519 => consts::ED25519,
        x if x == MlDsa44::OID => consts::MLDSA44,
        x if x == MlDsa65::OID => consts::MLDSA65,
        x if x == MlDsa87::OID => consts::MLDSA87,
        x if x == OID_ECDSA_SHA256 => consts::ECDSA_SECP256R1_SHA256,
        x if x == OID_ECDSA_SHA384 => consts::ECDSA_SECP384R1_SHA384,
        x if x == OID_SHA256_RSA => {
            d.end_with_optional_null()?;
            consts::RSA_PKCS1_SHA256
        }
        x if x == OID_SHA384_RSA => {
            d.end_with_optional_null()?;
            consts::RSA_PKCS1_SHA384
        }
        x if x == OID_SHA512_RSA => {
            d.end_with_optional_null()?;
            consts::RSA_PKCS1_SHA512
        }
        x if x == OID_RSA_PSS => pss_scheme_from_params(&mut d)?,
        // The parameters of a scheme that will not be verified are not interpreted, but they must
        // still be whole DER: a certificate with uninterpreted bytes left over is rejected.
        _ => {
            while !d.is_empty() {
                d.next()?;
            }
            0
        }
    };
    if !d.is_empty() {
        return Err(TlsError::BadCert);
    }
    Ok(scheme)
}

/// The hash, mask function, and salt length must agree.
fn pss_scheme_from_params(d: &mut Der) -> Result<u16, TlsError> {
    let params = d.expect(der::SEQUENCE)?;
    let mut p = Der::new(params);
    let mut hash_oid: Option<Vec<u8>> = None;
    let mut mgf_hash_oid: Option<Vec<u8>> = None;
    let mut salt_len: Option<u32> = None;
    let mut trailer: u32 = 1;
    let mut seen = [false; 4];

    while !p.is_empty() {
        let f = p.next()?;
        let index = match f.tag {
            t if t == der::context(0) => 0,
            t if t == der::context(1) => 1,
            t if t == der::context(2) => 2,
            t if t == der::context(3) => 3,
            _ => return Err(TlsError::BadCert),
        };
        if seen[index] {
            return Err(TlsError::BadCert);
        }
        seen[index] = true;
        match index {
            0 => hash_oid = Some(parse_hash_algid(f.value)?.to_vec()),
            1 => {
                let alg = Der::new(f.value).expect(der::SEQUENCE)?;
                let mut a = Der::new(alg);
                if a.expect(der::OID)? != OID_MGF1 {
                    return Err(TlsError::BadCert);
                }
                let params = a.expect(der::SEQUENCE)?;
                if !a.is_empty() {
                    return Err(TlsError::BadCert);
                }
                mgf_hash_oid = Some(parse_hash_algid_content(params)?.to_vec());
            }
            2 => {
                let value = Der::new(f.value).expect(der::INTEGER)?;
                salt_len = Some(der::uint_value(value)?);
            }
            3 => {
                let value = Der::new(f.value).expect(der::INTEGER)?;
                trailer = der::uint_value(value)?;
            }
            _ => unreachable!(),
        }
    }

    let Some(hash_oid) = hash_oid else {
        return Ok(0);
    };
    let Some(mgf_hash_oid) = mgf_hash_oid else {
        return Ok(0);
    };
    if hash_oid != mgf_hash_oid || trailer != 1 {
        return Ok(0);
    }
    let (scheme, required_salt) = if hash_oid == OID_HASH_SHA256 {
        (consts::RSA_PSS_RSAE_SHA256, 32)
    } else if hash_oid == OID_HASH_SHA384 {
        (consts::RSA_PSS_RSAE_SHA384, 48)
    } else if hash_oid == OID_HASH_SHA512 {
        (consts::RSA_PSS_RSAE_SHA512, 64)
    } else {
        return Ok(0);
    };
    if salt_len != Some(required_salt) {
        return Ok(0);
    }
    Ok(scheme)
}

fn parse_hash_algid(algid: &[u8]) -> Result<&[u8], TlsError> {
    let mut outer = Der::new(algid);
    let alg = outer.expect(der::SEQUENCE)?;
    if !outer.is_empty() {
        return Err(TlsError::BadCert);
    }
    parse_hash_algid_content(alg)
}

fn parse_hash_algid_content(alg: &[u8]) -> Result<&[u8], TlsError> {
    let mut d = Der::new(alg);
    let oid = d.expect(der::OID)?;
    d.end_with_optional_null()?;
    Ok(oid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pss_scheme_requires_matching_hash_mgf_and_salt() {
        let algid = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0,
            0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
            0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
            0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
            0x02, 0x02, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x30,
        ];
        assert_eq!(
            scheme_from_sig_algid(&algid).unwrap(),
            consts::RSA_PSS_RSAE_SHA384
        );

        let mut wrong_salt = algid;
        *wrong_salt.last_mut().unwrap() = 0x20;
        assert_eq!(scheme_from_sig_algid(&wrong_salt).unwrap(), 0);
    }

    #[test]
    /// Otherwise schemes get confused.
    fn public_key_algorithm_restricts_signature_schemes() {
        assert!(PublicKeyAlgorithm::Ed25519.allows_signature_scheme(consts::ED25519));
        assert!(!PublicKeyAlgorithm::X25519.allows_signature_scheme(consts::ED25519));
        assert!(!PublicKeyAlgorithm::EcP256.allows_signature_scheme(consts::ECDSA_SECP384R1_SHA384));
        assert!(PublicKeyAlgorithm::RsaPss {
            scheme: consts::RSA_PSS_RSAE_SHA256,
        }
        .allows_signature_scheme(consts::RSA_PSS_RSAE_SHA256));
        assert!(!PublicKeyAlgorithm::RsaPss {
            scheme: consts::RSA_PSS_RSAE_SHA256,
        }
        .allows_signature_scheme(consts::RSA_PKCS1_SHA256));
    }

    #[test]
    fn rsa_public_key_der_is_canonical_and_meets_security_floor() {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 128 {
                out.push(body.len() as u8);
            } else {
                out.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
            }
            out.extend_from_slice(body);
            out
        }
        fn key(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
            let mut body = tlv(der::INTEGER, modulus);
            body.extend_from_slice(&tlv(der::INTEGER, exponent));
            tlv(der::SEQUENCE, &body)
        }

        let mut modulus = vec![0u8; 257];
        modulus[1] = 0x80;
        modulus[256] = 1;
        let valid = key(&modulus, &[1, 0, 1]);
        let (n, e) = rsa_public_key_components(&valid).unwrap();
        assert_eq!(n.len(), 256);
        assert_eq!(e, &[1, 0, 1]);

        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(rsa_public_key_components(&trailing).is_err());

        let mut short_modulus = vec![0x7f; 256];
        short_modulus[255] = 1;
        assert!(rsa_public_key_components(&key(&short_modulus, &[1, 0, 1])).is_err());

        let mut even_modulus = modulus.clone();
        even_modulus[256] = 2;
        assert!(rsa_public_key_components(&key(&even_modulus, &[1, 0, 1])).is_err());
        assert!(rsa_public_key_components(&key(&modulus, &[3])).is_ok());
        assert!(rsa_public_key_components(&key(&modulus, &[1])).is_err());
        assert!(rsa_public_key_components(&key(&modulus, &[0, 1, 0, 1])).is_err());

        let mut negative_modulus = modulus[1..].to_vec();
        negative_modulus[0] = 0x80;
        assert!(rsa_public_key_components(&key(&negative_modulus, &[1, 0, 1])).is_err());
    }

    #[test]
    /// Bytes left unread would let verifiers read one certificate differently.
    fn algorithm_identifiers_leave_nothing_unread() {
        let algid = |oid: &[u8], params: &[u8]| {
            let mut out = vec![der::OID, oid.len() as u8];
            out.extend_from_slice(oid);
            out.extend_from_slice(params);
            out
        };
        let null: &[u8] = &[der::NULL, 0x00];
        let two_nulls: &[u8] = &[der::NULL, 0x00, der::NULL, 0x00];

        let key = |oid: &[u8], params: &[u8]| public_key_algorithm_from_algid(&algid(oid, params));
        assert_eq!(key(OID_ED25519, &[]), Ok(PublicKeyAlgorithm::Ed25519));
        assert!(key(OID_ED25519, null).is_err());
        let p256 = algid(OID_EC_P256, &[]);
        assert_eq!(
            key(OID_EC_PUBLIC_KEY, &p256),
            Ok(PublicKeyAlgorithm::EcP256)
        );
        assert!(key(OID_EC_PUBLIC_KEY, &[p256.as_slice(), null].concat()).is_err());
        assert!(key(OID_EC_PUBLIC_KEY, &algid(OID_ED25519, &[])).is_err());
        assert_eq!(
            key(OID_RSA_ENCRYPTION, &[]),
            Ok(PublicKeyAlgorithm::RsaEncryption)
        );
        assert_eq!(
            key(OID_RSA_ENCRYPTION, null),
            Ok(PublicKeyAlgorithm::RsaEncryption)
        );
        assert!(key(OID_RSA_ENCRYPTION, two_nulls).is_err());

        let scheme = |oid: &[u8], params: &[u8]| scheme_from_sig_algid(&algid(oid, params));
        assert_eq!(scheme(OID_ED25519, &[]), Ok(consts::ED25519));
        assert!(scheme(OID_ED25519, null).is_err());
        assert_eq!(scheme(OID_SHA256_RSA, &[]), Ok(consts::RSA_PKCS1_SHA256));
        assert_eq!(scheme(OID_SHA256_RSA, null), Ok(consts::RSA_PKCS1_SHA256));
        assert!(scheme(OID_SHA256_RSA, two_nulls).is_err());
        // A scheme this side cannot verify still has to be whole DER.
        let unknown = [0x2a, 0x03, 0x04];
        assert_eq!(scheme(&unknown, two_nulls), Ok(0));
        assert!(scheme(&unknown, &[der::NULL]).is_err());
    }
}
