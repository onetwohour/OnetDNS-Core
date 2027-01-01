use std::fmt;

use onetdns_core::ml_dsa::{self, MlDsa44, MlDsa65, MlDsa87, ParameterSet};
use onetdns_core::pem;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cert::{
    certificate_chain_is_valid, certificate_message, certificate_verify_content, CertificateVerify,
};
use crate::der::{self, Der};
use crate::handshake::{HandshakeMsg, HandshakeType};
use crate::msg::consts::*;
use crate::x509::X509;

pub(crate) type Sign = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// A certificate chain and the private key of its first certificate.
pub struct Identity {
    pub(crate) chain: Vec<Vec<u8>>,
    pub(crate) message: HandshakeMsg,
    pub(crate) scheme: u16,
    sign: Sign,
    seed: Zeroizing<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    NoCertificate,
    BadCertificate,
    BadKey,
    Mismatch,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoCertificate => "There is no certificate in the PEM data",
            Self::BadCertificate => "The certificate chain is corrupted or not supported",
            Self::BadKey => {
                "Could not read the private key; ECDSA P-256 or ML-DSA in PKCS#8 is required"
            }
            Self::Mismatch => "The private key does not match the certificate",
        })
    }
}

impl std::error::Error for IdentityError {}

impl Identity {
    pub fn from_pem(certificates: &[u8], key: &[u8]) -> Result<Self, IdentityError> {
        let chain: Option<Vec<_>> = pem::certificates(certificates).collect();
        let chain = chain.ok_or(IdentityError::BadCertificate)?;
        if chain.is_empty() {
            return Err(IdentityError::NoCertificate);
        }
        Self::matching(chain, Key::from_pem(key))
    }

    pub fn from_pkcs8(chain: Vec<Vec<u8>>, key: &[u8]) -> Result<Self, IdentityError> {
        Self::matching(chain, Key::from_pkcs8(key))
    }

    fn matching(chain: Vec<Vec<u8>>, key: Option<Key>) -> Result<Self, IdentityError> {
        if !certificate_chain_is_valid(&chain) {
            return Err(IdentityError::BadCertificate);
        }
        let leaf = X509::parse(&chain[0]).map_err(|_| IdentityError::BadCertificate)?;
        let key = key.ok_or(IdentityError::BadKey)?;
        if leaf.public_key != key.public {
            return Err(IdentityError::Mismatch);
        }
        Ok(Self::new(chain, key))
    }

    pub(crate) fn of_p256(chain: Vec<Vec<u8>>, secret: p256::SecretKey) -> Self {
        Self::new(chain, Key::p256(secret))
    }

    pub(crate) fn new(chain: Vec<Vec<u8>>, key: Key) -> Self {
        Self {
            message: certificate_message(&chain),
            chain,
            scheme: key.scheme,
            sign: key.sign,
            seed: key.seed,
        }
    }

    pub fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    pub fn scheme(&self) -> u16 {
        self.scheme
    }

    pub fn sign(&self, content: &[u8]) -> Vec<u8> {
        (self.sign)(content)
    }

    pub(crate) fn certificate_verify(&self, transcript_hash: &[u8], server: bool) -> HandshakeMsg {
        let verify = CertificateVerify {
            algorithm: self.scheme,
            signature: self.sign(&certificate_verify_content(transcript_hash, server)),
        };
        HandshakeMsg::new(HandshakeType::CertificateVerify, verify.encode())
    }

    /// For keys that only the holder of this key may know and that must outlive a restart.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }
}

pub(crate) struct Key {
    pub(crate) scheme: u16,
    pub(crate) public: Vec<u8>,
    pub(crate) sign: Sign,
    pub(crate) seed: Zeroizing<[u8; 32]>,
}

impl Key {
    fn from_pem(text: &[u8]) -> Option<Self> {
        match p256_from_pem(text) {
            Some(secret) => Some(Self::p256(secret)),
            None => Self::ml_dsa(&pem::private_key(text, "PRIVATE KEY")?),
        }
    }

    fn from_pkcs8(der: &[u8]) -> Option<Self> {
        match p256::SecretKey::from_pkcs8_der(der) {
            Ok(secret) => Some(Self::p256(secret)),
            Err(_) => Self::ml_dsa(der),
        }
    }

    fn p256(secret: p256::SecretKey) -> Self {
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        let public = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
        let seed = seed_of(&Zeroizing::new(<[u8; 32]>::from(secret.to_bytes()))[..]);
        let key = SigningKey::from(secret);
        Self {
            scheme: ECDSA_SECP256R1_SHA256,
            public,
            sign: Box::new(move |content| {
                let signature: Signature = key.sign(content);
                signature.to_der().as_bytes().to_vec()
            }),
            seed,
        }
    }

    fn ml_dsa(der: &[u8]) -> Option<Self> {
        let mut outer = Der::new(der);
        let mut info = Der::new(outer.expect(der::SEQUENCE).ok()?);
        if !outer.is_empty() || !matches!(info.expect(der::INTEGER).ok()?, [0] | [1]) {
            return None;
        }
        let mut algorithm = Der::new(info.expect(der::SEQUENCE).ok()?);
        let oid = algorithm.expect(der::OID).ok()?;
        if !algorithm.is_empty() {
            return None;
        }
        let private_key = info.expect(der::OCTET_STRING).ok()?;
        match oid {
            x if x == MlDsa44::OID => Self::ml_dsa_of::<MlDsa44>(MLDSA44, private_key),
            x if x == MlDsa65::OID => Self::ml_dsa_of::<MlDsa65>(MLDSA65, private_key),
            x if x == MlDsa87::OID => Self::ml_dsa_of::<MlDsa87>(MLDSA87, private_key),
            _ => None,
        }
    }

    fn ml_dsa_of<P: ParameterSet + 'static>(scheme: u16, private_key: &[u8]) -> Option<Self> {
        let key = ml_dsa::SigningKey::<P>::from_private_key(private_key)?;
        Some(Self {
            scheme,
            public: key.public_key().to_vec(),
            sign: Box::new(move |content| key.sign(content)),
            seed: seed_of(private_key),
        })
    }
}

/// Also SEC1 (`EC PRIVATE KEY`).
pub fn p256_from_pem(text: &[u8]) -> Option<p256::SecretKey> {
    match pem::private_key(text, "PRIVATE KEY") {
        Some(der) => p256::SecretKey::from_pkcs8_der(&der).ok(),
        None => p256::SecretKey::from_sec1_der(&pem::private_key(text, "EC PRIVATE KEY")?).ok(),
    }
}

pub fn p256_to_pem(secret: &p256::SecretKey) -> Zeroizing<String> {
    let der = secret.to_pkcs8_der();
    let der = der.expect("Could not convert the P-256 private key to PKCS#8");
    Zeroizing::new(pem::encode("PRIVATE KEY", der.as_bytes()))
}

fn seed_of(secret: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Sha256::digest(secret).into())
}

#[cfg(test)]
#[path = "../tests/unit/identity.rs"]
mod tests;
