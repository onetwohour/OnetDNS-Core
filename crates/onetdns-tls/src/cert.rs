use onetdns_core::ml_dsa;

use crate::config::ClientConfig;
use crate::handshake::{HandshakeMsg, HandshakeType};
use crate::msg::consts;
use crate::sys::now_epoch;
use crate::wire::{Reader, Writer};
use crate::x509::X509;
use crate::TlsError;

pub(crate) fn certificate_chain_is_valid(chain: &[Vec<u8>], allow_empty: bool) -> bool {
    if chain.is_empty() {
        return allow_empty;
    }
    if chain.iter().any(Vec::is_empty) {
        return false;
    }
    chain
        .iter()
        .try_fold(4usize, |size, certificate| {
            size.checked_add(5)?.checked_add(certificate.len())
        })
        .is_some_and(|size| size <= HandshakeType::Certificate.max_len())
}

#[derive(Debug, Clone, Copy)]
pub struct CertificateList<'a> {
    list: &'a [u8],
    extensions: bool,
}

impl<'a> CertificateList<'a> {
    /// RFC 8446: the server's request context is empty.
    pub fn tls13(body: &'a [u8]) -> Result<Self, TlsError> {
        let mut r = Reader::new(body);
        if !r.vec8()?.is_empty() {
            return Err(TlsError::IllegalParameter);
        }
        Self::read(r, true)
    }

    pub fn tls12(body: &'a [u8]) -> Result<Self, TlsError> {
        Self::read(Reader::new(body), false)
    }

    /// An empty certificate is malformed.
    fn read(mut r: Reader<'a>, extensions: bool) -> Result<Self, TlsError> {
        let certificates = CertificateList {
            list: r.vec24()?,
            extensions,
        };
        if !r.is_empty() {
            return Err(TlsError::Decode);
        }
        let mut entries = Reader::new(certificates.list);
        while !entries.is_empty() {
            if certificates.entry(&mut entries)?.is_empty() {
                return Err(TlsError::Decode);
            }
        }
        Ok(certificates)
    }

    fn entry(&self, r: &mut Reader<'a>) -> Result<&'a [u8], TlsError> {
        let certificate = r.vec24()?;
        if self.extensions {
            r.vec16()?;
        }
        Ok(certificate)
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    pub fn leaf(&self) -> Option<&'a [u8]> {
        self.iter().next()
    }

    pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> + Clone {
        let certificates = *self;
        let mut r = Reader::new(self.list);
        std::iter::from_fn(move || certificates.entry(&mut r).ok())
    }
}

pub(crate) fn server_certificate(
    cfg: &ClientConfig,
    certificates: CertificateList<'_>,
) -> Result<Vec<X509>, TlsError> {
    let leaf = certificates.leaf().ok_or(TlsError::Decode)?;
    let Some(store) = &cfg.roots else {
        let leaf = X509::parse(leaf)?;
        if cfg.insecure_verifier.is_none()
            || (cfg.verify_name && !leaf.matches_hostname(&cfg.server_name))
        {
            return Err(TlsError::BadCert);
        }
        return Ok(vec![leaf]);
    };
    crate::trust::verify_chain(certificates.iter(), store, &cfg.server_name, now_epoch())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRequestMsg {
    pub context: Vec<u8>,
    pub extensions: Vec<crate::msg::Extension>,
}

/// RFC 8446 allows RSA PKCS#1 for certificate signatures only.
pub(crate) const REQUESTED_SIGNATURE_SCHEMES: [u16; 8] = [
    consts::ED25519,
    consts::MLDSA44,
    consts::MLDSA65,
    consts::MLDSA87,
    consts::ECDSA_SECP256R1_SHA256,
    consts::ECDSA_SECP384R1_SHA384,
    consts::RSA_PSS_RSAE_SHA256,
    consts::RSA_PKCS1_SHA256,
];

impl CertificateRequestMsg {
    pub fn standard() -> Self {
        CertificateRequestMsg {
            context: Vec::new(),
            extensions: vec![crate::msg::Extension::signature_algorithms(
                &REQUESTED_SIGNATURE_SCHEMES,
            )],
        }
    }

    pub fn parse(body: &[u8]) -> Result<CertificateRequestMsg, TlsError> {
        let mut r = Reader::new(body);
        let context = r.vec8()?.to_vec();
        let extensions = crate::msg::Extension::parse_list(r.vec16()?)?;
        if !r.is_empty() {
            return Err(TlsError::Decode);
        }
        Ok(CertificateRequestMsg {
            context,
            extensions,
        })
    }

    /// RFC 8446: an empty context and signature_algorithms are required.
    pub(crate) fn handshake_signature_algorithms(&self) -> Result<Vec<u16>, TlsError> {
        if !self.context.is_empty() {
            return Err(TlsError::IllegalParameter);
        }
        crate::msg::Extension::find(&self.extensions, consts::EXT_SIGNATURE_ALGORITHMS)
            .ok_or(TlsError::MissingExtension)?
            .as_signature_algorithms()
            .ok_or(TlsError::Decode)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.vec8(|w| w.bytes(&self.context));
        w.vec16(|w| {
            for e in &self.extensions {
                e.encode_into(w);
            }
        });
        w.buf
    }
}

/// RFC 8446: only what was offered, and RSA only as PSS.
pub(crate) fn tls13_signature_scheme_allowed(scheme: u16, requested: &[u16]) -> bool {
    !matches!(
        scheme,
        consts::RSA_PKCS1_SHA256 | consts::RSA_PKCS1_SHA384 | consts::RSA_PKCS1_SHA512
    ) && requested.contains(&scheme)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateVerify {
    pub algorithm: u16,
    pub signature: Vec<u8>,
}

impl CertificateVerify {
    pub fn parse(body: &[u8]) -> Result<CertificateVerify, TlsError> {
        let mut r = Reader::new(body);
        let algorithm = r.u16()?;
        let signature = r.vec16()?.to_vec();
        if signature.is_empty() || !r.is_empty() {
            return Err(TlsError::Decode);
        }
        Ok(CertificateVerify {
            algorithm,
            signature,
        })
    }

    pub(crate) fn verify_tls13(
        &self,
        peer: &crate::x509::X509,
        requested: &[u16],
        content: &[u8],
    ) -> Result<(), TlsError> {
        if !tls13_signature_scheme_allowed(self.algorithm, requested) {
            return Err(TlsError::IllegalParameter);
        }
        peer.verify_tls_signature(self.algorithm, content, &self.signature)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(self.algorithm);
        w.vec16(|w| w.bytes(&self.signature));
        w.buf
    }
}

/// The direction keeps a client's signature from standing in for a server's.
pub fn certificate_verify_content(transcript_hash: &[u8], server: bool) -> Vec<u8> {
    let context: &[u8] = if server {
        b"TLS 1.3, server CertificateVerify"
    } else {
        b"TLS 1.3, client CertificateVerify"
    };
    let mut c = vec![0x20u8; 64];
    c.extend_from_slice(context);
    c.push(0x00);
    c.extend_from_slice(transcript_hash);
    c
}

pub(crate) fn certificate_request_message() -> HandshakeMsg {
    let request = CertificateRequestMsg::standard();
    HandshakeMsg::new(HandshakeType::CertificateRequest, request.encode())
}

/// An empty chain answers a CertificateRequest without a certificate.
pub(crate) fn certificate_message(chain: &[Vec<u8>]) -> HandshakeMsg {
    let mut w = Writer::new();
    w.vec8(|_| {});
    w.vec24(|w| {
        for der in chain {
            w.vec24(|w| w.bytes(der));
            w.vec16(|_| {});
        }
    });
    HandshakeMsg::new(HandshakeType::Certificate, w.buf)
}

pub(crate) fn certificate_verify_message(
    transcript_hash: &[u8],
    server: bool,
    scheme: u16,
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) -> HandshakeMsg {
    let verify = CertificateVerify {
        algorithm: scheme,
        signature: sign(&certificate_verify_content(transcript_hash, server)),
    };
    HandshakeMsg::new(HandshakeType::CertificateVerify, verify.encode())
}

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

macro_rules! rsa_verify {
    ($name:ident, $verify:path, $hash:expr) => {
        fn $name(pk: &[u8], content: &[u8], sig: &[u8]) -> Result<(), TlsError> {
            let (n, e) = crate::x509::rsa_public_key_components(pk)?;
            $verify($hash, n, e, content, sig).map_err(|err| match err {
                onetdns_core::rsa::RsaError::BadKey => TlsError::BadCert,
                onetdns_core::rsa::RsaError::BadSignature => TlsError::BadSignature,
            })
        }
    };
}
use onetdns_core::rsa::{verify_pkcs1, verify_pss, RsaHash};
rsa_verify!(verify_rsa_pss_sha256, verify_pss, RsaHash::Sha256);
rsa_verify!(verify_rsa_pss_sha384, verify_pss, RsaHash::Sha384);
rsa_verify!(verify_rsa_pss_sha512, verify_pss, RsaHash::Sha512);
rsa_verify!(verify_rsa_pkcs1_sha256, verify_pkcs1, RsaHash::Sha256);
rsa_verify!(verify_rsa_pkcs1_sha384, verify_pkcs1, RsaHash::Sha384);
rsa_verify!(verify_rsa_pkcs1_sha512, verify_pkcs1, RsaHash::Sha512);

#[cfg(test)]
#[path = "../tests/unit/cert.rs"]
mod tests;
