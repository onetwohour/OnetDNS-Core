use crate::handshake::{HandshakeMsg, HandshakeType};
use crate::msg::consts;
use crate::wire::{Reader, Writer};
use crate::TlsError;

pub(crate) fn certificate_chain_is_valid(chain: &[Vec<u8>]) -> bool {
    if chain.is_empty() || chain.iter().any(Vec::is_empty) {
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

#[cfg(test)]
#[path = "../tests/unit/cert.rs"]
mod tests;
