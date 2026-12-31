mod algorithm;
mod extension;
mod issue;
mod time;

pub(crate) use algorithm::rsa_public_key_components;
pub use algorithm::{scheme_from_sig_algid, PublicKeyAlgorithm};
pub(crate) use extension::{extensions, Extension};
pub use issue::{certificate_request, generate_p256, SelfSigned, MAX_VALIDITY_DAYS};
pub use time::{encode_time, parse_time};

use std::net::IpAddr;

use sha2::{Digest, Sha256};

use crate::cert::verify_signature;
use crate::der::{self, bit_string_bytes, Der};
use crate::TlsError;
use algorithm::{public_key_algorithm_from_algid, public_key_encoding_valid};
use extension::{parse_extensions, KeyIds, ParsedExt};

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const KU_DIGITAL_SIGNATURE: u16 = 1 << 0;
const KU_KEY_CERT_SIGN: u16 = 1 << 5;

#[derive(Debug, Clone)]
pub struct X509 {
    pub tbs_raw: Vec<u8>,

    /// 0 means a scheme this side cannot verify; no key passes it.
    pub sig_scheme: u16,

    pub signature: Vec<u8>,

    pub public_key: Vec<u8>,
    pub public_key_algorithm: PublicKeyAlgorithm,
    pub cert_sha256: [u8; 32],
    pub spki_sha256: [u8; 32],
    pub not_before: i64,
    pub not_after: i64,
    pub san_dns: Vec<String>,

    pub san_ip: Vec<IpAddr>,

    pub issuer_raw: Vec<u8>,

    pub subject_raw: Vec<u8>,

    pub is_ca: bool,

    pub path_len: Option<u32>,

    pub key_usage: Option<u16>,

    pub eku_server_auth: Option<bool>,

    pub eku_client_auth: Option<bool>,

    pub name_constraints: Option<NameConstraints>,

    pub serial: Vec<u8>,

    pub ocsp_urls: Vec<String>,

    pub crl_urls: Vec<String>,

    pub eku_ocsp_signing: bool,
}

impl X509 {
    pub(crate) fn retained_payload_bytes(&self) -> usize {
        self.tbs_raw
            .capacity()
            .saturating_add(self.signature.capacity())
            .saturating_add(self.public_key.capacity())
            .saturating_add(self.issuer_raw.capacity())
            .saturating_add(self.subject_raw.capacity())
            .saturating_add(
                self.san_dns
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>()),
            )
            .saturating_add(
                self.san_dns
                    .iter()
                    .fold(0usize, |total, name| total.saturating_add(name.capacity())),
            )
            .saturating_add(
                self.san_ip
                    .capacity()
                    .saturating_mul(std::mem::size_of::<IpAddr>()),
            )
            .saturating_add(
                self.name_constraints
                    .as_ref()
                    .map_or(0, NameConstraints::retained_payload_bytes),
            )
            .saturating_add(self.serial.capacity())
            .saturating_add(
                self.ocsp_urls
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>()),
            )
            .saturating_add(
                self.ocsp_urls
                    .iter()
                    .fold(0usize, |total, url| total.saturating_add(url.capacity())),
            )
            .saturating_add(
                self.crl_urls
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>()),
            )
            .saturating_add(
                self.crl_urls
                    .iter()
                    .fold(0usize, |total, url| total.saturating_add(url.capacity())),
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpConstraint {
    pub address: IpAddr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, Default)]
pub struct NameConstraints {
    pub permitted_dns: Vec<String>,
    pub excluded_dns: Vec<String>,
    pub permitted_ip: Vec<IpConstraint>,
    pub excluded_ip: Vec<IpConstraint>,
}

impl NameConstraints {
    fn retained_payload_bytes(&self) -> usize {
        self.permitted_dns
            .capacity()
            .saturating_mul(std::mem::size_of::<String>())
            .saturating_add(
                self.permitted_dns
                    .iter()
                    .fold(0usize, |total, name| total.saturating_add(name.capacity())),
            )
            .saturating_add(
                self.excluded_dns
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>()),
            )
            .saturating_add(
                self.excluded_dns
                    .iter()
                    .fold(0usize, |total, name| total.saturating_add(name.capacity())),
            )
            .saturating_add(
                self.permitted_ip
                    .capacity()
                    .saturating_mul(std::mem::size_of::<IpConstraint>()),
            )
            .saturating_add(
                self.excluded_ip
                    .capacity()
                    .saturating_mul(std::mem::size_of::<IpConstraint>()),
            )
    }
}

struct TbsHead<'a> {
    serial: &'a [u8],
    sig_algid: &'a [u8],
    issuer_raw: &'a [u8],
    validity: &'a [u8],
    subject_raw: &'a [u8],
    rest: Der<'a>,
}

impl<'a> TbsHead<'a> {
    fn read(tbs: &'a [u8]) -> Result<Self, TlsError> {
        let mut t = Der::new(tbs);
        let f = t.next()?;
        let serial = if f.tag == der::context(0) {
            t.expect(der::INTEGER)?
        } else if f.tag == der::INTEGER {
            f.value
        } else {
            return Err(TlsError::BadCert);
        };
        let sig_algid = t.expect(der::SEQUENCE)?;
        let (issuer_raw, issuer) = t.next_raw()?;
        if issuer.tag != der::SEQUENCE {
            return Err(TlsError::BadCert);
        }
        let validity = t.expect(der::SEQUENCE)?;
        let (subject_raw, subject) = t.next_raw()?;
        if subject.tag != der::SEQUENCE {
            return Err(TlsError::BadCert);
        }
        Ok(TbsHead {
            serial,
            sig_algid,
            issuer_raw,
            validity,
            subject_raw,
            rest: t,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Entity<'a> {
    pub(crate) name: &'a [u8],
    /// A hint: nothing makes it match the key.
    pub(crate) key_id: Option<&'a [u8]>,
}

pub(crate) fn entities(der: &[u8]) -> Result<(Entity<'_>, Entity<'_>), TlsError> {
    let mut top = Der::new(der);
    let (_, tbs) = Der::new(top.expect(der::SEQUENCE)?).next_raw()?;
    if !top.is_empty() || tbs.tag != der::SEQUENCE {
        return Err(TlsError::BadCert);
    }
    let head = TbsHead::read(tbs.value)?;
    let key_ids = KeyIds::read(head.rest).unwrap_or_default();
    let entity = |name, key_id| Entity { name, key_id };
    Ok((
        entity(head.issuer_raw, key_ids.issuer),
        entity(head.subject_raw, key_ids.subject),
    ))
}

impl X509 {
    /// An extension that appears twice is rejected, as readers differ on which applies.
    pub fn parse(der: &[u8]) -> Result<X509, TlsError> {
        let mut top = Der::new(der);
        let cert = top.expect(der::SEQUENCE)?;

        if !top.is_empty() {
            return Err(TlsError::BadCert);
        }
        let mut c = Der::new(cert);

        let (tbs_raw, tbs) = c.next_raw()?;
        if tbs.tag != der::SEQUENCE {
            return Err(TlsError::BadCert);
        }
        let sig_algid = c.expect(der::SEQUENCE)?;
        // Older roots are self-signed with SHA-1, and a root's own signature is not checked.
        let sig_scheme = scheme_from_sig_algid(sig_algid)?;
        let signature = bit_string_bytes(c.expect(der::BIT_STRING)?)?.to_vec();

        if !c.is_empty() {
            return Err(TlsError::BadCert);
        }

        let head = TbsHead::read(tbs.value)?;
        if head.sig_algid != sig_algid {
            return Err(TlsError::BadCert);
        }
        let mut t = head.rest;
        let (spki_raw, spki_tlv) = t.next_raw()?;
        if spki_tlv.tag != der::SEQUENCE {
            return Err(TlsError::BadCert);
        }
        let spki = spki_tlv.value;

        let mut extensions: Option<&[u8]> = None;
        while !t.is_empty() {
            let tlv = t.next()?;
            if tlv.tag == der::context(3) {
                extensions = Some(tlv.value);
            }
        }

        let mut v = Der::new(head.validity);
        let not_before = parse_time(v.next()?)?;
        let not_after = parse_time(v.next()?)?;

        if !v.is_empty() {
            return Err(TlsError::BadCert);
        }

        let mut s = Der::new(spki);
        let algid = s.expect(der::SEQUENCE)?;
        let public_key_algorithm = public_key_algorithm_from_algid(algid)?;
        let key = bit_string_bytes(s.expect(der::BIT_STRING)?)?.to_vec();

        if !s.is_empty() || key.is_empty() || !public_key_encoding_valid(public_key_algorithm, &key)
        {
            return Err(TlsError::BadCert);
        }

        let ext = match extensions {
            Some(e) => parse_extensions(e)?,
            None => ParsedExt::default(),
        };

        Ok(X509 {
            tbs_raw: tbs_raw.to_vec(),
            sig_scheme,
            signature,
            public_key: key,
            public_key_algorithm,
            cert_sha256: Sha256::digest(der).into(),
            spki_sha256: Sha256::digest(spki_raw).into(),
            not_before,
            not_after,
            san_dns: ext.san_dns,
            san_ip: ext.san_ip,
            issuer_raw: head.issuer_raw.to_vec(),
            subject_raw: head.subject_raw.to_vec(),
            is_ca: ext.is_ca,
            path_len: ext.path_len,
            key_usage: ext.key_usage,
            eku_server_auth: ext.eku_server_auth,
            eku_client_auth: ext.eku_client_auth,
            name_constraints: ext.name_constraints,
            serial: head.serial.to_vec(),
            ocsp_urls: ext.ocsp_urls,
            crl_urls: ext.crl_urls,
            eku_ocsp_signing: ext.eku_ocsp_signing,
        })
    }

    pub fn allows_ocsp_signing(&self) -> bool {
        self.eku_ocsp_signing
    }

    pub fn allows_digital_signature(&self) -> bool {
        self.key_usage.is_none_or(|m| m & KU_DIGITAL_SIGNATURE != 0)
    }

    pub fn verify_signature(
        &self,
        scheme: u16,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TlsError> {
        if !self.public_key_algorithm.allows_signature_scheme(scheme) {
            return Err(TlsError::BadCert);
        }
        verify_signature(scheme, &self.public_key, content, signature)
    }

    /// A scheme that does not fit the key is the peer's fault, not the certificate's.
    pub fn verify_tls_signature(
        &self,
        scheme: u16,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TlsError> {
        if matches!(self.public_key_algorithm, PublicKeyAlgorithm::RsaPss { .. }) {
            return Err(TlsError::UnsupportedCertificate);
        }
        if !self.public_key_algorithm.allows_signature_scheme(scheme) {
            return Err(TlsError::IllegalParameter);
        }
        verify_signature(scheme, &self.public_key, content, signature)
    }

    pub fn allows_cert_sign(&self) -> bool {
        self.key_usage.is_none_or(|m| m & KU_KEY_CERT_SIGN != 0)
    }

    pub fn allows_tls_leaf_usage(&self) -> bool {
        self.key_usage.is_none_or(|m| m & KU_DIGITAL_SIGNATURE != 0)
    }

    pub fn allows_server_auth(&self) -> bool {
        self.eku_server_auth.unwrap_or(true)
    }

    pub fn allows_client_auth(&self) -> bool {
        self.eku_client_auth.unwrap_or(true)
    }

    pub fn verify_signed_by(&self, issuer: &X509) -> Result<(), TlsError> {
        #[cfg(test)]
        crate::testing::SIGNATURE_CHECKS.with(|checks| checks.set(checks.get() + 1));
        issuer.verify_signature(self.sig_scheme, &self.tbs_raw, &self.signature)
    }

    pub fn verify_self_signed(&self) -> Result<(), TlsError> {
        self.verify_signature(self.sig_scheme, &self.tbs_raw, &self.signature)
    }

    pub fn valid_at(&self, now: i64) -> bool {
        self.not_before <= now && now <= self.not_after
    }

    /// The subject common name is ignored, as name constraints do not cover it.
    pub fn matches_hostname(&self, host: &str) -> bool {
        let name = match peer_host(host) {
            PeerHost::Ip(ip) => return self.san_ip.contains(&ip),
            PeerHost::Name(name) => name,
        };
        let host = name.to_ascii_lowercase();
        self.san_dns.iter().any(|n| {
            let n = n.trim_end_matches('.').to_ascii_lowercase();
            if let Some(suffix) = n.strip_prefix("*.") {
                matches!(host.split_once('.'), Some((_, rest)) if rest == suffix)
            } else {
                n == host
            }
        })
    }

    pub fn issuer_label(&self) -> Option<String> {
        distinguished_name_label(&self.issuer_raw)
    }

    pub fn subject_label(&self) -> Option<String> {
        distinguished_name_label(&self.subject_raw)
    }
}

pub(crate) enum PeerHost<'a> {
    Ip(IpAddr),
    Name(&'a str),
}

/// SNI and the name check share this, so they never disagree on what is an address.
pub(crate) fn peer_host(host: &str) -> PeerHost<'_> {
    let trimmed = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    match trimmed.parse::<IpAddr>() {
        Ok(ip) => PeerHost::Ip(ip),
        Err(_) => PeerHost::Name(trimmed),
    }
}

fn distinguished_name_label(raw: &[u8]) -> Option<String> {
    const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
    let mut top = Der::new(raw);
    let mut name = Der::new(top.expect(der::SEQUENCE).ok()?);
    let mut organization = None;
    while !name.is_empty() {
        let set = name.expect(der::SET).ok()?;
        let mut attrs = Der::new(set);
        while !attrs.is_empty() {
            let mut attr = Der::new(attrs.expect(der::SEQUENCE).ok()?);
            let oid = attr.expect(der::OID).ok()?;
            let value = attr.next().ok()?;
            let text = decode_directory_string(value.tag, value.value)?;
            if oid == OID_CN {
                return Some(text);
            }
            if oid == OID_O && organization.is_none() {
                organization = Some(text);
            }
        }
    }
    organization
}

/// The tag picks among several encodings.
fn decode_directory_string(tag: u8, value: &[u8]) -> Option<String> {
    match tag {
        0x0c | 0x13 | 0x14 | 0x16 => std::str::from_utf8(value).ok().map(str::to_string),
        0x1e if value.len() % 2 == 0 => {
            let units: Vec<u16> = value
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "../tests/unit/x509.rs"]
mod tests;
