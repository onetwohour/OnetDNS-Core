//! Certificate revocation checks over OCSP responses and CRLs. Either must be signed by the issuer,
//! and this side verifies that signature itself.
//!
//! A revoked status counts whatever its times say. A good status counts only from its this update
//! time to its next update time, so a replayed stale one cannot make a revoked certificate look
//! alive.

use crate::der::{self, bit_string_bytes, Der, Tlv};
use crate::x509::{extensions, parse_time, scheme_from_sig_algid, Extension, X509};
use crate::TlsError;

use sha1::{Digest, Sha1};

const OID_OCSP_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
/// The OCSP CertID uses SHA-1 by definition.
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
/// A delta CRL holds only the changes since its base CRL.
const OID_DELTA_CRL_INDICATOR: &[u8] = &[0x55, 0x1d, 0x1b];
/// Sets which of the issuer's certificates a CRL covers.
const OID_ISSUING_DISTRIBUTION_POINT: &[u8] = &[0x55, 0x1d, 0x1c];
/// Response and list times are whole seconds, so two clocks that agree within a second can still
/// read a second apart.
const CLOCK_TOLERANCE_SECS: i64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationStatus {
    Good,
    Revoked,
    Unknown,
}

fn sha1(data: &[u8]) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().to_vec()
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut b = Vec::new();
        let mut l = len;
        while l > 0 {
            b.push((l & 0xff) as u8);
            l >>= 8;
        }
        b.reverse();
        out.push(0x80 | b.len() as u8);
        out.extend_from_slice(&b);
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    der_len(content.len(), &mut v);
    v.extend_from_slice(content);
    v
}

fn seq(content: &[u8]) -> Vec<u8> {
    tlv(der::SEQUENCE, content)
}

/// Rejects trailing bytes.
fn explicit_extensions(explicit: &[u8]) -> Result<Vec<Extension<'_>>, TlsError> {
    let mut outer = Der::new(explicit);
    let list = outer.expect(der::SEQUENCE)?;
    if !outer.is_empty() {
        return Err(TlsError::BadCert);
    }
    extensions(list)
}

/// The issuer name hash and key hash identify the certificate.
pub fn build_ocsp_request(leaf: &X509, issuer: &X509) -> Vec<u8> {
    let name_hash = sha1(&issuer.subject_raw);
    let key_hash = sha1(&issuer.public_key);

    let mut alg_inner = tlv(der::OID, OID_SHA1);
    alg_inner.extend_from_slice(&[0x05, 0x00]);
    let alg = seq(&alg_inner);

    let mut cert_id = alg;
    cert_id.extend(tlv(der::OCTET_STRING, &name_hash));
    cert_id.extend(tlv(der::OCTET_STRING, &key_hash));
    cert_id.extend(tlv(der::INTEGER, &leaf.serial));
    let cert_id = seq(&cert_id);

    let request = seq(&cert_id);
    let request_list = seq(&request);
    let tbs_request = seq(&request_list);
    seq(&tbs_request)
}

/// The signer must be the issuer or a certificate the issuer authorized for OCSP signing; otherwise
/// anyone could make up a revocation status.
pub fn check_ocsp_response(
    der_bytes: &[u8],
    issuer: &X509,
    leaf_serial: &[u8],
    now: i64,
) -> Result<RevocationStatus, TlsError> {
    let mut top = Der::new(der_bytes);
    let body = top.expect(der::SEQUENCE)?;
    if !top.is_empty() {
        return Err(TlsError::BadCert);
    }
    let mut r = Der::new(body);

    let status = r.next()?;
    if status.tag != 0x0a || status.value != [0] {
        return Err(TlsError::BadCert);
    }

    let rb = r.next()?;
    if rb.tag != der::context(0) || !r.is_empty() {
        return Err(TlsError::BadCert);
    }
    let mut rbd = Der::new(rb.value);
    let inner = rbd.expect(der::SEQUENCE)?;
    if !rbd.is_empty() {
        return Err(TlsError::BadCert);
    }
    let mut ib = Der::new(inner);
    let resp_type = ib.expect(der::OID)?;
    if resp_type != OID_OCSP_BASIC {
        return Err(TlsError::BadCert);
    }
    let basic_der = ib.expect(der::OCTET_STRING)?;
    if !ib.is_empty() {
        return Err(TlsError::BadCert);
    }
    parse_basic_ocsp(basic_der, issuer, leaf_serial, now)
}

#[derive(Debug)]
enum ResponderId {
    ByName(Vec<u8>),
    ByKey(Vec<u8>),
}

fn parse_basic_ocsp(
    der_bytes: &[u8],
    issuer: &X509,
    leaf_serial: &[u8],
    now: i64,
) -> Result<RevocationStatus, TlsError> {
    let mut top = Der::new(der_bytes);
    let body = top.expect(der::SEQUENCE)?;
    if !top.is_empty() {
        return Err(TlsError::BadCert);
    }
    let mut b = Der::new(body);

    let (tbs_raw, tbs_tlv) = b.next_raw()?;
    if tbs_tlv.tag != der::SEQUENCE {
        return Err(TlsError::BadCert);
    }

    let sig_alg = b.expect(der::SEQUENCE)?;
    let scheme = scheme_from_sig_algid(sig_alg)?;
    if scheme == 0 {
        return Err(TlsError::BadCert);
    }
    let signature = bit_string_bytes(b.expect(der::BIT_STRING)?)?.to_vec();

    let mut responder_certs: Vec<X509> = Vec::new();
    if !b.is_empty() {
        let c = b.next()?;
        if c.tag != der::context(0) {
            return Err(TlsError::BadCert);
        }
        let mut cd = Der::new(c.value);
        let certs_seq = cd.expect(der::SEQUENCE)?;
        if !cd.is_empty() {
            return Err(TlsError::BadCert);
        }
        let mut cs = Der::new(certs_seq);
        while !cs.is_empty() {
            let (raw, t) = cs.next_raw()?;
            if t.tag != der::SEQUENCE {
                return Err(TlsError::BadCert);
            }
            responder_certs.push(X509::parse(raw)?);
        }
    }
    if !b.is_empty() {
        return Err(TlsError::BadCert);
    }

    let (responder_id, status) = parse_response_data(tbs_tlv.value, issuer, leaf_serial, now)?;

    let could_sign = |signer: &X509| {
        responder_id_matches(&responder_id, signer) && signer.allows_digital_signature()
    };
    let signed_by = |signer: &X509| signer.verify_signature(scheme, tbs_raw, &signature).is_ok();
    // The issuer certifies its responder directly (RFC 6960), so one certificate is enough, and
    // only the first that could be it costs signature checks: trying each would let a response
    // carry thousands for this side to verify.
    let delegated_signed = || {
        responder_certs
            .iter()
            .find(|responder| {
                could_sign(responder)
                    && responder.issuer_raw == issuer.subject_raw
                    && responder.allows_ocsp_signing()
                    && responder.valid_at(now)
            })
            .is_some_and(|responder| {
                responder.verify_signed_by(issuer).is_ok() && signed_by(responder)
            })
    };
    let issuer_signed = could_sign(issuer) && signed_by(issuer);
    if !issuer_signed && !delegated_signed() {
        return Err(TlsError::BadSignature);
    }
    Ok(status)
}

/// No response extension is interpreted, so a response with a critical one is not used: critical
/// means a party that does not know the extension must not trust the response.
fn parse_response_data(
    tbs: &[u8],
    issuer: &X509,
    leaf_serial: &[u8],
    now: i64,
) -> Result<(ResponderId, RevocationStatus), TlsError> {
    let mut d = Der::new(tbs);
    let mut responder = d.next()?;

    if responder.tag == der::context(0) {
        let version = Der::new(responder.value).expect(der::INTEGER)?;
        if version.iter().any(|&byte| byte != 0) {
            return Err(TlsError::BadCert);
        }
        responder = d.next()?;
    }
    let responder_id = parse_responder_id(responder)?;

    let produced_at = parse_time(d.next()?)?;
    let responses = d.expect(der::SEQUENCE)?;

    if !d.is_empty() {
        let response_extensions = d.next()?;
        if response_extensions.tag != der::context(1)
            || !d.is_empty()
            || explicit_extensions(response_extensions.value)?
                .iter()
                .any(|ext| ext.critical)
        {
            return Err(TlsError::BadCert);
        }
    }

    let mut rs = Der::new(responses);
    while !rs.is_empty() {
        let single = rs.expect(der::SEQUENCE)?;
        if let Some(status) = parse_single_response(single, issuer, leaf_serial, produced_at, now)?
        {
            return Ok((responder_id, status));
        }
    }
    Ok((responder_id, RevocationStatus::Unknown))
}

fn parse_responder_id(value: Tlv<'_>) -> Result<ResponderId, TlsError> {
    match value.tag {
        t if t == der::context(1) => {
            let mut name = Der::new(value.value);
            let (raw, tlv) = name.next_raw()?;
            if tlv.tag != der::SEQUENCE || !name.is_empty() {
                return Err(TlsError::BadCert);
            }
            Ok(ResponderId::ByName(raw.to_vec()))
        }

        0x82 => Ok(ResponderId::ByKey(value.value.to_vec())),
        t if t == der::context(2) => {
            let mut key = Der::new(value.value);
            let bytes = key.expect(der::OCTET_STRING)?;
            if !key.is_empty() {
                return Err(TlsError::BadCert);
            }
            Ok(ResponderId::ByKey(bytes.to_vec()))
        }
        _ => Err(TlsError::BadCert),
    }
}

fn responder_id_matches(id: &ResponderId, certificate: &X509) -> bool {
    match id {
        ResponderId::ByName(name) => name == &certificate.subject_raw,
        ResponderId::ByKey(key_hash) => {
            let expected = sha1(&certificate.public_key);
            key_hash.as_slice() == expected.as_slice()
        }
    }
}

/// Also checks that a good status is current. A critical extension on the single response for this
/// certificate makes the response unused, since single extensions are not interpreted either.
fn parse_single_response(
    single: &[u8],
    issuer: &X509,
    leaf_serial: &[u8],
    produced_at: i64,
    now: i64,
) -> Result<Option<RevocationStatus>, TlsError> {
    let mut s = Der::new(single);

    let cert_id = s.expect(der::SEQUENCE)?;
    let mut ci = Der::new(cert_id);
    let alg = ci.expect(der::SEQUENCE)?;
    if !ocsp_hash_algorithm_is_sha1(alg)? {
        return Err(TlsError::BadCert);
    }
    let name_hash = ci.expect(der::OCTET_STRING)?;
    let key_hash = ci.expect(der::OCTET_STRING)?;
    let serial = ci.expect(der::INTEGER)?;
    if !ci.is_empty() {
        return Err(TlsError::BadCert);
    }
    let expected_name_hash = sha1(&issuer.subject_raw);
    let expected_key_hash = sha1(&issuer.public_key);
    if name_hash != expected_name_hash.as_slice()
        || key_hash != expected_key_hash.as_slice()
        || normalize_positive_integer(serial) != normalize_positive_integer(leaf_serial)
    {
        return Ok(None);
    }

    let cs = s.next()?;
    let status = match cs.tag {
        0x80 if cs.value.is_empty() => RevocationStatus::Good,
        0xA1 => {
            let mut revoked = Der::new(cs.value);
            parse_time(revoked.next()?)?;
            if !revoked.is_empty() {
                let reason = revoked.next()?;
                if reason.tag != der::context(0) || !revoked.is_empty() {
                    return Err(TlsError::BadCert);
                }
                let mut value = Der::new(reason.value);
                let code = value.next()?;
                if code.tag != 0x0a || code.value.len() != 1 || !value.is_empty() {
                    return Err(TlsError::BadCert);
                }
            }
            RevocationStatus::Revoked
        }
        0x82 if cs.value.is_empty() => RevocationStatus::Unknown,
        _ => return Err(TlsError::BadCert),
    };

    let this = parse_time(s.next()?)?;
    let mut next: Option<i64> = None;
    let mut seen_extensions = false;
    while !s.is_empty() {
        let field = s.next()?;
        if field.tag == der::context(0) && next.is_none() && !seen_extensions {
            let mut inner = Der::new(field.value);
            next = Some(parse_time(inner.next()?)?);
            if !inner.is_empty() {
                return Err(TlsError::BadCert);
            }
        } else if field.tag == der::context(1) && !seen_extensions {
            if explicit_extensions(field.value)?
                .iter()
                .any(|ext| ext.critical)
            {
                return Err(TlsError::BadCert);
            }
            seen_extensions = true;
        } else {
            return Err(TlsError::BadCert);
        }
    }

    if status != RevocationStatus::Good {
        return Ok(Some(status));
    }
    // Without a next update time the responder says newer information is always available
    // (RFC 6960), so nothing says how long the status holds.
    let current = next.is_some_and(|next| this <= next && now <= next + CLOCK_TOLERANCE_SECS)
        && this.max(produced_at) <= now + CLOCK_TOLERANCE_SECS
        && this <= produced_at + CLOCK_TOLERANCE_SECS;
    Ok(Some(if current {
        RevocationStatus::Good
    } else {
        RevocationStatus::Unknown
    }))
}

/// Another hash would not match the request this side built.
fn ocsp_hash_algorithm_is_sha1(algid: &[u8]) -> Result<bool, TlsError> {
    let mut alg = Der::new(algid);
    if alg.expect(der::OID)? != OID_SHA1 {
        return Ok(false);
    }
    alg.end_with_optional_null()?;
    Ok(true)
}

/// Strips leading zeros for serial comparison.
fn normalize_positive_integer(value: &[u8]) -> &[u8] {
    let mut offset = 0;
    while offset + 1 < value.len() && value[offset] == 0 {
        offset += 1;
    }
    &value[offset..]
}

/// A CRL whose signature has been verified.
pub struct Crl<'a> {
    /// The entries, which `parse` has checked.
    revoked: &'a [u8],
    pub this_update: i64,
    pub next_update: Option<i64>,
    scope: CrlScope,
}

#[derive(Default)]
/// The scope set by the issuing distribution point extension; without it, every certificate of the
/// issuer. An issuer can split its CRL into shards, each stating its own scope with this extension.
struct CrlScope {
    /// This shard's URIs. When present, one of the distribution point addresses in the certificate
    /// must be among them.
    distribution_point: Option<Vec<String>>,
    only_user_certs: bool,
    only_ca_certs: bool,
}

impl CrlScope {
    /// Distribution points given as a relative name, reason-only lists, indirect lists carrying
    /// another issuer's certificates, and attribute certificate lists are not interpreted, so they
    /// are rejected.
    fn parse(value: &[u8]) -> Result<CrlScope, TlsError> {
        let mut outer = Der::new(value);
        let body = outer.expect(der::SEQUENCE)?;
        if !outer.is_empty() {
            return Err(TlsError::BadCert);
        }
        let mut scope = CrlScope::default();
        let mut fields = Der::new(body);
        let mut previous: Option<u8> = None;
        while !fields.is_empty() {
            let field = fields.next()?;
            let number = field.tag & 0x1f;
            if previous.is_some_and(|before| number <= before) {
                return Err(TlsError::BadCert);
            }
            previous = Some(number);
            match field.tag {
                0xA0 => scope.distribution_point = Some(Self::full_name_uris(field.value)?),
                0x81 => scope.only_user_certs = der::boolean_value(field.value)?,
                0x82 => scope.only_ca_certs = der::boolean_value(field.value)?,
                _ => return Err(TlsError::BadCert),
            }
        }
        if scope.only_user_certs && scope.only_ca_certs {
            return Err(TlsError::BadCert);
        }
        Ok(scope)
    }

    /// Rejects distribution points given as a relative name.
    fn full_name_uris(explicit: &[u8]) -> Result<Vec<String>, TlsError> {
        let mut name = Der::new(explicit);
        let full_name = name.expect(der::context(0))?;
        if !name.is_empty() {
            return Err(TlsError::BadCert);
        }
        let mut names = Der::new(full_name);
        let mut uris = Vec::new();
        while !names.is_empty() {
            let general_name = names.next()?;
            if general_name.tag == 0x86 {
                let uri = std::str::from_utf8(general_name.value).map_err(|_| TlsError::BadCert)?;
                uris.push(uri.to_string());
            }
        }
        Ok(uris)
    }

    fn covers(&self, cert: &X509) -> bool {
        if (self.only_user_certs && cert.is_ca) || (self.only_ca_certs && !cert.is_ca) {
            return false;
        }
        self.distribution_point
            .as_ref()
            .is_none_or(|uris| cert.crl_urls.iter().any(|url| uris.contains(url)))
    }
}

impl<'a> Crl<'a> {
    /// Verifies the issuer's signature.
    pub fn parse(der_bytes: &'a [u8], issuer: &X509) -> Result<Self, TlsError> {
        let mut top = Der::new(der_bytes);
        let body = top.expect(der::SEQUENCE)?;
        if !top.is_empty() {
            return Err(TlsError::BadCert);
        }
        let mut c = Der::new(body);
        let (tbs_raw, tbs_tlv) = c.next_raw()?;
        if tbs_tlv.tag != der::SEQUENCE {
            return Err(TlsError::BadCert);
        }
        let sig_alg = c.expect(der::SEQUENCE)?;
        let scheme = scheme_from_sig_algid(sig_alg)?;
        if scheme == 0 {
            return Err(TlsError::BadCert);
        }
        let signature = bit_string_bytes(c.expect(der::BIT_STRING)?)?;
        if !c.is_empty() {
            return Err(TlsError::BadCert);
        }
        issuer.verify_signature(scheme, tbs_raw, signature)?;

        Self::parse_tbs(tbs_tlv.value, sig_alg, issuer)
    }

    /// The outer and inner algorithms must match.
    fn parse_tbs(tbs: &'a [u8], outer_sig_alg: &[u8], issuer: &X509) -> Result<Self, TlsError> {
        let mut d = Der::new(tbs);
        let mut cur = d.next()?;

        if cur.tag == der::INTEGER {
            if cur.value != [1] {
                return Err(TlsError::BadCert);
            }
            cur = d.next()?;
        }

        if cur.tag != der::SEQUENCE || cur.value != outer_sig_alg {
            return Err(TlsError::BadCert);
        }

        let (crl_issuer_raw, crl_issuer) = d.next_raw()?;
        if crl_issuer.tag != der::SEQUENCE || crl_issuer_raw != issuer.subject_raw.as_slice() {
            return Err(TlsError::BadCert);
        }

        let this_update = parse_time(d.next()?)?;

        let mut next_update = None;
        let mut revoked = None;
        let mut scope = CrlScope::default();
        while !d.is_empty() {
            let field = d.next()?;
            match field.tag {
                0x17 | 0x18 if next_update.is_none() && revoked.is_none() => {
                    next_update = Some(parse_time(field)?);
                }
                der::SEQUENCE if revoked.is_none() => {
                    Self::check_revoked(field.value)?;
                    revoked = Some(field.value);
                }
                t if t == der::context(0) && d.is_empty() => {
                    scope = Self::read_extensions(field.value)?;
                }
                _ => return Err(TlsError::BadCert),
            }
        }
        if next_update.is_some_and(|next| next < this_update) {
            return Err(TlsError::BadCert);
        }
        Ok(Crl {
            revoked: revoked.unwrap_or_default(),
            this_update,
            next_update,
            scope,
        })
    }

    /// A critical extension that cannot be interpreted makes the CRL unused. The delta CRL
    /// indicator and the issuing distribution point are handled whether critical or not: reading a
    /// delta CRL as a full one misses revocations listed only in the base CRL, and ignoring the
    /// distribution point treats certificates outside its scope as good.
    fn read_extensions(explicit: &[u8]) -> Result<CrlScope, TlsError> {
        let mut scope = CrlScope::default();
        for ext in explicit_extensions(explicit)? {
            if ext.oid == OID_DELTA_CRL_INDICATOR {
                return Err(TlsError::BadCert);
            } else if ext.oid == OID_ISSUING_DISTRIBUTION_POINT {
                scope = CrlScope::parse(ext.value)?;
            } else if ext.critical {
                return Err(TlsError::BadCert);
            }
        }
        Ok(scope)
    }

    /// A critical entry extension that cannot be interpreted makes the whole CRL unused. Other
    /// extensions, such as reason codes and invalidity dates, do not change whether a certificate
    /// is revoked, so they are skipped.
    fn check_revoked(seq_of: &[u8]) -> Result<(), TlsError> {
        let mut entries = Der::new(seq_of);
        while !entries.is_empty() {
            let mut fields = Der::new(entries.expect(der::SEQUENCE)?);
            fields.expect(der::INTEGER)?;
            parse_time(fields.next()?)?;
            if !fields.is_empty() {
                let entry_extensions = fields.expect(der::SEQUENCE)?;
                if !fields.is_empty()
                    || extensions(entry_extensions)?.iter().any(|ext| ext.critical)
                {
                    return Err(TlsError::BadCert);
                }
            }
        }
        Ok(())
    }

    /// Another shard from the same issuer has a valid signature too. Without the scope check, a
    /// shard that does not list the certificate could be presented to hide its revocation.
    pub fn covers(&self, cert: &X509) -> bool {
        self.scope.covers(cert)
    }

    /// Unknown when the CRL does not cover the certificate, or does not list it and is not current.
    /// Serials are compared with leading zeros stripped, as in OCSP.
    pub fn status(&self, cert: &X509, now: i64) -> RevocationStatus {
        if !self.covers(cert) {
            return RevocationStatus::Unknown;
        }
        let serial = normalize_positive_integer(&cert.serial);
        let mut entries = Der::new(self.revoked);
        while let Ok(entry) = entries.next() {
            let listed = Der::new(entry.value).expect(der::INTEGER);
            if listed.is_ok_and(|value| normalize_positive_integer(value) == serial) {
                return RevocationStatus::Revoked;
            }
        }
        let current = self.this_update <= now + CLOCK_TOLERANCE_SECS
            && self
                .next_update
                .is_some_and(|next| now <= next + CLOCK_TOLERANCE_SECS);
        if current {
            RevocationStatus::Good
        } else {
            RevocationStatus::Unknown
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/revoke.rs"]
mod tests;
