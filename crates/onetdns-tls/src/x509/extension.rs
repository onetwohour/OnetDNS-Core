use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{IpConstraint, NameConstraints};
use crate::der::{self, bit_string_bytes, Der};
use crate::TlsError;

pub(crate) const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// Tells server authentication from client authentication.
pub(crate) const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];

/// Holds the OCSP address.
const OID_AIA: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
const OID_CRL_DP: &[u8] = &[0x55, 0x1d, 0x1f];
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
const AUTHORITY_KEY_IDENTIFIER: u8 = 0x80;
const OID_AD_OCSP: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];

pub(crate) const EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
pub(crate) const EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
const EKU_OCSP_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];
const EKU_ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00];

#[derive(Default)]
pub(super) struct ParsedExt {
    pub(super) san_dns: Vec<String>,
    pub(super) san_ip: Vec<IpAddr>,
    pub(super) is_ca: bool,
    pub(super) path_len: Option<u32>,
    pub(super) key_usage: Option<u16>,
    pub(super) eku_server_auth: Option<bool>,
    pub(super) eku_client_auth: Option<bool>,
    pub(super) name_constraints: Option<NameConstraints>,
    pub(super) ocsp_urls: Vec<String>,
    pub(super) crl_urls: Vec<String>,
    pub(super) eku_ocsp_signing: bool,
}

pub(crate) struct Extension<'a> {
    pub oid: &'a [u8],
    /// If it cannot be interpreted, what holds it must not be used.
    pub critical: bool,
    pub value: &'a [u8],
}

/// One that appears twice is rejected, as readers differ on which applies.
pub(crate) fn extensions(seq_content: &[u8]) -> Result<Vec<Extension<'_>>, TlsError> {
    let mut e = Der::new(seq_content);
    let mut out: Vec<Extension<'_>> = Vec::new();
    while !e.is_empty() {
        let mut ex = Der::new(e.expect(der::SEQUENCE)?);
        let oid = ex.expect(der::OID)?;
        if out.iter().any(|seen| seen.oid == oid) {
            return Err(TlsError::BadCert);
        }
        let first = ex.next()?;
        let (critical, value) = match first.tag {
            der::BOOLEAN => (
                der::boolean_value(first.value)?,
                ex.expect(der::OCTET_STRING)?,
            ),
            der::OCTET_STRING => (false, first.value),
            _ => return Err(TlsError::BadCert),
        };
        if !ex.is_empty() {
            return Err(TlsError::BadCert);
        }
        out.push(Extension {
            oid,
            critical,
            value,
        });
    }
    Ok(out)
}

#[derive(Default)]
pub(super) struct KeyIds<'a> {
    pub(super) issuer: Option<&'a [u8]>,
    pub(super) subject: Option<&'a [u8]>,
}

impl<'a> KeyIds<'a> {
    pub(super) fn read(mut rest: Der<'a>) -> Result<Self, TlsError> {
        let mut ids = Self::default();
        while !rest.is_empty() {
            let part = rest.next()?;
            if part.tag != der::context(3) {
                continue;
            }
            let mut list = Der::new(part.der().expect(der::SEQUENCE)?);
            while !list.is_empty() {
                let mut extension = Der::new(list.expect(der::SEQUENCE)?);
                let oid = extension.expect(der::OID)?;
                if oid == OID_SUBJECT_KEY_ID {
                    let value = extension.expect(der::OCTET_STRING)?;
                    ids.subject = Some(only_value(value, der::OCTET_STRING)?);
                } else if oid == OID_AUTHORITY_KEY_ID {
                    let value = extension.expect(der::OCTET_STRING)?;
                    let first = Der::new(only_value(value, der::SEQUENCE)?).next()?;
                    ids.issuer = (first.tag == AUTHORITY_KEY_IDENTIFIER).then_some(first.value);
                }
            }
        }
        Ok(ids)
    }
}

pub(super) fn parse_extensions(ext_data: &[u8]) -> Result<ParsedExt, TlsError> {
    let exts = Der::new(ext_data).expect(der::SEQUENCE)?;
    let mut out = ParsedExt::default();

    for Extension {
        oid,
        critical,
        value,
    } in extensions(exts)?
    {
        if oid == OID_SAN {
            parse_subject_alt_names(value, &mut out)?;
        } else if oid == OID_BASIC_CONSTRAINTS {
            parse_basic_constraints(value, &mut out)?;
        } else if oid == OID_KEY_USAGE {
            let bits = only_value(value, der::BIT_STRING)?;
            out.key_usage = Some(decode_key_usage(bit_string_bytes(bits)?));
        } else if oid == OID_EKU {
            parse_extended_key_usage(value, &mut out)?;
        } else if oid == OID_NAME_CONSTRAINTS {
            out.name_constraints = Some(parse_name_constraints(value)?);
        } else if oid == OID_AIA {
            collect_ocsp_urls(value, &mut out.ocsp_urls)?;
        } else if oid == OID_CRL_DP {
            collect_crl_urls(value, &mut out.crl_urls);
        } else if critical {
            return Err(TlsError::BadCert);
        }
    }
    Ok(out)
}

fn parse_subject_alt_names(value: &[u8], out: &mut ParsedExt) -> Result<(), TlsError> {
    let mut g = Der::new(only_value(value, der::SEQUENCE)?);
    while !g.is_empty() {
        let name = g.next()?;
        if name.tag == 0x82 {
            // dNSName is an IA5String.
            if !name.value.is_ascii() {
                return Err(TlsError::BadCert);
            }
            let s = std::str::from_utf8(name.value).map_err(|_| TlsError::BadCert)?;
            out.san_dns.push(s.to_string());
        } else if name.tag == 0x87 {
            match name.value {
                [a, b, c, d] => out.san_ip.push(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d))),
                bytes if bytes.len() == 16 => {
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(bytes);
                    out.san_ip.push(IpAddr::V6(Ipv6Addr::from(raw)));
                }
                _ => return Err(TlsError::BadCert),
            }
        }
    }
    Ok(())
}

/// cA BOOLEAN DEFAULT FALSE, then pathLenConstraint INTEGER (0..MAX) OPTIONAL.
fn parse_basic_constraints(value: &[u8], out: &mut ParsedExt) -> Result<(), TlsError> {
    let mut b = Der::new(only_value(value, der::SEQUENCE)?);
    let mut field = if b.is_empty() { None } else { Some(b.next()?) };
    if let Some(t) = field.filter(|t| t.tag == der::BOOLEAN) {
        out.is_ca = der::boolean_value(t.value)?;
        field = if b.is_empty() { None } else { Some(b.next()?) };
    }
    if let Some(t) = field {
        if t.tag != der::INTEGER {
            return Err(TlsError::BadCert);
        }
        out.path_len = Some(der::uint_value(t.value)?);
    }
    if !b.is_empty() {
        return Err(TlsError::BadCert);
    }
    Ok(())
}

fn parse_extended_key_usage(value: &[u8], out: &mut ParsedExt) -> Result<(), TlsError> {
    let mut k = Der::new(only_value(value, der::SEQUENCE)?);
    let mut server_auth = false;
    let mut client_auth = false;
    while !k.is_empty() {
        let purpose = k.expect(der::OID)?;
        if purpose == EKU_SERVER_AUTH || purpose == EKU_ANY {
            server_auth = true;
        }
        if purpose == EKU_CLIENT_AUTH || purpose == EKU_ANY {
            client_auth = true;
        }
        if purpose == EKU_OCSP_SIGNING {
            out.eku_ocsp_signing = true;
        }
    }
    out.eku_server_auth = Some(server_auth);
    out.eku_client_auth = Some(client_auth);
    Ok(())
}

fn parse_name_constraints(value: &[u8]) -> Result<NameConstraints, TlsError> {
    let mut nc = Der::new(only_value(value, der::SEQUENCE)?);
    let mut constraints = NameConstraints::default();
    while !nc.is_empty() {
        let t = nc.next()?;
        if t.tag == der::context(0) {
            parse_name_subtrees(
                t.value,
                &mut constraints.permitted_dns,
                &mut constraints.permitted_ip,
            )?;
        } else if t.tag == der::context(1) {
            parse_name_subtrees(
                t.value,
                &mut constraints.excluded_dns,
                &mut constraints.excluded_ip,
            )?;
        }
    }
    Ok(constraints)
}

fn collect_ocsp_urls(value: &[u8], out: &mut Vec<String>) -> Result<(), TlsError> {
    let mut a = Der::new(only_value(value, der::SEQUENCE)?);
    while !a.is_empty() {
        let Ok(adv) = a.expect(der::SEQUENCE) else {
            break;
        };
        let mut ad = Der::new(adv);
        let Ok(method) = ad.expect(der::OID) else {
            continue;
        };
        let Ok(loc) = ad.next() else { continue };

        if method == OID_AD_OCSP && loc.tag == 0x86 {
            if let Ok(s) = std::str::from_utf8(loc.value) {
                out.push(s.to_string());
            }
        }
    }
    Ok(())
}

/// RFC 5280: the CRL issuer field names who signs, not where to fetch.
fn collect_crl_urls(value: &[u8], out: &mut Vec<String>) {
    let Ok(points) = only_value(value, der::SEQUENCE) else {
        return;
    };
    let mut points = Der::new(points);
    while let Ok(point) = points.expect(der::SEQUENCE) {
        let Ok(name) = Der::new(point).expect(der::context(0)) else {
            continue;
        };
        let Ok(full_name) = Der::new(name).expect(der::context(0)) else {
            continue;
        };
        let mut names = Der::new(full_name);
        while let Ok(general_name) = names.next() {
            if general_name.tag != 0x86 {
                continue;
            }
            if let Ok(uri) = std::str::from_utf8(general_name.value) {
                if uri.starts_with("http") {
                    out.push(uri.to_string());
                }
            }
        }
    }
}

fn parse_name_subtrees(
    data: &[u8],
    dns: &mut Vec<String>,
    ips: &mut Vec<IpConstraint>,
) -> Result<(), TlsError> {
    let mut d = Der::new(data);
    while !d.is_empty() {
        let st = d.next()?;
        if st.tag != der::SEQUENCE {
            return Err(TlsError::BadCert);
        }
        let mut sub = Der::new(st.value);
        let base = sub.next()?;
        match base.tag {
            0x82 => {
                let value = std::str::from_utf8(base.value).map_err(|_| TlsError::BadCert)?;
                if value.is_empty() || value.as_bytes().contains(&0) {
                    return Err(TlsError::BadCert);
                }
                dns.push(value.to_string());
            }
            0x87 => ips.push(parse_ip_constraint(base.value)?),
            _ => {
                return Err(TlsError::BadCert);
            }
        }

        while !sub.is_empty() {
            let extra = sub.next()?;
            if (extra.tag == 0x80 && extra.value.iter().any(|&b| b != 0)) || extra.tag == 0x81 {
                return Err(TlsError::BadCert);
            }
        }
    }
    Ok(())
}

/// Address followed by mask.
fn parse_ip_constraint(value: &[u8]) -> Result<IpConstraint, TlsError> {
    let (address, mask) = match value.len() {
        8 => (&value[..4], &value[4..]),
        32 => (&value[..16], &value[16..]),
        _ => return Err(TlsError::BadCert),
    };
    let prefix_len = contiguous_prefix_len(mask).ok_or(TlsError::BadCert)?;
    let address = if address.len() == 4 {
        IpAddr::V4(Ipv4Addr::new(
            address[0], address[1], address[2], address[3],
        ))
    } else {
        let mut raw = [0u8; 16];
        raw.copy_from_slice(address);
        IpAddr::V6(Ipv6Addr::from(raw))
    };
    Ok(IpConstraint {
        address,
        prefix_len,
    })
}

/// None when the mask has holes.
fn contiguous_prefix_len(mask: &[u8]) -> Option<u8> {
    let mut prefix = 0u8;
    let mut zero_seen = false;
    for &byte in mask {
        for bit in 0..8 {
            let set = byte & (0x80 >> bit) != 0;
            if set {
                if zero_seen {
                    return None;
                }
                prefix = prefix.checked_add(1)?;
            } else {
                zero_seen = true;
            }
        }
    }
    Some(prefix)
}

fn decode_key_usage(bits: &[u8]) -> u16 {
    let mut mask = 0u16;
    for n in 0u16..9 {
        let (byte, off) = ((n / 8) as usize, n % 8);
        if let Some(&b) = bits.get(byte) {
            if b & (0x80 >> off) != 0 {
                mask |= 1 << n;
            }
        }
    }
    mask
}

/// Other verifiers reject trailing bytes.
fn only_value(val: &[u8], tag: u8) -> Result<&[u8], TlsError> {
    let mut d = Der::new(val);
    let value = d.expect(tag)?;
    if !d.is_empty() {
        return Err(TlsError::BadCert);
    }
    Ok(value)
}

#[cfg(test)]
#[path = "../../tests/unit/x509/extension.rs"]
mod tests;
