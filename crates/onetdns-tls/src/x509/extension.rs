//! Extensions: the format certificates, CRLs, and OCSP responses share, and the
//! certificate extensions identity decisions read.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{IpConstraint, NameConstraints};
use crate::der::{self, bit_string_bytes, Der};
use crate::TlsError;

/// Host name matching uses only the values here.
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
/// Whether it is a CA, and the path length.
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// Tells server authentication from client authentication.
const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
/// Bounds the names a CA may issue.
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];

/// Holds the OCSP address.
const OID_AIA: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
const OID_CRL_DP: &[u8] = &[0x55, 0x1d, 0x1f];
const OID_AD_OCSP: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];

const EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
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
    /// When set and the extension cannot be interpreted, the certificate, CRL, or OCSP response
    /// holding it must not be used.
    pub critical: bool,
    /// The extension value inside the OCTET STRING.
    pub value: &'a [u8],
}

/// Certificates, CRLs, and OCSP responses share this format. Rejects an extension that appears
/// twice: which one is followed differs by implementation, and that difference is a bypass.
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

/// Fails on an unknown critical extension.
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
            // dNSName is an IA5String. Taking a non-ASCII value as a name would pass
            // certificates other verifiers reject.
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

/// cA BOOLEAN DEFAULT FALSE, then pathLenConstraint INTEGER (0..MAX) OPTIONAL, and nothing else.
/// Passing other orders, duplicates, or unknown values would read it differently from other
/// verifiers.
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

/// The http URIs in the full names of the CRL distribution points (RFC 5280). The CRL issuer field
/// names who signs the list, not where to fetch it.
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

/// Ignoring trailing bytes would accept certificates other verifiers reject.
fn only_value(val: &[u8], tag: u8) -> Result<&[u8], TlsError> {
    let mut d = Der::new(val);
    let value = d.expect(tag)?;
    if !d.is_empty() {
        return Err(TlsError::BadCert);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Ignoring it would drop the constraint.
    fn nameconstraints_unsupported_form_rejected() {
        let data = [0x30, 0x05, 0x81, 0x03, b'a', b'b', b'c'];
        let (mut dns, mut ips) = (Vec::new(), Vec::new());
        assert_eq!(
            parse_name_subtrees(&data, &mut dns, &mut ips),
            Err(TlsError::BadCert)
        );
    }

    #[test]
    fn nameconstraints_nonzero_minimum_rejected() {
        let data = [0x30, 0x06, 0x82, 0x01, b'a', 0x80, 0x01, 0x01];
        let (mut dns, mut ips) = (Vec::new(), Vec::new());
        assert_eq!(
            parse_name_subtrees(&data, &mut dns, &mut ips),
            Err(TlsError::BadCert)
        );
    }

    #[test]
    fn nameconstraints_dns_subtree_still_parses() {
        let mut d = vec![0x30u8, 0x06, 0x82, 0x04];
        d.extend_from_slice(b"ex.c");
        let (mut dns, mut ips) = (Vec::new(), Vec::new());
        assert_eq!(parse_name_subtrees(&d, &mut dns, &mut ips), Ok(()));
        assert_eq!(dns, vec!["ex.c".to_string()]);
    }

    #[test]
    fn duplicate_extension_rejected() {
        let dup = [
            0x30, 0x16, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00, 0x30,
            0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00,
        ];
        assert!(matches!(parse_extensions(&dup), Err(TlsError::BadCert)));

        let one = [
            0x30, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00,
        ];
        assert!(parse_extensions(&one).is_ok());
    }

    /// All test inputs are shorter than 128 bytes.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, u8::try_from(content.len()).unwrap()];
        out.extend_from_slice(content);
        out
    }

    /// `critical` is the BOOLEAN content byte.
    fn one_extension(oid: &[u8], critical: Option<&[u8]>, value: &[u8]) -> Vec<u8> {
        let mut ext = tlv(der::OID, oid);
        if let Some(critical) = critical {
            ext.extend(tlv(der::BOOLEAN, critical));
        }
        ext.extend(tlv(der::OCTET_STRING, value));
        tlv(der::SEQUENCE, &tlv(der::SEQUENCE, &ext))
    }

    fn basic_constraints(fields: &[u8]) -> Vec<u8> {
        one_extension(OID_BASIC_CONSTRAINTS, None, &tlv(der::SEQUENCE, fields))
    }

    #[test]
    /// Accepting certificates other verifiers reject would split verdicts between verifiers.
    fn extension_structure_is_strict_der() {
        let empty_seq = tlv(der::SEQUENCE, &[]);
        let with_critical =
            |critical: &[u8]| one_extension(OID_BASIC_CONSTRAINTS, Some(critical), &empty_seq);
        assert!(parse_extensions(&with_critical(&[0xFF])).is_ok());
        assert!(parse_extensions(&with_critical(&[0x00])).is_ok());
        for critical in [&[][..], &[0x01], &[0xFF, 0xFF]] {
            assert!(
                parse_extensions(&with_critical(critical)).is_err(),
                "BOOLEAN {critical:02x?}"
            );
        }

        let mut trailing = tlv(der::OID, OID_BASIC_CONSTRAINTS);
        trailing.extend(tlv(der::OCTET_STRING, &empty_seq));
        trailing.extend(tlv(der::NULL, &[]));
        let trailing = tlv(der::SEQUENCE, &tlv(der::SEQUENCE, &trailing));
        assert!(parse_extensions(&trailing).is_err(), "extnValue 뒤의 값");

        let empty_bits = tlv(der::BIT_STRING, &[0x00]);
        for (oid, value) in [
            (OID_SAN, &empty_seq),
            (OID_BASIC_CONSTRAINTS, &empty_seq),
            (OID_KEY_USAGE, &empty_bits),
            (OID_EKU, &empty_seq),
            (OID_NAME_CONSTRAINTS, &empty_seq),
            (OID_AIA, &empty_seq),
        ] {
            assert!(
                parse_extensions(&one_extension(oid, None, value)).is_ok(),
                "{oid:02x?}"
            );
            let mut tail = value.clone();
            tail.extend(tlv(der::NULL, &[]));
            assert!(
                parse_extensions(&one_extension(oid, None, &tail)).is_err(),
                "extnValue 안에서 값 뒤에 붙은 NULL {oid:02x?}"
            );
        }
    }

    #[test]
    /// It may limit what the certificate allows, and skipping it would drop that limit.
    fn unknown_critical_extension_rejected() {
        let unknown = [0x2a, 0x03, 0x04];
        let empty_seq = tlv(der::SEQUENCE, &[]);
        let with_critical =
            |critical| parse_extensions(&one_extension(&unknown, critical, &empty_seq));
        assert!(with_critical(None).is_ok());
        assert!(with_critical(Some(&[0x00])).is_ok());
        assert!(with_critical(Some(&[0xFF])).is_err());
    }

    #[test]
    fn basic_constraints_follow_the_grammar() {
        let ca = tlv(der::BOOLEAN, &[0xFF]);
        let zero = tlv(der::INTEGER, &[0x00]);

        let mut ca_zero = ca.clone();
        ca_zero.extend(&zero);
        let parsed = parse_extensions(&basic_constraints(&ca_zero)).unwrap();
        assert!(parsed.is_ca);
        assert_eq!(parsed.path_len, Some(0));

        let parsed = parse_extensions(&basic_constraints(&ca)).unwrap();
        assert!(parsed.is_ca);
        assert_eq!(parsed.path_len, None);

        let mut negative = ca.clone();
        negative.extend(tlv(der::INTEGER, &[0xFF]));
        assert!(
            parse_extensions(&basic_constraints(&negative)).is_err(),
            "pathLen -1"
        );

        let mut huge = ca.clone();
        huge.extend(tlv(der::INTEGER, &[0x01, 0x00, 0x00, 0x00, 0x00]));
        assert!(
            parse_extensions(&basic_constraints(&huge)).is_err(),
            "pathLen 이 u32 를 넘음"
        );

        let mut reversed = zero.clone();
        reversed.extend(&ca);
        assert!(
            parse_extensions(&basic_constraints(&reversed)).is_err(),
            "순서가 뒤바뀜"
        );

        let mut twice = ca.clone();
        twice.extend(&ca);
        assert!(
            parse_extensions(&basic_constraints(&twice)).is_err(),
            "cA 가 두 번"
        );

        let mut extra = ca_zero.clone();
        extra.extend(tlv(der::NULL, &[]));
        assert!(
            parse_extensions(&basic_constraints(&extra)).is_err(),
            "모르는 값"
        );
    }

    #[test]
    fn eku_and_san_reject_foreign_values() {
        let mut purposes = tlv(der::OID, EKU_SERVER_AUTH);
        let eku = one_extension(OID_EKU, None, &tlv(der::SEQUENCE, &purposes));
        assert_eq!(parse_extensions(&eku).unwrap().eku_server_auth, Some(true));
        purposes.extend(tlv(der::NULL, &[]));
        let eku = one_extension(OID_EKU, None, &tlv(der::SEQUENCE, &purposes));
        assert!(parse_extensions(&eku).is_err());

        let san = |name: &[u8]| one_extension(OID_SAN, None, &tlv(der::SEQUENCE, &tlv(0x82, name)));
        assert_eq!(
            parse_extensions(&san(b"example.com")).unwrap().san_dns,
            ["example.com"]
        );
        assert!(parse_extensions(&san("예시.com".as_bytes())).is_err());
    }

    #[test]
    /// A URI in the CRL issuer field names who signs the list, not where to fetch it.
    fn crl_urls_come_from_full_names_only() {
        let uri = |text: &str| tlv(0x86, text.as_bytes());
        let name = |choice: u8, text: &str| tlv(der::context(0), &tlv(choice, &uri(text)));
        let mut signed_elsewhere = name(der::context(0), "http://a.test/crl");
        signed_elsewhere.extend(tlv(der::context(2), &uri("http://issuer.test/")));
        let points = [
            tlv(der::SEQUENCE, &signed_elsewhere),
            tlv(
                der::SEQUENCE,
                &name(der::context(1), "http://relative.test/crl"),
            ),
            tlv(der::SEQUENCE, &name(der::context(0), "ldap://b.test/crl")),
        ]
        .concat();
        let crl_dp = one_extension(OID_CRL_DP, None, &tlv(der::SEQUENCE, &points));
        assert_eq!(
            parse_extensions(&crl_dp).unwrap().crl_urls,
            ["http://a.test/crl"]
        );
    }
}
