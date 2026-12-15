//! Canonical form (RFC 4034): names and RDATA as a signature covers them. The canonical order
//! is [`Name::canonical_cmp`].

use onetdns_proto::{Name, RData};

/// Never compressed, since the signed data must not depend on message position.
pub(crate) fn canonical_name_into(name: &Name, out: &mut Vec<u8>) {
    for label in name.labels() {
        out.push(label.len() as u8);
        for &b in label {
            out.push(b.to_ascii_lowercase());
        }
    }
    out.push(0);
}

/// Lowercases names only in the types RFC 4034 lists; lowercasing others would diverge from the
/// signer. Unparsed RDATA is used as received, so unknown types still validate.
#[expect(clippy::too_many_lines)]
pub fn canonical_rdata(rd: &RData) -> Vec<u8> {
    let mut out = Vec::new();
    match rd {
        RData::A(ip) => out.extend_from_slice(&ip.octets()),
        RData::Aaaa(ip) => out.extend_from_slice(&ip.octets()),
        RData::Ns(n) | RData::Cname(n) | RData::Dname(n) | RData::Ptr(n) => {
            canonical_name_into(n, &mut out)
        }
        RData::Mx {
            preference,
            exchange,
        } => {
            out.extend_from_slice(&preference.to_be_bytes());
            canonical_name_into(exchange, &mut out);
        }
        RData::Txt(chunks) => {
            for c in chunks {
                out.push(c.len() as u8);
                out.extend_from_slice(c);
            }
        }
        RData::Soa(s) => {
            canonical_name_into(&s.mname, &mut out);
            canonical_name_into(&s.rname, &mut out);
            out.extend_from_slice(&s.serial.to_be_bytes());
            out.extend_from_slice(&s.refresh.to_be_bytes());
            out.extend_from_slice(&s.retry.to_be_bytes());
            out.extend_from_slice(&s.expire.to_be_bytes());
            out.extend_from_slice(&s.minimum.to_be_bytes());
        }
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            out.extend_from_slice(&priority.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            canonical_name_into(target, &mut out);
        }
        RData::Caa { flags, tag, value } => {
            out.push(*flags);
            out.push(tag.len() as u8);
            out.extend_from_slice(tag);
            out.extend_from_slice(value);
        }
        RData::Tlsa {
            usage,
            selector,
            matching,
            data,
        } => {
            out.push(*usage);
            out.push(*selector);
            out.push(*matching);
            out.extend_from_slice(data);
        }
        RData::Sshfp {
            algorithm,
            fp_type,
            fingerprint,
        } => {
            out.push(*algorithm);
            out.push(*fp_type);
            out.extend_from_slice(fingerprint);
        }
        RData::Naptr(naptr) => {
            out.extend_from_slice(&naptr.order.to_be_bytes());
            out.extend_from_slice(&naptr.preference.to_be_bytes());
            for s in [&naptr.flags, &naptr.services, &naptr.regexp] {
                out.push(s.len() as u8);
                out.extend_from_slice(s);
            }
            canonical_name_into(&naptr.replacement, &mut out);
        }
        RData::Uri {
            priority,
            weight,
            target,
        } => {
            out.extend_from_slice(&priority.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(target);
        }
        RData::Svcb {
            priority,
            target,
            params,
        }
        | RData::Https {
            priority,
            target,
            params,
        } => {
            out.extend_from_slice(&priority.to_be_bytes());

            for label in target.labels() {
                out.push(label.len() as u8);
                out.extend_from_slice(label);
            }
            out.push(0);
            for (key, val) in params {
                out.extend_from_slice(&key.to_be_bytes());
                out.extend_from_slice(&(val.len() as u16).to_be_bytes());
                out.extend_from_slice(val);
            }
        }
        RData::Unknown(_, raw) => out.extend_from_slice(raw),
    }
    out
}
