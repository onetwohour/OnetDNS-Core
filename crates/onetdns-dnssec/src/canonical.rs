//! Canonical form and order (RFC 4034): names and RDATA as a signature covers them, and the
//! order an NSEC chain follows.

use std::cmp::Ordering;

use onetdns_proto::{Name, RData};

/// RFC 4034 canonical order: labels compared from the TLD end, so siblings sit next to each other
/// and an NSEC interval holds. A shorter name sorts first. The labels are collected once and read
/// backwards, since reversing the iterator rescans the name per step and a sort comparator would
/// turn quadratic.
pub fn canonical_name_cmp(a: &Name, b: &Name) -> Ordering {
    // A wire name is at most 255 octets and each non-root label has a length octet, so there are at
    // most 127 labels and this array needs no heap. `take` only guards a broken invariant.
    const MAX_LABELS: usize = 128;
    let empty: &[u8] = &[];
    let mut abuf = [empty; MAX_LABELS];
    let mut bbuf = [empty; MAX_LABELS];
    let mut an = 0usize;
    for label in a.labels().take(MAX_LABELS) {
        abuf[an] = label;
        an += 1;
    }
    let mut bn = 0usize;
    for label in b.labels().take(MAX_LABELS) {
        bbuf[bn] = label;
        bn += 1;
    }
    loop {
        match (an, bn) {
            (0, 0) => return Ordering::Equal,
            (0, _) => return Ordering::Less,
            (_, 0) => return Ordering::Greater,
            _ => {
                an -= 1;
                bn -= 1;
                match canonical_label_cmp(abuf[an], bbuf[bn]) {
                    Ordering::Equal => continue,
                    other => return other,
                }
            }
        }
    }
}

/// Case-insensitive by octet; a shorter common prefix sorts first. A case-sensitive compare would
/// give one name two positions and break denial proofs.
fn canonical_label_cmp(a: &[u8], b: &[u8]) -> Ordering {
    for (x, y) in a.iter().zip(b.iter()) {
        let (lx, ly) = (x.to_ascii_lowercase(), y.to_ascii_lowercase());
        if lx != ly {
            return lx.cmp(&ly);
        }
    }
    a.len().cmp(&b.len())
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_name_cmp_orders_deep_names() {
        let deep = |first: &str| {
            let mut s = String::from(first);
            for _ in 0..60 {
                s.push_str(".a");
            }
            s.push_str(".test");
            Name::from_str(&s).unwrap()
        };
        let a = deep("a");
        let b = deep("b");
        assert_eq!(canonical_name_cmp(&a, &b), Ordering::Less);
        assert_eq!(canonical_name_cmp(&b, &a), Ordering::Greater);
        assert_eq!(canonical_name_cmp(&a, &a), Ordering::Equal);

        let parent = Name::from_str("test").unwrap();
        assert_eq!(canonical_name_cmp(&parent, &a), Ordering::Less);
        assert_eq!(canonical_name_cmp(&a, &parent), Ordering::Greater);
    }
}
