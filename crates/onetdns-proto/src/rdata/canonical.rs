//! Canonical form (RFC 4034): RDATA as a signature covers it, and what tells two records apart.
//! The canonical order of names is [`Name::canonical_cmp`](crate::Name::canonical_cmp).

use super::{obsolete, RData, Record, RecordType};

impl RData {
    /// Lowercases names only in the types RFC 4034 and RFC 3597 list; lowercasing others would
    /// diverge from the signer. Other unparsed RDATA is used as received, so unknown types still
    /// validate.
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.push_canonical(&mut out);
        out
    }

    #[expect(clippy::too_many_lines)]
    fn push_canonical(&self, out: &mut Vec<u8>) {
        match self {
            RData::A(ip) => out.extend_from_slice(&ip.octets()),
            RData::Aaaa(ip) => out.extend_from_slice(&ip.octets()),
            RData::Ns(n) | RData::Cname(n) | RData::Dname(n) | RData::Ptr(n) => {
                n.push_canonical_key(out)
            }
            RData::Mx {
                preference,
                exchange,
            } => {
                out.extend_from_slice(&preference.to_be_bytes());
                exchange.push_canonical_key(out);
            }
            RData::Txt(chunks) => {
                for c in chunks {
                    out.push(c.len() as u8);
                    out.extend_from_slice(c);
                }
            }
            RData::Soa(s) => {
                s.mname.push_canonical_key(out);
                s.rname.push_canonical_key(out);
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
                target.push_canonical_key(out);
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
                naptr.replacement.push_canonical_key(out);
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
                out.extend_from_slice(target.as_uncompressed_wire());
                for (key, val) in params {
                    out.extend_from_slice(&key.to_be_bytes());
                    out.extend_from_slice(&(val.len() as u16).to_be_bytes());
                    out.extend_from_slice(val);
                }
            }
            RData::Unknown(rtype, raw) => match obsolete::canonical(RecordType(*rtype), raw) {
                Some(lowered) => out.extend_from_slice(&lowered),
                None => out.extend_from_slice(raw),
            },
        }
    }
}

impl Record {
    /// The record in canonical form without its TTL, which RFC 2181 leaves out when comparing
    /// records. Two records are the same record exactly when their keys are equal.
    pub fn canonical_key(&self) -> Vec<u8> {
        let mut out = self.name.canonical_key();
        out.extend_from_slice(&self.rtype.0.to_be_bytes());
        out.extend_from_slice(&self.class.0.to_be_bytes());
        self.rdata.push_canonical(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Name;

    #[test]
    /// RFC 3597 lists the obsolete types whose names a signer lowercases. NSAP-PTR is not among
    /// them, and bytes that do not follow the type's layout are taken as they are.
    fn obsolete_types_lowercase_the_names_rfc_3597_lists() {
        let rp = [1, b'M', 0, 2, b'T', b'x', 0];
        assert_eq!(
            RData::Unknown(17, rp.to_vec()).canonical(),
            [1, b'm', 0, 2, b't', b'x', 0],
            "both RP names must be lowercased"
        );
        let nsap_ptr = [1, b'M', 0];
        assert_eq!(
            RData::Unknown(23, nsap_ptr.to_vec()).canonical(),
            nsap_ptr,
            "the NSAP-PTR name must stay as received"
        );
        let cut_short = [1, b'M'];
        assert_eq!(
            RData::Unknown(17, cut_short.to_vec()).canonical(),
            cut_short,
            "bytes outside the layout must stay as received"
        );
    }

    #[test]
    /// The owner and the names RFC 4034 lists compare without case, the TTL not at all; a name
    /// in a type outside that list, such as the SVCB target, keeps its case.
    fn records_are_the_same_exactly_when_their_canonical_keys_are() {
        let name = |text: &str| Name::from_str(text).unwrap();
        let mx = |owner: &str, ttl: u32, exchange: &str| {
            Record::new(
                name(owner),
                ttl,
                RData::Mx {
                    preference: 10,
                    exchange: name(exchange),
                },
            )
        };
        let svcb = |target: &str| {
            Record::new(
                name("svc.test"),
                60,
                RData::Svcb {
                    priority: 1,
                    target: name(target),
                    params: Box::new([]),
                },
            )
        };
        let key = mx("x.test", 60, "Mail.test").canonical_key();
        assert_eq!(key, mx("X.TEST", 300, "mail.TEST").canonical_key());
        assert_ne!(key, mx("x.test", 60, "mail2.test").canonical_key());
        assert_ne!(key, mx("y.test", 60, "mail.test").canonical_key());
        let mut chaos = mx("x.test", 60, "mail.test");
        chaos.class = crate::DnsClass(3);
        assert_ne!(key, chaos.canonical_key());
        assert_ne!(
            svcb("Target.test").canonical_key(),
            svcb("target.test").canonical_key()
        );
    }
}
