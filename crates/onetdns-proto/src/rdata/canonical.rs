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
#[path = "../../tests/unit/rdata/canonical.rs"]
mod tests;
