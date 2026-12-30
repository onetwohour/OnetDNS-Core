//! Master file text for records and zones; `parse_zone` reads it back.

use onetdns_core::to_hex;
use onetdns_proto::{Name, RData, Record, RecordType};

use super::{svcb, Zone};

impl Zone {
    /// Writes the zone as master file text, for persisting dynamic updates. Names are sorted, so
    /// the same zone always gives the same text and a file comparison shows whether it changed.
    pub fn to_master_file(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("$ORIGIN {}\n", self.origin));
        out.push_str(";; File in which OnetDNS saves dynamic DNS updates. Keep the format when editing it by hand.\n");
        let soa = self.soa_record();
        out.push_str(&record_to_master_line(&soa));
        let mut names: Vec<&[u8]> = self.records.keys().collect();
        names.sort();
        for n in names {
            let Some(owner) = Name::from_uncompressed_wire(n) else {
                continue;
            };
            for r in self.records_for_key(n).unwrap_or_default() {
                if r.rtype() != RecordType::SOA {
                    if let Some(record) = r.materialize(&owner, &self.aaaa_arena, &self.other_arena)
                    {
                        out.push_str(&record_to_master_line(&record));
                    }
                }
            }
        }
        out
    }
}

fn svcb_text(priority: u16, target: &Name, params: &[(u16, Box<[u8]>)]) -> String {
    let mut s = format!("{priority} {target}");
    for (key, value) in params {
        s.push(' ');
        s.push_str(&svcb::param_text(*key, value));
    }
    s
}

/// The ech value uses this form.
pub(crate) fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

/// Quotes and escapes for master files: backslash before quotes and backslashes, three-digit
/// decimal escapes for bytes outside printable ASCII and for comment and parenthesis characters,
/// which not every reader takes as part of a quoted string.
pub(crate) fn escape_char_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() + 2);
    s.push('"');
    for &b in bytes {
        match b {
            b'"' | b'\\' => {
                s.push('\\');
                s.push(b as char);
            }
            0x20..=0x7e if b != b';' && b != b'(' && b != b')' => s.push(b as char),
            _ => {
                s.push('\\');
                let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:03}"));
            }
        }
    }
    s.push('"');
    s
}

/// One record as `owner TTL IN type data` and a line end. The owner ends in a dot: a relative name
/// would read back as a different name depending on the origin.
pub fn record_to_master_line(r: &Record) -> String {
    let rtype = match &r.rdata {
        RData::Unknown(number, _) => format!("TYPE{number}").into(),
        known => known.record_type().text(),
    };
    format!("{} {} IN {rtype} {}\n", r.name, r.ttl, rdata_text(&r.rdata))
}

/// The data as master files have it. Names are absolute and keep their case: an SVCB target is
/// signed as written. Types this server does not interpret are in generic form, so the round trip
/// is lossless.
pub fn rdata_text(rdata: &RData) -> String {
    match rdata {
        RData::A(ip) => ip.to_string(),
        RData::Aaaa(ip) => ip.to_string(),
        RData::Ns(n) | RData::Cname(n) | RData::Dname(n) | RData::Ptr(n) => n.to_string(),
        RData::Mx {
            preference,
            exchange,
        } => format!("{preference} {exchange}"),
        RData::Txt(parts) => parts
            .iter()
            .map(|p| escape_char_string(p))
            .collect::<Vec<_>>()
            .join(" "),
        RData::Soa(s) => format!(
            "{} {} {} {} {} {} {}",
            s.mname, s.rname, s.serial, s.refresh, s.retry, s.expire, s.minimum
        ),
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => format!("{priority} {weight} {port} {target}"),
        RData::Caa { flags, tag, value } => format!(
            "{flags} {} {}",
            escape_char_string(tag),
            escape_char_string(value)
        ),
        RData::Tlsa {
            usage,
            selector,
            matching,
            data,
        } => format!("{usage} {selector} {matching} {}", to_hex(data)),
        RData::Sshfp {
            algorithm,
            fp_type,
            fingerprint,
        } => format!("{algorithm} {fp_type} {}", to_hex(fingerprint)),
        RData::Naptr(naptr) => format!(
            "{} {} {} {} {} {}",
            naptr.order,
            naptr.preference,
            escape_char_string(&naptr.flags),
            escape_char_string(&naptr.services),
            escape_char_string(&naptr.regexp),
            naptr.replacement
        ),
        RData::Uri {
            priority,
            weight,
            target,
        } => format!("{priority} {weight} {}", escape_char_string(target)),
        RData::Svcb {
            priority,
            target,
            params,
        }
        | RData::Https {
            priority,
            target,
            params,
        } => svcb_text(*priority, target, params),
        RData::Unknown(_, raw) => format!("\\# {} {}", raw.len(), to_hex(raw)),
    }
}

#[cfg(test)]
#[path = "../tests/unit/text.rs"]
mod tests;
