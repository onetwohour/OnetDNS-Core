use std::io::{self, Write};

use onetdns_core::to_hex;
use onetdns_proto::{Name, RData, Record, RecordType};

use super::source::{SourceDigest, ZoneText};
use super::{svcb, Zone};

impl Zone {
    pub fn write_master_file(&self, signed: bool, out: impl Write) -> io::Result<SourceDigest> {
        let mut text = ZoneText::new(out);
        text.push(&format!("$ORIGIN {}\n", self.origin))?;
        text.push(";; File in which OnetDNS saves dynamic DNS updates. Keep the format when editing it by hand.\n")?;
        text.push(&record_to_master_line(&self.soa_record()))?;
        for record in self.all_records() {
            if record.rtype != RecordType::SOA {
                text.push(&record_to_master_line(&record))?;
            }
        }
        text.finish(signed)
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

pub fn record_to_master_line(r: &Record) -> String {
    let rtype = match &r.rdata {
        RData::Unknown(number, _) => format!("TYPE{number}").into(),
        known => known.record_type().text(),
    };
    format!("{} {} IN {rtype} {}\n", r.name, r.ttl, rdata_text(&r.rdata))
}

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
