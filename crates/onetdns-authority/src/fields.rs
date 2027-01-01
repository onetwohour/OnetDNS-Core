mod svcb;

use std::fmt::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use onetdns_core::date::{digits_from_unix, unix_from_digits};
use onetdns_core::{
    base32hex_digits, push_ascii, push_base64, push_decimal, push_hex, read_base32hex, read_base64,
    read_hex,
};
use onetdns_dnssec::sign::push_type_bitmap;
use onetdns_proto::labels::{split_name, MAX_NAME_LEN};
use onetdns_proto::master_file::read_string;
use onetdns_proto::name::read_text;
use onetdns_proto::{Labels, RecordType};

#[derive(Clone, Copy)]
enum Field {
    Byte,
    Short,
    Long,
    Seconds,
    Time,
    Ipv4,
    Ipv6,
    Name,
    Type,
    String,
    Salt,
    Hash,
    Text,
    Strings,
    Hex(usize),
    Base64,
    Types,
    Parameters,
}

fn layout(rtype: RecordType) -> &'static [(&'static str, Field)] {
    use Field::{
        Base64, Byte, Hash, Hex, Ipv4, Ipv6, Long, Name, Parameters, Salt, Seconds, Short, String,
        Strings, Text, Time, Type, Types,
    };
    match rtype {
        RecordType::A => &[("address", Ipv4)],
        RecordType::AAAA => &[("address", Ipv6)],
        RecordType::NS | RecordType::CNAME | RecordType::DNAME | RecordType::PTR => {
            &[("target", Name)]
        }
        RecordType::SOA => &[
            ("primary server", Name),
            ("mailbox", Name),
            ("serial", Long),
            ("refresh", Seconds),
            ("retry", Seconds),
            ("expire", Seconds),
            ("minimum", Seconds),
        ],
        RecordType::MX => &[("preference", Short), ("exchange", Name)],
        RecordType::TXT => &[("text", Strings)],
        RecordType::SRV => &[
            ("priority", Short),
            ("weight", Short),
            ("port", Short),
            ("target", Name),
        ],
        RecordType::NAPTR => &[
            ("order", Short),
            ("preference", Short),
            ("flags", String),
            ("services", String),
            ("regexp", String),
            ("replacement", Name),
        ],
        RecordType::URI => &[("priority", Short), ("weight", Short), ("target", Text)],
        RecordType::CAA => &[("flags", Byte), ("tag", String), ("value", Text)],
        RecordType::TLSA => &[
            ("usage", Byte),
            ("selector", Byte),
            ("matching type", Byte),
            ("certificate data", Hex(1)),
        ],
        RecordType::SSHFP => &[
            ("algorithm", Byte),
            ("fingerprint type", Byte),
            ("fingerprint", Hex(1)),
        ],
        RecordType::SVCB | RecordType::HTTPS => &[
            ("priority", Short),
            ("target", Name),
            ("parameters", Parameters),
        ],
        RecordType::DS | RecordType::CDS => &[
            ("key tag", Short),
            ("algorithm", Byte),
            ("digest type", Byte),
            ("digest", Hex(1)),
        ],
        RecordType::DNSKEY | RecordType::CDNSKEY => &[
            ("flags", Short),
            ("protocol", Byte),
            ("algorithm", Byte),
            ("public key", Base64),
        ],
        RecordType::RRSIG => &[
            ("covered type", Type),
            ("algorithm", Byte),
            ("label count", Byte),
            ("original TTL", Seconds),
            ("expiration", Time),
            ("inception", Time),
            ("key tag", Short),
            ("signer", Name),
            ("signature", Base64),
        ],
        RecordType::NSEC => &[("next name", Name), ("types", Types)],
        RecordType::NSEC3 => &[
            ("hash algorithm", Byte),
            ("flags", Byte),
            ("iterations", Short),
            ("salt", Salt),
            ("next hash", Hash),
            ("types", Types),
        ],
        RecordType::NSEC3PARAM => &[
            ("hash algorithm", Byte),
            ("flags", Byte),
            ("iterations", Short),
            ("salt", Salt),
        ],
        // RFC 8976 allows no digest under 12 bytes.
        RecordType::ZONEMD => &[
            ("serial", Long),
            ("scheme", Byte),
            ("hash algorithm", Byte),
            ("digest", Hex(12)),
        ],
        _ => &[],
    }
}

pub(super) fn read(
    rtype: RecordType,
    mut fields: &[&str],
    origin: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let shown = rtype.text();
    if let [r"\#", generic @ ..] = fields {
        return read_generic(generic, out).map_err(|why| format!("{shown} RDATA {why}"));
    }
    let layout = layout(rtype);
    if layout.is_empty() {
        return Err(format!("{shown} records must use the RFC 3597 \\# format"));
    }
    for &(what, field) in layout {
        let read = match field {
            Field::Parameters => svcb::read_params(std::mem::take(&mut fields), out).map(Some)?,
            Field::Types => read_types(std::mem::take(&mut fields), out),
            _ if fields.is_empty() => return Err(format!("{shown} RDATA is incomplete")),
            Field::Strings => read_strings(std::mem::take(&mut fields), out),
            Field::Hex(least) => read_digest(std::mem::take(&mut fields), least, out),
            Field::Base64 => read_base64(std::mem::take(&mut fields), out),
            _ => {
                let text = fields[0];
                fields = &fields[1..];
                read_one(field, text, origin, out)
                    .ok_or_else(|| format!("Invalid {shown} {what}: {text}"))
                    .map(Some)?
            }
        };
        read.ok_or_else(|| format!("Invalid {shown} {what}"))?;
    }
    match fields {
        [] => Ok(()),
        [extra, ..] => Err(format!("{shown} RDATA has extra text: {extra}")),
    }
}

fn read_generic(fields: &[&str], out: &mut Vec<u8>) -> Result<(), &'static str> {
    let [len, hex @ ..] = fields else {
        return Err("has no length after \\#");
    };
    let start = out.len();
    read_hex(hex, out).ok_or("is not valid hex")?;
    let written = out.len() - start;
    let matches = len.parse() == Ok(written);
    matches
        .then_some(())
        .ok_or("does not have the length written after \\#")
}

fn read_one(field: Field, text: &str, origin: &[u8], out: &mut Vec<u8>) -> Option<()> {
    match field {
        Field::Byte => out.push(number(text)?),
        Field::Short => out.extend(number::<u16>(text)?.to_be_bytes()),
        Field::Long => out.extend(number::<u32>(text)?.to_be_bytes()),
        Field::Seconds => out.extend(seconds(text)?.to_be_bytes()),
        Field::Time => out.extend(time(text)?.to_be_bytes()),
        Field::Ipv4 => out.extend(Ipv4Addr::from_str(text).ok()?.octets()),
        Field::Ipv6 => out.extend(Ipv6Addr::from_str(text).ok()?.octets()),
        Field::Name => {
            let mut wire = [0; MAX_NAME_LEN];
            let text = if text == "@" { "" } else { text };
            let len = read_text(text, origin, &mut wire).ok()?;
            out.extend_from_slice(&wire[..len]);
        }
        Field::Type => out.extend(RecordType::from_name(text)?.0.to_be_bytes()),
        Field::String => counted(out, |out| read_string(text, out))?,
        Field::Text => read_string(text, out)?,
        Field::Salt if text == "-" => out.push(0),
        Field::Salt => counted(out, |out| read_hex(&[text], out))?,
        Field::Hash => counted(out, |out| read_base32hex(text.as_bytes(), out))?,
        Field::Strings | Field::Hex(_) | Field::Base64 | Field::Types | Field::Parameters => {
            return None;
        }
    }
    Some(())
}

fn number<T: FromStr>(text: &str) -> Option<T> {
    text.parse().ok().filter(|_| !text.starts_with('+'))
}

pub(super) fn seconds(text: &str) -> Option<u32> {
    if !text.starts_with(|first: char| first.is_ascii_digit()) {
        return None;
    }
    let (mut total, mut number, mut digits) = (0u32, 0u32, false);
    for byte in text.bytes() {
        if byte.is_ascii_digit() {
            number = number
                .checked_mul(10)?
                .checked_add(u32::from(byte - b'0'))?;
            digits = true;
            continue;
        }
        let unit = match byte.to_ascii_lowercase() {
            b's' => 1,
            b'm' => 60,
            b'h' => 3600,
            b'd' => 86_400,
            b'w' => 604_800,
            _ => return None,
        };
        total = total.checked_add(number.checked_mul(unit).filter(|_| digits)?)?;
        (number, digits) = (0, false);
    }
    total.checked_add(number)
}

/// RFC 4034: a number of up to ten digits, or `YYYYMMDDHHmmSS`.
fn time(text: &str) -> Option<u32> {
    match text.as_bytes().try_into() {
        Ok(digits) => u32::try_from(unix_from_digits(digits)?).ok(),
        Err(_) => number(text),
    }
}

fn counted(out: &mut Vec<u8>, read: impl FnOnce(&mut Vec<u8>) -> Option<()>) -> Option<()> {
    let at = out.len();
    out.push(0);
    read(out)?;
    out[at] = u8::try_from(out.len() - at - 1).ok()?;
    Some(())
}

fn read_strings(fields: &[&str], out: &mut Vec<u8>) -> Option<()> {
    fields
        .iter()
        .try_for_each(|field| counted(out, |out| read_string(field, out)))
}

fn read_digest(fields: &[&str], least: usize, out: &mut Vec<u8>) -> Option<()> {
    let start = out.len();
    read_hex(fields, out)?;
    (out.len() - start >= least).then_some(())
}

fn read_types(fields: &[&str], out: &mut Vec<u8>) -> Option<()> {
    let types = fields
        .iter()
        .map(|field| Some(RecordType::from_name(field)?.0));
    let mut types: Vec<u16> = types.collect::<Option<_>>()?;
    types.sort_unstable();
    push_type_bitmap(&types, out);
    Some(())
}

pub(super) fn write(rtype: RecordType, wire: &[u8], out: &mut String) {
    let start = out.len();
    if write_fields(rtype, wire, out).is_none() {
        out.truncate(start);
        let _ = write!(out, "\\# {} ", wire.len());
        push_hex(out, wire);
    }
}

fn write_fields(rtype: RecordType, wire: &[u8], out: &mut String) -> Option<()> {
    let layout = layout(rtype);
    let mut wire = Wire(wire);
    for (at, &(_, field)) in layout.iter().enumerate() {
        if at > 0 && !matches!(field, Field::Types | Field::Parameters) {
            out.push(' ');
        }
        write_field(field, &mut wire, out)?;
    }
    (!layout.is_empty() && wire.0.is_empty()).then_some(())
}

struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (array, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*array)
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn counted(&mut self) -> Option<&'a [u8]> {
        let [len] = self.array()?;
        self.take(usize::from(len))
    }

    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
}

fn write_field(field: Field, wire: &mut Wire<'_>, out: &mut String) -> Option<()> {
    match field {
        Field::Byte => push_decimal(out, u8::from_be_bytes(wire.array()?).into()),
        Field::Short => push_decimal(out, u16::from_be_bytes(wire.array()?).into()),
        Field::Long | Field::Seconds => push_decimal(out, u32::from_be_bytes(wire.array()?)),
        Field::Time => {
            let unix = u32::from_be_bytes(wire.array()?);
            push_ascii(out, &digits_from_unix(unix.into()));
        }
        Field::Ipv4 => {
            for (at, octet) in wire.array::<4>()?.into_iter().enumerate() {
                if at > 0 {
                    out.push('.');
                }
                push_decimal(out, octet.into());
            }
        }
        Field::Ipv6 => push(out, Ipv6Addr::from(wire.array::<16>()?)),
        Field::Name => {
            let (name, rest) = split_name(wire.0)?;
            wire.0 = rest;
            let _ = Labels::from_uncompressed_wire(name)?.write_text(out);
        }
        Field::Type => out.push_str(&RecordType(u16::from_be_bytes(wire.array()?)).text()),
        Field::String => push_quoted(wire.counted()?, out),
        Field::Text => push_quoted(wire.rest(), out),
        Field::Strings => {
            push_quoted(wire.counted()?, out);
            while !wire.0.is_empty() {
                out.push(' ');
                push_quoted(wire.counted()?, out);
            }
        }
        Field::Salt => match wire.counted()? {
            [] => out.push('-'),
            salt => push_hex(out, salt),
        },
        Field::Hash => {
            let hash = wire.counted().filter(|hash| !hash.is_empty())?;
            out.extend(base32hex_digits(hash).map(char::from));
        }
        Field::Hex(least) => push_hex(out, Some(wire.rest()).filter(|hex| hex.len() >= least)?),
        Field::Base64 => push_base64(out, Some(wire.rest()).filter(|key| !key.is_empty())?),
        Field::Types => write_types(wire.rest(), out)?,
        Field::Parameters => svcb::write_params(wire.rest(), out)?,
    }
    Some(())
}

fn push(out: &mut String, value: impl std::fmt::Display) {
    let _ = write!(out, "{value}");
}

pub(super) fn push_quoted(bytes: &[u8], out: &mut String) {
    out.push('"');
    for &byte in bytes {
        match byte {
            b'"' | b'\\' => out.extend(['\\', char::from(byte)]),
            b';' | b'(' | b')' => push(out, format_args!("\\{byte:03}")),
            b' '..=b'~' => out.push(char::from(byte)),
            _ => push(out, format_args!("\\{byte:03}")),
        }
    }
    out.push('"');
}

fn write_types(bitmaps: &[u8], out: &mut String) -> Option<()> {
    for (window, block) in type_windows(bitmaps)? {
        for (at, bits) in (0..).zip(block) {
            for bit in (0..8).filter(|bit| bits & 0x80 >> bit != 0) {
                out.push(' ');
                out.push_str(&RecordType(u16::from(window) << 8 | (at * 8 + bit)).text());
            }
        }
    }
    Some(())
}

pub(super) fn type_windows(bitmaps: &[u8]) -> Option<impl Iterator<Item = (u8, &[u8])>> {
    let windows = |mut rest| {
        std::iter::from_fn(move || {
            let (&[window, len], after) = <[u8]>::split_first_chunk(rest)?;
            let (block, after) = after.split_at_checked(usize::from(len))?;
            rest = after;
            Some((window, block))
        })
    };
    let (mut length, mut previous) = (0, None);
    for (window, block) in windows(bitmaps) {
        let ends_in_a_type = block.last().is_some_and(|&last| last != 0);
        if !ends_in_a_type || block.len() > 32 || previous >= Some(window) {
            return None;
        }
        previous = Some(window);
        length += 2 + block.len();
    }
    (length == bitmaps.len()).then(|| windows(bitmaps))
}

#[cfg(test)]
#[path = "../tests/unit/fields.rs"]
mod tests;
