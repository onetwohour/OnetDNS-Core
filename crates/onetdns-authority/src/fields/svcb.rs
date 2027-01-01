use std::fmt::Write;
use std::net::{Ipv4Addr, Ipv6Addr};

use onetdns_core::{from_base64, to_base64};
use onetdns_proto::master_file::read_string;

use super::push_quoted;

/// A name's place is its key.
const NAMES: [&str; 9] = [
    "mandatory",
    "alpn",
    "no-default-alpn",
    "port",
    "ipv4hint",
    "ech",
    "ipv6hint",
    "dohpath",
    "ohttp",
];

const MANDATORY: u16 = 0;
const ALPN: u16 = 1;
const NO_DEFAULT_ALPN: u16 = 2;
const PORT: u16 = 3;
const IPV4HINT: u16 = 4;
const ECH: u16 = 5;
const IPV6HINT: u16 = 6;
const DOHPATH: u16 = 7;
const OHTTP: u16 = 8;

pub(super) fn read_params(fields: &[&str], out: &mut Vec<u8>) -> Result<(), String> {
    let params = fields.iter().map(|field| read_param(field));
    let mut params = params.collect::<Result<Vec<_>, _>>()?;
    params.sort_unstable_by_key(|(key, _)| *key);
    for (key, value) in params {
        let len = u16::try_from(value.len())
            .map_err(|_| format!("The value of SVCB key {key} is too long"))?;
        out.extend(key.to_be_bytes());
        out.extend(len.to_be_bytes());
        out.extend(value);
    }
    Ok(())
}

fn read_param(field: &str) -> Result<(u16, Vec<u8>), String> {
    let (name, value) = field.split_once('=').unwrap_or((field, ""));
    let mut text = Vec::new();
    read_string(value, &mut text).ok_or_else(|| format!("Invalid SVCB parameter: {field}"))?;
    match registered(name) {
        Some(key) => Ok((key, named_value(key, text)?)),
        None => Ok((numbered(name)?, text)),
    }
}

pub(super) fn write_params(mut wire: &[u8], out: &mut String) -> Option<()> {
    let mut previous = None;
    while !wire.is_empty() {
        let (&[key_high, key_low, len_high, len_low], rest) = wire.split_first_chunk()?;
        let key = u16::from_be_bytes([key_high, key_low]);
        let len = u16::from_be_bytes([len_high, len_low]);
        let (value, rest) = rest.split_at_checked(usize::from(len))?;
        if previous >= Some(key) {
            return None;
        }
        previous = Some(key);
        wire = rest;
        write_param(key, value, out);
    }
    Some(())
}

fn write_param(key: u16, wire: &[u8], out: &mut String) {
    let named = name_of(key).zip(named_text(key, wire));
    let named =
        named.filter(|(_, text)| named_value(key, text.clone()).is_ok_and(|read| read == wire));
    out.push(' ');
    let text = match named {
        Some((name, text)) => {
            out.push_str(name);
            text
        }
        None => {
            let _ = write!(out, "key{key}");
            wire.to_vec()
        }
    };
    if text.is_empty() {
        return;
    }
    out.push('=');
    match std::str::from_utf8(&text) {
        Ok(plain) if text.iter().all(needs_no_quotes) => out.push_str(plain),
        _ => push_quoted(&text, out),
    }
}

fn needs_no_quotes(byte: &u8) -> bool {
    byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b';' | b'(' | b')')
}

fn registered(name: &str) -> Option<u16> {
    NAMES
        .iter()
        .position(|known| *known == name)
        .and_then(|key| u16::try_from(key).ok())
}

fn name_of(key: u16) -> Option<&'static str> {
    NAMES.get(usize::from(key)).copied()
}

fn numbered(name: &str) -> Result<u16, String> {
    name.strip_prefix("key")
        .filter(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(|| format!("Invalid SVCB parameter key: {name}"))
}

fn named_value(key: u16, text: Vec<u8>) -> Result<Vec<u8>, String> {
    let name = name_of(key).unwrap_or_default();
    match (key, text.is_empty()) {
        (NO_DEFAULT_ALPN | OHTTP, true) => return Ok(text),
        (NO_DEFAULT_ALPN | OHTTP, false) => return Err(format!("SVCB {name} takes no value")),
        (_, true) => return Err(format!("SVCB {name} has no value")),
        (_, false) => {}
    }
    let invalid = |_| format!("Invalid SVCB {name} value");
    match key {
        MANDATORY => {
            let mut keys = Vec::new();
            for item in split_list(&text) {
                let item = String::from_utf8(item).map_err(invalid)?;
                keys.push(registered(&item).map_or_else(|| numbered(&item), Ok)?);
            }
            keys.sort_unstable();
            keys.dedup();
            Ok(keys.iter().flat_map(|key| key.to_be_bytes()).collect())
        }
        ALPN => {
            let mut wire = Vec::with_capacity(text.len() + 1);
            for id in split_list(&text) {
                match u8::try_from(id.len()) {
                    Ok(len) if len > 0 => wire.push(len),
                    _ => return Err("Invalid SVCB alpn entry length".to_string()),
                }
                wire.extend_from_slice(&id);
            }
            Ok(wire)
        }
        PORT => {
            let port: u16 = String::from_utf8(text)
                .map_err(invalid)?
                .parse()
                .map_err(|_| "Invalid SVCB port")?;
            Ok(port.to_be_bytes().to_vec())
        }
        IPV4HINT => addresses(&text, name, |ip: Ipv4Addr| ip.octets()),
        IPV6HINT => addresses(&text, name, |ip: Ipv6Addr| ip.octets()),
        ECH => from_base64(text).ok_or_else(|| "SVCB ech value is not valid base64".to_string()),
        _ => Ok(text),
    }
}

fn addresses<A: std::str::FromStr, const N: usize>(
    text: &[u8],
    name: &str,
    octets: impl Fn(A) -> [u8; N],
) -> Result<Vec<u8>, String> {
    let mut wire = Vec::new();
    for item in split_list(text) {
        let item = String::from_utf8_lossy(&item);
        let ip = item
            .parse()
            .map_err(|_| format!("Invalid SVCB {name} address: {item}"))?;
        wire.extend_from_slice(&octets(ip));
    }
    Ok(wire)
}

fn named_text(key: u16, wire: &[u8]) -> Option<Vec<u8>> {
    match key {
        MANDATORY => fixed_list(wire, |listed| {
            let key = u16::from_be_bytes(listed);
            name_of(key).map_or_else(|| format!("key{key}"), str::to_string)
        }),
        ALPN => alpn_list(wire),
        NO_DEFAULT_ALPN | OHTTP => Some(Vec::new()),
        PORT => fixed_list(wire, |port| u16::from_be_bytes(port).to_string()),
        IPV4HINT => fixed_list(wire, |ip: [u8; 4]| Ipv4Addr::from(ip).to_string()),
        IPV6HINT => fixed_list(wire, |ip: [u8; 16]| Ipv6Addr::from(ip).to_string()),
        ECH => Some(to_base64(wire).into_bytes()),
        DOHPATH => Some(wire.to_vec()),
        _ => None,
    }
}

fn fixed_list<const N: usize>(wire: &[u8], item: impl Fn([u8; N]) -> String) -> Option<Vec<u8>> {
    let items: Option<Vec<String>> = wire
        .chunks(N)
        .map(|bytes| bytes.try_into().ok().map(&item))
        .collect();
    items.map(|items| items.join(",").into_bytes())
}

fn alpn_list(wire: &[u8]) -> Option<Vec<u8>> {
    let mut list = Vec::with_capacity(wire.len());
    let mut rest = wire;
    while let Some((&len, after)) = rest.split_first() {
        if !list.is_empty() {
            list.push(b',');
        }
        for &byte in after.get(..usize::from(len))? {
            if matches!(byte, b'\\' | b',') {
                list.push(b'\\');
            }
            list.push(byte);
        }
        rest = &after[usize::from(len)..];
    }
    Some(list)
}

/// RFC 9460: a backslash here is another escape than the one of character strings.
fn split_list(value: &[u8]) -> Vec<Vec<u8>> {
    let mut items = Vec::new();
    let mut item = Vec::new();
    let mut bytes = value.iter().copied();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => item.push(bytes.next().unwrap_or(byte)),
            b',' => items.push(std::mem::take(&mut item)),
            _ => item.push(byte),
        }
    }
    items.push(item);
    items
}

#[cfg(test)]
#[path = "../../tests/unit/fields/svcb.rs"]
mod tests;
