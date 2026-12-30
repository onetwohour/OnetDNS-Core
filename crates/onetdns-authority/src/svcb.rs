//! SVCB and HTTPS parameters as zone text (RFC 9460).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::parse::{base64_decode, unescape_char_string};
use crate::text::{base64_encode, escape_char_string};

/// The registered names. A name's place is its key.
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

/// The key and the wire value of one parameter. `value` is the token after `=`, if any. A
/// registered name gives the value a format of its own; after `keyNNNNN` the text is the wire value.
pub(super) fn parse_param(name: &str, value: Option<&str>) -> Result<(u16, Vec<u8>), String> {
    let text = value.map(unescape_char_string).unwrap_or_default();
    match registered(name) {
        Some(key) => Ok((key, named_value(key, text)?)),
        None => Ok((numbered(name)?, text)),
    }
}

/// One parameter as `parse_param` reads it back. The form with the registered name is used only
/// when it can hold the value.
pub(super) fn param_text(key: u16, wire: &[u8]) -> String {
    if let Some((name, text)) = name_of(key).zip(named_text(key, wire)) {
        if named_value(key, text.clone()).is_ok_and(|read| read == wire) {
            return join(name, &text);
        }
    }
    join(&format!("key{key}"), wire)
}

fn join(name: &str, text: &[u8]) -> String {
    if text.is_empty() {
        name.to_string()
    } else {
        format!("{name}={}", string_text(text))
    }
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

/// The key of a `keyNNNNN` name.
fn numbered(name: &str) -> Result<u16, String> {
    name.strip_prefix("key")
        .filter(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(|| format!("Invalid SVCB parameter key: {name}"))
}

/// The wire value `text` stands for after the registered name of `key`.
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
        ECH => base64_decode(&String::from_utf8(text).map_err(invalid)?)
            .ok_or_else(|| "SVCB ech value is not valid base64".to_string()),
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

/// `wire` as the text after the registered name of `key`, empty for a key that takes none. It need
/// not read back, which `param_text` checks. `None` when `wire` does not divide into items.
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
        ECH => Some(base64_encode(wire).into_bytes()),
        DOHPATH => Some(wire.to_vec()),
        _ => None,
    }
}

/// `wire` as a list of items of `N` bytes each.
fn fixed_list<const N: usize>(wire: &[u8], item: impl Fn([u8; N]) -> String) -> Option<Vec<u8>> {
    let items: Option<Vec<String>> = wire
        .chunks(N)
        .map(|bytes| bytes.try_into().ok().map(&item))
        .collect();
    items.map(|items| items.join(",").into_bytes())
}

/// The length-prefixed identifiers of `wire` as one list, where `split_list` finds them again.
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

/// The items of a comma-separated list. A backslash takes the next byte as it is, so an item can
/// hold a comma. It is another escape than the one in character strings, which is undone before.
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

/// `bytes` as one character string, quoted only when it has to be.
fn string_text(bytes: &[u8]) -> String {
    let plain = bytes
        .iter()
        .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b';' | b'(' | b')'));
    match std::str::from_utf8(bytes) {
        Ok(text) if plain => text.to_string(),
        _ => escape_char_string(bytes),
    }
}

#[cfg(test)]
#[path = "../tests/unit/svcb.rs"]
mod tests;
