//! DNS stamps (`sdns://`) naming a DNSCrypt server, as upstream settings take them, optionally
//! followed by `#` and the stamp of an Anonymized DNSCrypt relay to reach it through. Both carry an
//! IP address, so they need no bootstrap lookup.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const DNSCRYPT: u8 = 0x01;
const DNSCRYPT_RELAY: u8 = 0x81;

/// The port a DNSCrypt or relay stamp implies when it names none.
const DEFAULT_PORT: u16 = 443;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnscryptUpstream {
    pub addr: SocketAddr,
    /// The provider's Ed25519 key, which signs its certificates.
    pub public_key: [u8; 32],
    /// Certificates are fetched as TXT records of this name.
    pub provider_name: String,
    pub relay: Option<SocketAddr>,
}

pub fn dnscrypt_upstream(text: &str) -> Option<DnscryptUpstream> {
    let (server, relay) = match text.trim().split_once('#') {
        Some((server, relay)) => (server, Some(dnscrypt_relay(relay)?)),
        None => (text, None),
    };
    let bytes = decode(server, DNSCRYPT)?;
    // Eight bytes of properties follow the type.
    let mut rest = bytes.get(9..)?;
    let addr = address(take_lp(&mut rest)?)?;
    let public_key = take_lp(&mut rest)?.try_into().ok()?;
    let provider_name = std::str::from_utf8(take_lp(&mut rest)?)
        .ok()
        .filter(|name| crate::settings::valid_dns_name(name))?
        .trim_end_matches('.')
        .to_string();
    Some(DnscryptUpstream {
        addr,
        public_key,
        provider_name,
        relay,
    })
}

fn dnscrypt_relay(text: &str) -> Option<SocketAddr> {
    let bytes = decode(text, DNSCRYPT_RELAY)?;
    address(take_lp(&mut &bytes[1..])?)
}

fn decode(text: &str, kind: u8) -> Option<Vec<u8>> {
    let bytes = base64url(text.trim().strip_prefix("sdns://")?)?;
    (bytes.first() == Some(&kind)).then_some(bytes)
}

fn take_lp<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&len, tail) = rest.split_first()?;
    let value = tail.get(..usize::from(len))?;
    *rest = &tail[usize::from(len)..];
    Some(value)
}

/// An IP address with an optional port, IPv6 in brackets.
fn address(raw: &[u8]) -> Option<SocketAddr> {
    let text = std::str::from_utf8(raw).ok()?;
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return (addr.port() != 0).then_some(addr);
    }
    let ip = match text
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
    {
        Some(inner) => IpAddr::V6(inner.parse::<Ipv6Addr>().ok()?),
        None => IpAddr::V4(text.parse::<Ipv4Addr>().ok()?),
    };
    Some(SocketAddr::new(ip, DEFAULT_PORT))
}

/// Without padding, as stamps are written.
fn base64url(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // One leftover character cannot hold a byte, and set leftover bits mean a different encoding.
    (bits < 6 && acc == 0).then_some(out)
}

#[cfg(test)]
#[path = "../tests/unit/stamp.rs"]
mod tests;
