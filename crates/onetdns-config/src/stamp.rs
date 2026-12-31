use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const DNSCRYPT: u8 = 0x01;
const DNSCRYPT_RELAY: u8 = 0x81;

/// What a stamp without a port means.
const DEFAULT_PORT: u16 = 443;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnscryptUpstream {
    pub addr: SocketAddr,
    pub public_key: [u8; 32],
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
    let bytes = onetdns_core::from_base64url(text.trim().strip_prefix("sdns://")?)?;
    (bytes.first() == Some(&kind)).then_some(bytes)
}

fn take_lp<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&len, tail) = rest.split_first()?;
    let value = tail.get(..usize::from(len))?;
    *rest = &tail[usize::from(len)..];
    Some(value)
}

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

#[cfg(test)]
#[path = "../tests/unit/stamp.rs"]
mod tests;
