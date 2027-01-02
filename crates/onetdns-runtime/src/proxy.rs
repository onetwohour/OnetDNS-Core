//! Only for trusted sources: a header can name any address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use onetdns_core::from_decimal;

/// Chosen to match no DNS message.
const V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// The specification's longest v1 line, CRLF included.
pub(crate) const V1_MAX: usize = 107;

pub enum ProxyParse {
    Addr(SocketAddr, usize),

    /// A health check of the proxy's own.
    Local(usize),

    Incomplete,

    NotProxy,
}

pub fn parse(buf: &[u8]) -> ProxyParse {
    if buf.len() >= 12 && buf[..12] == V2_SIG {
        return parse_v2(buf);
    }
    if buf.starts_with(b"PROXY ") {
        return parse_v1(buf);
    }

    if buf.len() < 6 && b"PROXY ".starts_with(buf) {
        return ProxyParse::Incomplete;
    }

    if buf.len() < 12 && V2_SIG.starts_with(buf) {
        return ProxyParse::Incomplete;
    }
    ProxyParse::NotProxy
}

/// The fields after UNKNOWN are optional and ignored.
fn parse_v1(buf: &[u8]) -> ProxyParse {
    let window = &buf[..buf.len().min(V1_MAX)];
    let Some(end) = window.windows(2).position(|w| w == b"\r\n") else {
        return if window.len() == V1_MAX {
            ProxyParse::NotProxy
        } else {
            ProxyParse::Incomplete
        };
    };
    let consumed = end + 2;
    let Ok(line) = std::str::from_utf8(&buf[..end]) else {
        return ProxyParse::NotProxy;
    };
    let mut fields = line.split_ascii_whitespace();
    if fields.next() != Some("PROXY") {
        return ProxyParse::NotProxy;
    }
    let proto = fields.next();
    if proto == Some("UNKNOWN") {
        return ProxyParse::Local(consumed);
    }
    let (Some(proto), Some(src), Some(dst), Some(sport), Some(dport), None) = (
        proto,
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return ProxyParse::NotProxy;
    };
    let (Ok(src), Ok(dst), Some(sport), Some(_)) = (
        src.parse::<IpAddr>(),
        dst.parse::<IpAddr>(),
        from_decimal(sport),
        from_decimal::<u16>(dport),
    ) else {
        return ProxyParse::NotProxy;
    };
    let family_ok = matches!(
        (proto, src, dst),
        ("TCP4", IpAddr::V4(_), IpAddr::V4(_)) | ("TCP6", IpAddr::V6(_), IpAddr::V6(_))
    );
    if !family_ok {
        return ProxyParse::NotProxy;
    }
    ProxyParse::Addr(SocketAddr::new(src, sport), consumed)
}

/// 0x11 is TCP over IPv4, 0x21 over IPv6. The length also counts TLVs.
fn parse_v2(buf: &[u8]) -> ProxyParse {
    if buf.len() < 16 {
        return ProxyParse::Incomplete;
    }
    let ver_cmd = buf[12];
    if ver_cmd >> 4 != 0x2 {
        return ProxyParse::NotProxy;
    }
    let cmd = ver_cmd & 0x0f;
    if cmd > 1 {
        return ProxyParse::NotProxy;
    }
    let fam_proto = buf[13];
    let len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    let total = 16 + len;
    if cmd == 0 {
        return ProxyParse::Local(total);
    }
    let address_len = match fam_proto {
        0x11 => 12,
        0x21 => 36,
        _ => return ProxyParse::NotProxy,
    };
    if len < address_len {
        return ProxyParse::NotProxy;
    }
    let Some(addr) = buf.get(16..16 + address_len) else {
        return ProxyParse::Incomplete;
    };
    let (ip, port) = if fam_proto == 0x11 {
        let ip = Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
        (IpAddr::V4(ip), u16::from_be_bytes([addr[8], addr[9]]))
    } else {
        let mut o = [0u8; 16];
        o.copy_from_slice(&addr[..16]);
        (
            IpAddr::V6(Ipv6Addr::from(o)),
            u16::from_be_bytes([addr[32], addr[33]]),
        )
    };
    ProxyParse::Addr(SocketAddr::new(ip, port), total)
}

#[cfg(test)]
#[path = "../tests/unit/proxy.rs"]
mod tests;
