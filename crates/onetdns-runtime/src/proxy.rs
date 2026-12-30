//! PROXY protocol v1 and v2 header parser that restores the original client address behind a load
//! balancer.
//!
//! Accept the header only from trusted sources: allowed from anyone, it lets anyone forge the
//! source address and bypass the ACL and rate limiting. The caller (the TCP worker) decides trust;
//! this parser checks only the format.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Designed not to overlap with DNS, so these 12 bytes settle whether the header is v2.
const V2_SIG: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// The longest v1 line the specification allows, CRLF included.
const V1_MAX: usize = 107;

/// The most `parse` looks at: a whole v1 line, or the fixed v2 part and an IPv6 address block.
pub const MAX_PARSED: usize = V1_MAX;
const _: () = assert!(16 + 36 <= MAX_PARSED);

pub enum ProxyParse {
    /// Original client address and the header length. A v2 header's TLVs come after the address
    /// and are counted in the length, whether or not they were in the bytes parsed.
    Addr(SocketAddr, usize),

    /// The proxy's own connection, such as a health check: skip the header and keep the address.
    Local(usize),

    /// Read more and call again.
    Incomplete,

    /// Treat everything as DNS data.
    NotProxy,
}

/// Returns `Incomplete` when the buffer is too short to tell either signature; calling that
/// `NotProxy` would read the header as DNS data.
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

/// Without a CRLF within `V1_MAX` bytes it is not a header, so a connection that never sends one
/// cannot grow the buffer. A protocol and address family that disagree are rejected: accepting
/// IPv6 in a TCP4 header leaves address parsing to differ by implementation. The fields after
/// UNKNOWN are optional and ignored; the connection keeps its real address.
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
    let (Ok(src), Ok(dst), Ok(sport), Ok(_dport)) = (
        src.parse::<IpAddr>(),
        dst.parse::<IpAddr>(),
        sport.parse::<u16>(),
        dport.parse::<u16>(),
    ) else {
        return ProxyParse::NotProxy;
    };
    let family_ok = matches!(
        (proto, src, dst),
        ("TCP4", IpAddr::V4(_), IpAddr::V4(_)) | ("TCP6", IpAddr::V6(_), IpAddr::V6(_))
    );
    if !family_ok || sport == 0 {
        return ProxyParse::NotProxy;
    }
    ProxyParse::Addr(SocketAddr::new(src, sport), consumed)
}

/// Settled once the address block has arrived; the length field also counts the TLVs after it,
/// which are not parsed. Only TCP over IPv4 (0x11) and IPv6 (0x21) are accepted; this server never
/// receives UDP or Unix socket families over PROXY.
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
    if port == 0 {
        ProxyParse::NotProxy
    } else {
        ProxyParse::Addr(SocketAddr::new(ip, port), total)
    }
}

#[cfg(test)]
#[path = "../tests/unit/proxy.rs"]
mod tests;
