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
mod tests {
    use super::*;

    fn addr(p: ProxyParse) -> (SocketAddr, usize) {
        match p {
            ProxyParse::Addr(a, n) => (a, n),
            _ => panic!("Addr 기대"),
        }
    }

    #[test]
    fn v1_tcp4() {
        let line = b"PROXY TCP4 192.168.0.1 10.0.0.1 56324 443\r\nDNSDATA";
        let (a, n) = addr(parse(line));
        assert_eq!(a, "192.168.0.1:56324".parse().unwrap());
        assert_eq!(n, line.len() - "DNSDATA".len());
    }

    #[test]
    fn v1_tcp6_and_unknown() {
        let line = b"PROXY TCP6 2001:db8::1 2001:db8::2 1234 53\r\n";
        let (a, _) = addr(parse(line));
        assert_eq!(a, "[2001:db8::1]:1234".parse().unwrap());

        match parse(b"PROXY UNKNOWN\r\n") {
            ProxyParse::Local(n) => assert_eq!(n, 15),
            _ => panic!("Local 기대"),
        }
    }

    #[test]
    /// The specification's longest line: UNKNOWN followed by addresses, which are ignored.
    fn v1_unknown_ignores_the_rest_of_its_line_up_to_the_longest_line() {
        let max = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
        let line = format!("PROXY UNKNOWN {max} {max} 65535 65535\r\n");
        assert_eq!(line.len(), V1_MAX);
        assert!(matches!(parse(line.as_bytes()), ProxyParse::Local(n) if n == V1_MAX));

        let longer = line.replace("\r\n", " \r\n");
        assert!(
            matches!(parse(longer.as_bytes()), ProxyParse::NotProxy),
            "명세보다 긴 v1 줄은 헤더로 받지 않아야 합니다"
        );
    }

    #[test]
    fn v1_incomplete_then_complete() {
        assert!(matches!(parse(b"PRO"), ProxyParse::Incomplete));
        assert!(matches!(
            parse(b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2"),
            ProxyParse::Incomplete
        ));
    }

    #[test]
    fn v2_ipv4() {
        let mut h = V2_SIG.to_vec();
        h.push(0x21);
        h.push(0x11);
        h.extend_from_slice(&12u16.to_be_bytes());
        h.extend_from_slice(&[203, 0, 113, 7]);
        h.extend_from_slice(&[10, 0, 0, 1]);
        h.extend_from_slice(&0xd903u16.to_be_bytes());
        h.extend_from_slice(&53u16.to_be_bytes());
        h.extend_from_slice(b"DNS");
        let (a, n) = addr(parse(&h));
        assert_eq!(a, "203.0.113.7:55555".parse().unwrap());
        assert_eq!(n, h.len() - 3);
    }

    #[test]
    /// TLVs can be longer than anything worth buffering; the reader skips them by the length.
    fn v2_address_is_known_before_its_tlvs_arrive() {
        let tlvs = 300u16;
        let mut h = V2_SIG.to_vec();
        h.push(0x21);
        h.push(0x21);
        h.extend_from_slice(&(36 + tlvs).to_be_bytes());
        h.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        h.extend_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
        h.extend_from_slice(&5353u16.to_be_bytes());
        h.extend_from_slice(&53u16.to_be_bytes());
        assert_eq!(h.len(), 16 + 36);
        let (a, n) = addr(parse(&h));
        assert_eq!(a, "[::1]:5353".parse().unwrap());
        assert_eq!(n, 16 + 36 + usize::from(tlvs));
    }

    #[test]
    fn v2_local_command() {
        let mut h = V2_SIG.to_vec();
        h.push(0x20);
        h.push(0x00);
        h.extend_from_slice(&0u16.to_be_bytes());
        match parse(&h) {
            ProxyParse::Local(n) => assert_eq!(n, 16),
            _ => panic!("Local 기대"),
        }
    }

    #[test]
    /// Misreading it would eat the start of the query.
    fn not_proxy_plain_dns() {
        assert!(matches!(
            parse(&[0x00, 0x1d, 0xab, 0xcd]),
            ProxyParse::NotProxy
        ));
    }
}
