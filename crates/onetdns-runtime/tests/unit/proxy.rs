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
fn v1_ports_are_digits_alone() {
    for ports in ["+1 53", "1 +53", "1: 53", "65536 53", "1 65536"] {
        let line = format!("PROXY TCP4 192.168.0.1 10.0.0.1 {ports}\r\n");
        assert!(
            matches!(parse(line.as_bytes()), ProxyParse::NotProxy),
            "{ports}"
        );
    }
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
fn a_source_port_the_sender_left_at_zero_is_accepted() {
    let client = "192.168.0.1:0".parse().unwrap();
    let line = b"PROXY TCP4 192.168.0.1 10.0.0.1 0 53\r\n";
    assert_eq!(addr(parse(line)), (client, line.len()));

    let mut h = V2_SIG.to_vec();
    h.extend_from_slice(&[0x21, 0x11, 0, 12]);
    h.extend_from_slice(&[192, 168, 0, 1, 10, 0, 0, 1, 0, 0, 0, 53]);
    assert_eq!(addr(parse(&h)), (client, h.len()));
}

#[test]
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
fn not_proxy_plain_dns() {
    assert!(matches!(
        parse(&[0x00, 0x1d, 0xab, 0xcd]),
        ProxyParse::NotProxy
    ));
}
