use super::*;

#[test]
fn net_index_picks_what_a_scan_for_the_longest_network_picks() {
    let nets: Vec<IpNet> = [
        "10.0.0.0/8",
        "10.1.0.0/16",
        "0.0.0.0/0",
        "10.1.2.3/32",
        "10.1.9.9/16",
        "2001:db8::/32",
        "::/0",
        "2001:db8:1::/48",
    ]
    .iter()
    .map(|net| net.parse().unwrap())
    .collect();
    let agrees = |nets: &[IpNet], address: &str| {
        let index = NetIndex::new(nets);
        let address: IpAddr = address.parse().unwrap();
        let scanned = nets
            .iter()
            .enumerate()
            .filter(|(_, net)| net.contains(&address))
            .max_by_key(|(_, net)| net.prefix_len())
            .map(|(position, net)| (net.prefix_len(), position));
        assert_eq!(index.longest(&address), scanned, "{address}");
        assert_eq!(index.contains(&address), scanned.is_some(), "{address}");
    };
    let (v4, v6): (Vec<IpNet>, Vec<IpNet>) = nets.iter().partition(|net| net.network.is_ipv4());
    let narrow: Vec<IpNet> = nets.iter().filter(|net| net.prefix > 0).copied().collect();
    let sixteens: Vec<IpNet> = (0..=255)
        .rev()
        .map(|low| IpNet::new([10, low, 0, 0].into(), 16).unwrap())
        .collect();
    for address in [
        "10.1.2.3",
        "10.1.2.4",
        "10.2.0.1",
        "192.0.2.1",
        "2001:db8:1::5",
        "2001:db8:2::5",
        "2001:db9::1",
        "::ffff:10.1.2.3",
    ] {
        for nets in [&nets, &v4, &v6, &narrow, &sixteens, &Vec::new()] {
            agrees(nets, address);
        }
    }
    let later = NetIndex::new(&nets).longest(&"10.1.7.7".parse().unwrap());
    assert_eq!(later, Some((16, 4)));
}

#[test]
fn net_index_first_picks_what_a_scan_for_the_earliest_network_picks() {
    let nets: Vec<IpNet> = [
        "10.1.2.0/24",
        "10.0.0.0/8",
        "10.1.0.0/16",
        "10.9.9.9/8",
        "2001:db8:1::/48",
        "::/0",
    ]
    .iter()
    .map(|net| net.parse().unwrap())
    .collect();
    let index = NetIndex::new(&nets);
    for address in [
        "10.1.2.3",
        "10.1.3.3",
        "10.2.0.1",
        "11.0.0.1",
        "2001:db8:1::5",
        "2001:db9::1",
    ] {
        let address: IpAddr = address.parse().unwrap();
        let scanned = nets.iter().position(|net| net.contains(&address));
        assert_eq!(index.first(&address), scanned, "{address}");
    }

    let shared = NetIndex::with_positions([(&nets[2], 7), (&nets[1], 7), (&nets[0], 3)]);
    assert_eq!(
        shared.first(&"10.1.2.3".parse().unwrap()),
        Some(3),
        "여러 네트워크가 같은 위치를 가질 수 있어야 합니다"
    );
    assert_eq!(shared.first(&"10.1.9.9".parse().unwrap()), Some(7));
    assert_eq!(shared.first(&"11.0.0.1".parse().unwrap()), None);
}

#[test]
fn nat64_local_use_prefix_is_not_globally_routable() {
    assert!(
        !is_globally_routable("64:ff9b:1::808:808".parse().unwrap()),
        "64:ff9b:1::/48은 비라우팅이어야 한다"
    );

    assert!(is_globally_routable("64:ff9b::808:808".parse().unwrap()));
    assert!(
        !is_globally_routable("64:ff9b::a9fe:a9fe".parse().unwrap()),
        "64:ff9b::169.254.169.254는 특수라 거부"
    );
}

#[test]
fn internal_addresses_wrapped_in_ipv6_are_not_globally_routable() {
    for internal in [
        "127.0.0.1",
        "10.1.2.3",
        "192.168.0.1",
        "::1",
        "::",
        "fe80::1",
        "fd00::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "2002:7f00:1::",
        "64:ff9b::7f00:1",
    ] {
        assert!(!is_globally_routable(ip(internal)), "{internal}");
    }
    for public in ["8.8.8.8", "::ffff:8.8.8.8", "2606:4700:4700::1111"] {
        assert!(is_globally_routable(ip(public)), "{public}");
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn parse_and_contains_v4() {
    let net: IpNet = "10.0.0.0/8".parse().unwrap();
    assert_eq!(net.prefix_len(), 8);
    assert!(net.contains(&ip("10.1.2.3")));
    assert!(net.contains(&ip("10.255.255.255")));
    assert!(!net.contains(&ip("11.0.0.0")));
    assert!(!net.contains(&ip("9.255.255.255")));
}

#[test]
fn host_bits_are_masked() {
    let net: IpNet = "127.0.0.1/8".parse().unwrap();
    assert_eq!(net.network(), ip("127.0.0.0"));
    assert!(net.contains(&ip("127.5.5.5")));
}

#[test]
fn slash_zero_matches_all_same_family() {
    let net: IpNet = "0.0.0.0/0".parse().unwrap();
    assert!(net.contains(&ip("8.8.8.8")));
    assert!(net.contains(&ip("0.0.0.0")));

    assert!(!net.contains(&ip("::1")));
}

#[test]
fn slash_32_is_single_host() {
    let net: IpNet = "192.168.1.1/32".parse().unwrap();
    assert!(net.contains(&ip("192.168.1.1")));
    assert!(!net.contains(&ip("192.168.1.2")));
}

#[test]
fn bare_ip_is_host_route() {
    let v4: IpNet = "192.168.1.1".parse().unwrap();
    assert_eq!(v4.prefix_len(), 32);
    assert!(v4.contains(&ip("192.168.1.1")));
    assert!(!v4.contains(&ip("192.168.1.2")));

    let v6: IpNet = "2001:db8::1".parse().unwrap();
    assert_eq!(v6.prefix_len(), 128);
    assert!(v6.contains(&ip("2001:db8::1")));
}

#[test]
fn parse_and_contains_v6() {
    let net: IpNet = "2001:db8::/32".parse().unwrap();
    assert!(net.contains(&ip("2001:db8::1")));
    assert!(net.contains(&ip("2001:db8:ffff::1")));
    assert!(!net.contains(&ip("2001:db9::1")));

    assert!(!net.contains(&ip("10.0.0.1")));
}

#[test]
fn rejects_bad_input() {
    assert!("not-an-ip/8".parse::<IpNet>().is_err());
    assert!("10.0.0.0/33".parse::<IpNet>().is_err());
    assert!("::1/129".parse::<IpNet>().is_err());
    assert!("10.0.0.0/x".parse::<IpNet>().is_err());
}

#[test]
fn display_roundtrip() {
    let net: IpNet = "10.1.2.3/16".parse().unwrap();
    assert_eq!(net.to_string(), "10.1.0.0/16");

    let reparsed: IpNet = net.to_string().parse().unwrap();
    assert_eq!(net, reparsed);
}
