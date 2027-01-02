use super::*;
use crate::fuzz::Rng;

fn nets(texts: &[&str]) -> Vec<IpNet> {
    texts.iter().map(|net| net.parse().unwrap()).collect()
}

fn agrees_with_a_scan(nets: &[IpNet], address: IpAddr) {
    let holding = || {
        nets.iter()
            .zip(0..)
            .filter(|(net, _)| net.contains(&address))
    };
    let narrowest = holding().max_by_key(|(net, at)| (net.prefix_len(), *at));
    let index = NetIndex::new(nets);
    assert_eq!(
        index.find(&address),
        narrowest.map(|(_, at)| at),
        "{address} {nets:?}"
    );
    assert_eq!(index.contains(&address), narrowest.is_some());
    let index = NetIndex::ranked(nets.iter().zip(0..), |wider, narrower| narrower < wider);
    let earliest = holding().next().map(|(_, at)| at);
    assert_eq!(index.find(&address), earliest, "{address} {nets:?}");
}

#[test]
fn a_net_index_finds_what_a_scan_finds() {
    let mixed = nets(&[
        "10.0.0.0/8",
        "10.1.0.0/16",
        "0.0.0.0/0",
        "10.1.2.3/32",
        "10.1.9.9/16",
        "2001:db8::/32",
        "::/0",
        "2001:db8:1::/48",
    ]);
    assert_eq!(NetIndex::new(&mixed).find(&ip("10.1.7.7")), Some(4));
    assert_eq!(NetIndex::new(&[]).find(&ip("10.1.7.7")), None);
    for address in [
        "10.1.2.3",
        "10.1.2.4",
        "10.2.0.1",
        "192.0.2.1",
        "255.255.255.255",
        "2001:db8:1::5",
        "2001:db8:2::5",
        "2001:db9::1",
        "::ffff:10.1.2.3",
    ] {
        agrees_with_a_scan(&mixed, ip(address));
        agrees_with_a_scan(&mixed[..2], ip(address));
    }

    let mut rng = Rng::new(0x4e45_5449_4e44_4558);
    for _ in 0..400 {
        let v6 = rng.below(2) == 0;
        let mut address = || {
            let (high, low) = (rng.below(8) as u128, rng.below(8) as u128);
            let ends = [u32::MAX, 0][rng.below(2)];
            if v6 {
                let middle = u128::from(ends) << 48;
                IpAddr::from(Ipv6Addr::from(high << 125 | middle | low))
            } else {
                let middle = ends & 0x1fff_fff8;
                IpAddr::from(Ipv4Addr::from((high as u32) << 29 | middle | low as u32))
            }
        };
        let addresses: Vec<IpAddr> = (0..24).map(|_| address()).collect();
        let nets: Vec<IpNet> = addresses[..rng.below(12)]
            .iter()
            .map(|&address| {
                let from_end = if v6 { 96 } else { 0 };
                let prefix =
                    [0, 1, 2, 3, 29 + from_end, 30 + from_end, 32 + from_end][rng.below(7)];
                IpNet::new(address, prefix).unwrap()
            })
            .collect();
        for &address in &addresses {
            agrees_with_a_scan(&nets, address);
        }
    }
}

#[test]
fn networks_that_meet_under_one_answer_take_one_span() {
    let meeting = nets(&[
        "10.1.0.0/17",
        "10.1.128.0/17",
        "2001:db8::/33",
        "2001:db8:8000::/33",
    ]);
    let index = NetIndex::ranked(meeting.iter().map(|net| (net, 5)), |_, _| true);
    let spans = (index.v4.answers, index.v6.answers);
    assert_eq!((&*spans.0, &*spans.1), (&[5, NO_NET][..], &[5, NO_NET][..]));
    let index = NetIndex::new(&meeting);
    assert_eq!(*index.v4.answers, [0, 1, NO_NET]);
}

#[test]
fn positions_may_repeat_and_rank_the_networks() {
    let nets = nets(&["10.1.2.0/24", "10.0.0.0/8", "10.1.0.0/16"]);
    let shared = [(&nets[2], 7), (&nets[1], 7), (&nets[0], 3)];
    let index = NetIndex::ranked(shared, |wider, narrower| narrower < wider);
    for (address, found) in [
        ("10.1.2.3", Some(3)),
        ("10.1.9.9", Some(7)),
        ("11.0.0.1", None),
    ] {
        assert_eq!(index.find(&ip(address)), found, "{address}");
    }
    let index = NetIndex::ranked(shared, |wider, narrower| wider < narrower);
    assert_eq!(index.find(&ip("10.1.2.3")), Some(7));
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

#[test]
fn networks_hash_apart_by_address_prefix_and_family() {
    let key = std::hash::RandomState::new();
    let hash = |text: &str| std::hash::BuildHasher::hash_one(&key, text.parse::<IpNet>().unwrap());
    assert_eq!(hash("10.0.0.1/8"), hash("10.0.0.0/8"));
    let apart = [
        "0.0.0.0/0",
        "::/0",
        "10.0.0.0/8",
        "10.0.0.0/9",
        "11.0.0.0/8",
        "::a00:0/128",
        "2001:db8::/32",
        "2001:db8::/33",
        "2001:db9::/32",
    ];
    let hashes: std::collections::HashSet<u64> = apart.into_iter().map(hash).collect();
    assert_eq!(hashes.len(), apart.len());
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
    assert!("10.0.0.0/+8".parse::<IpNet>().is_err());
    assert!("10.0.0.0/".parse::<IpNet>().is_err());
}

#[test]
fn display_roundtrip() {
    let net: IpNet = "10.1.2.3/16".parse().unwrap();
    assert_eq!(net.to_string(), "10.1.0.0/16");

    let reparsed: IpNet = net.to_string().parse().unwrap();
    assert_eq!(net, reparsed);
}
