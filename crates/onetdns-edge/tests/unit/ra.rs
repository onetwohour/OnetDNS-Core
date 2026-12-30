use super::*;

fn cfg() -> RaConfig {
    RaConfig {
        prefix: "2001:db8:1::".parse().unwrap(),
        prefix_len: 64,
        managed: false,
        other: true,
        router_lifetime: 1800,
        valid_lifetime: 86_400,
        preferred_lifetime: 14_400,
        mtu: Some(1500),
        dns: Vec::new(),
        dnr: Vec::new(),
        source_mac: Some([0x02, 0, 0, 0, 0, 0x01]),
        interval: 600,
        interface_index: 2,
    }
}

/// The option of `kind` after the 16-byte RA header.
fn option(m: &[u8], kind: u8) -> Option<&[u8]> {
    let mut rest = &m[16..];
    while rest.len() >= 2 {
        let len = usize::from(rest[1]) * 8;
        assert!(len > 0 && len <= rest.len(), "option walks to the end");
        if rest[0] == kind {
            return Some(&rest[..len]);
        }
        rest = &rest[len..];
    }
    None
}

/// DoH at the default `doh_path`, and DoT, as `ddr_name = "dns.example"` announces them.
const DOH: (u16, &[u8]) = (
    1,
    b"\x00\x01\x00\x03\x02h2\x00\x03\x00\x02\x01\xbb\x00\x07\x00\x10/dns-query{?dns}",
);
const DOT: (u16, &[u8]) = (3, b"\x00\x01\x00\x04\x03dot\x00\x03\x00\x02\x03\x55");

/// One instance per transport, each listening at every `dns` address.
fn dnr(transports: &[(u16, &[u8])], dns: &[Ipv6Addr]) -> Vec<crate::dnr::Instance<Ipv6Addr>> {
    transports
        .iter()
        .map(|&(priority, params)| crate::dnr::Instance {
            priority,
            adn: Box::from(&b"\x03dns\x07example\x00"[..]),
            addrs: dns.to_vec(),
            params: Box::from(params),
        })
        .collect()
}

#[test]
fn encrypted_dns_goes_out_at_the_rdnss_servers_for_three_intervals() {
    assert!(option(&build_ra(&cfg()), 144).is_none());

    let mut c = cfg();
    c.dns = vec!["fd00::53".parse().unwrap()];
    c.dnr = dnr(&[DOH, DOT], &c.dns);
    assert_eq!(c.dnr.len(), 2);
    let m = build_ra(&c);
    let first = option(&m, 144).expect("Encrypted DNS");
    assert_eq!(first, c.dnr[0].ra(1_800).unwrap());
    assert_eq!(u32::from_be_bytes(first[4..8].try_into().unwrap()), 1_800);
    assert_eq!(dnr_option_count(&m), 2);
    let without = build_ra(&RaConfig {
        dnr: Vec::new(),
        ..c.clone()
    });
    assert_eq!(
        m.len(),
        without.len() + first.len() + c.dnr[1].ra(1_800).unwrap().len()
    );
}

#[test]
/// Options that do not fit the IPv6 minimum MTU are left out; the highest priority goes first.
fn encrypted_dns_stays_within_the_minimum_mtu() {
    let mut c = cfg();
    c.dns = (1..=32)
        .map(|i| Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, i))
        .collect();
    c.dnr = dnr(&[DOH, DOT], &c.dns);
    let m = build_ra(&c);
    assert!(m.len() <= MAX_RA_LEN);
    assert_eq!(dnr_option_count(&m), 1);
    assert_eq!(option(&m, 144).unwrap(), c.dnr[0].ra(1_800).unwrap());

    c.dns = (1..=64)
        .map(|i| Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, i))
        .collect();
    c.dnr = dnr(&[DOH], &c.dns);
    let m = build_ra(&c);
    assert_eq!(dnr_option_count(&m), 0);
    assert!(option(&m, 25).is_some(), "RDNSS stays");
}

#[test]
/// The 73 addresses `ra_dns` allows assume these options; another always-sent one fails here.
fn the_most_dns_servers_the_config_allows_fill_an_advertisement() {
    let mut c = cfg();
    c.dns = (1..=73)
        .map(|i| Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, i))
        .collect();
    assert_eq!(build_ra(&c).len(), MAX_RA_LEN);
}

#[test]
/// Without it, hosts that do not use DHCPv6 learn no DNS server from this router.
fn rdnss_carries_the_servers_for_three_intervals() {
    assert!(option(&build_ra(&cfg()), 25).is_none());

    let mut c = cfg();
    c.dns = vec!["2001:db8::53".parse().unwrap(), "fd00::53".parse().unwrap()];
    let m = build_ra(&c);
    let rdnss = option(&m, 25).expect("RDNSS");
    assert_eq!(rdnss.len(), 40);
    assert_eq!(rdnss[1], 5);
    assert_eq!(&rdnss[2..4], &[0, 0]);
    assert_eq!(u32::from_be_bytes(rdnss[4..8].try_into().unwrap()), 1_800);
    assert_eq!(&rdnss[8..24], &c.dns[0].octets());
    assert_eq!(&rdnss[24..40], &c.dns[1].octets());
    assert!(option(&m, 3).is_some(), "the prefix still follows");
}

#[test]
fn ra_header_fields() {
    let m = build_ra(&cfg());
    assert_eq!(m[0], 134, "type=RA");
    assert_eq!(m[1], 0, "code=0");
    assert_eq!(&m[2..4], &[0, 0], "checksum 0(커널 계산)");
    assert_eq!(m[4], 64, "cur hop limit");
    assert_eq!(m[5], 0b0100_0000, "O 플래그만(M=0,O=1)");
    assert_eq!(u16::from_be_bytes([m[6], m[7]]), 1800, "router lifetime");
}

#[test]
fn ra_managed_flag() {
    let mut c = cfg();
    c.managed = true;
    c.other = false;
    let m = build_ra(&c);
    assert_eq!(m[5], 0b1000_0000, "M=1,O=0");
}

#[test]
fn ra_options_present() {
    let m = build_ra(&cfg());

    assert_eq!(m.len(), 64);

    assert_eq!(m[16], 1, "SLLA type");
    assert_eq!(m[17], 1, "SLLA len(8바이트)");
    assert_eq!(&m[18..24], &[0x02, 0, 0, 0, 0, 0x01]);

    assert_eq!(m[24], 5, "MTU type");
    assert_eq!(m[25], 1, "MTU len");
    assert_eq!(u32::from_be_bytes([m[28], m[29], m[30], m[31]]), 1500);

    assert_eq!(m[32], 3, "PIO type");
    assert_eq!(m[33], 4, "PIO len(32바이트)");
    assert_eq!(m[34], 64, "prefix len");
    assert_eq!(m[35], 0b1100_0000, "L+A 플래그");
    assert_eq!(
        u32::from_be_bytes([m[36], m[37], m[38], m[39]]),
        86_400,
        "valid lifetime"
    );
    assert_eq!(
        &m[48..64],
        &"2001:db8:1::".parse::<Ipv6Addr>().unwrap().octets()
    );
}

#[test]
fn ra_omits_optional_options() {
    let mut c = cfg();
    c.mtu = None;
    c.source_mac = None;
    let m = build_ra(&c);

    assert_eq!(m.len(), 48);
    assert_eq!(m[16], 3, "PIO가 헤더 바로 뒤");
}

#[test]
fn link_layer_address_parses_sysfs_form() {
    assert_eq!(
        parse_link_layer_address("00:15:5d:a3:27:58\n"),
        Some([0x00, 0x15, 0x5d, 0xa3, 0x27, 0x58])
    );
    assert_eq!(
        parse_link_layer_address("AA:BB:CC:DD:EE:FF"),
        Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
    );
}

#[test]
fn link_layer_address_rejects_unusable_forms() {
    // Devices without a link-layer address read as all zeros; advertising that would be wrong.
    assert_eq!(parse_link_layer_address("00:00:00:00:00:00"), None);
    // Tunnels have 4 bytes and InfiniBand 20, which the option cannot hold.
    assert_eq!(parse_link_layer_address("00:00:00:00"), None);
    assert_eq!(
        parse_link_layer_address("00:00:00:00:fe:80:00:00:00:00:00:00:00:00:00:00:00:00:00:00"),
        None
    );
    assert_eq!(parse_link_layer_address("0:15:5d:a3:27:58"), None);
    assert_eq!(parse_link_layer_address("00:15:5d:a3:27:5g"), None);
    assert_eq!(parse_link_layer_address("00:15:5d:a3:27:+8"), None);
    assert_eq!(parse_link_layer_address(""), None);
}

#[cfg(target_os = "linux")]
#[test]
fn interface_mac_needs_an_explicit_index() {
    assert_eq!(interface_mac(0), None);
}

#[cfg(target_os = "linux")]
#[test]
/// Finds an Ethernet device on this host, reads its index and address, and checks that the
/// lookup by that index matches. Skipped where there is no such device.
fn interface_mac_reads_a_real_device() {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        let Some(index) =
            read_sysfs_entry(&dir.join("ifindex")).and_then(|text| text.trim().parse::<u32>().ok())
        else {
            continue;
        };
        let Some(expected) =
            read_sysfs_entry(&dir.join("address")).and_then(|t| parse_link_layer_address(&t))
        else {
            continue;
        };
        assert_eq!(
            interface_mac(index),
            Some(expected),
            "{} 의 주소를 번호 {index}로 찾지 못했습니다",
            dir.display()
        );
        return;
    }
}

#[test]
fn checksum_matches_rfc_internet_checksum() {
    let src: Ipv6Addr = "fe80::1".parse().unwrap();
    let dst: Ipv6Addr = "ff02::1".parse().unwrap();
    let mut pkt = build_ra(&cfg());
    let ck = icmpv6_checksum(&src, &dst, &pkt);
    pkt[2..4].copy_from_slice(&ck.to_be_bytes());
    assert_eq!(
        icmpv6_checksum(&src, &dst, &pkt),
        0,
        "체크섬 채운 뒤 재계산은 0"
    );
}

#[test]
fn detects_router_solicitation() {
    assert!(is_router_solicitation(&[133, 0, 0, 0, 0, 0, 0, 0]));
    assert!(!is_router_solicitation(&[134, 0, 0, 0]));
    assert!(!is_router_solicitation(&[]));
}

mod fuzz {
    use super::super::*;

    #[test]
    fn router_solicitation_parsing_never_panics_on_malformed_bytes() {
        use onetdns_core::fuzz::{havoc, Rng};

        let seed = [
            133u8, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        ];
        let source: Ipv6Addr = "fe80::1".parse().expect("링크로컬 주소");
        let dest: Ipv6Addr = "ff02::2".parse().expect("라우터 멀티캐스트");
        let mut rng = Rng::new(0x5A17_C0DE_1234_9876);
        for index in 0..20_000u32 {
            let bytes = if index % 3 == 0 {
                rng.rand_bytes(120)
            } else {
                havoc(&mut rng, &seed)
            };
            let _ = is_router_solicitation(&bytes);
            let _ = icmpv6_checksum(&source, &dest, &bytes);
        }
    }
}
