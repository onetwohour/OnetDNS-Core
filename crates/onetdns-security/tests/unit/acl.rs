use super::*;
use onetdns_core::{ClientId, Transport};

fn client(ip: &str) -> ClientInfo {
    ClientInfo {
        source_ip: ip.parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    }
}

#[test]
fn deny_unlisted_when_closed() {
    let acl = IpAcl::new(vec!["192.168.0.0/16".parse().unwrap()], vec![], false);
    assert_eq!(acl.check(&client("192.168.1.5")), AclDecision::Allow);
    assert_eq!(acl.check(&client("8.8.8.8")), AclDecision::Deny);
}

#[test]
fn deny_takes_precedence() {
    let acl = IpAcl::new(
        vec!["10.0.0.0/8".parse().unwrap()],
        vec!["10.6.6.0/24".parse().unwrap()],
        true,
    );
    assert_eq!(acl.check(&client("10.1.2.3")), AclDecision::Allow);
    assert_eq!(acl.check(&client("10.6.6.9")), AclDecision::Deny);
}

#[test]
/// An allowed client ID must not escape a drop either: drops apply before the ID is known, so
/// escaping one would make the result depend on the transport.
fn drop_takes_precedence_over_deny_and_allow() {
    let acl = IpAcl::new(
        vec!["10.0.0.0/8".parse().unwrap()],
        vec!["10.6.6.0/24".parse().unwrap()],
        true,
    )
    .with_ids(vec!["vip".into()], vec![])
    .with_drop(vec![
        "10.6.6.0/28".parse().unwrap(),
        "2001:db8::/32".parse().unwrap(),
    ]);
    let dropped = AclDecision::Drop(DropReason::DropList);
    assert_eq!(acl.check(&client("10.6.6.1")), dropped);
    assert_eq!(acl.check(&client("10.6.6.20")), AclDecision::Deny);
    assert_eq!(acl.check(&client("10.1.2.3")), AclDecision::Allow);
    assert_eq!(acl.check(&client("2001:db8::1")), dropped);
    assert_eq!(
        acl.check(&client_id("10.6.6.1", "vip")),
        dropped,
        "허용된 ID 가 버림을 풀었습니다"
    );
}

#[test]
/// If the address alone says drop, every ID must be dropped for the same reason, because
/// transports act on it before the handshake. Without ID rules both decisions must match.
fn drops_agrees_with_check() {
    let closed = || {
        IpAcl::new(
            vec!["192.168.0.0/16".parse().unwrap()],
            vec!["198.51.100.0/24".parse().unwrap()],
            false,
        )
        .with_drop(vec!["192.168.7.0/24".parse().unwrap()])
    };
    let acls = [
        closed(),
        closed().with_unlisted_drop(true),
        closed()
            .with_unlisted_drop(true)
            .with_ids(vec!["vip".into()], vec!["banned".into()]),
        IpAcl::allow_all()
            .with_unlisted_drop(true)
            .with_drop(vec!["192.168.7.0/24".parse().unwrap()]),
    ];
    let ips = [
        "192.168.7.9",
        "192.168.8.9",
        "198.51.100.9",
        "203.0.113.1",
        "::1",
    ];
    for (n, acl) in acls.iter().enumerate() {
        let no_ids = acl.allow_ids.is_empty() && acl.deny_ids.is_empty();
        for ip in ips {
            let drops = acl.drops(ip.parse().unwrap());
            if let Some(reason) = drops {
                for id in ["vip", "banned", "other"] {
                    assert_eq!(
                        acl.check(&client_id(ip, id)),
                        AclDecision::Drop(reason),
                        "{n}번 ACL 이 {ip} 를 주소만 보고 버렸지만 ID {id} 로는 버리지 않습니다"
                    );
                }
            }
            if no_ids {
                let checked = match acl.check(&client(ip)) {
                    AclDecision::Drop(reason) => Some(reason),
                    _ => None,
                };
                assert_eq!(drops, checked, "{n}번 ACL 의 두 판정이 {ip} 에서 다릅니다");
            }
        }
    }
}

#[test]
fn unlisted_drop_spares_listed_addresses() {
    let acl = IpAcl::new(
        vec!["192.168.0.0/16".parse().unwrap()],
        vec!["198.51.100.0/24".parse().unwrap()],
        false,
    )
    .with_drop(vec!["192.168.7.0/24".parse().unwrap()])
    .with_unlisted_drop(true);
    let unlisted = AclDecision::Drop(DropReason::Unlisted);
    assert_eq!(acl.check(&client("192.168.1.5")), AclDecision::Allow);
    assert_eq!(acl.check(&client("198.51.100.5")), AclDecision::Deny);
    assert_eq!(
        acl.check(&client("192.168.7.5")),
        AclDecision::Drop(DropReason::DropList)
    );
    assert_eq!(acl.check(&client("203.0.113.1")), unlisted);
    assert_eq!(acl.check(&client("2001:db8::1")), unlisted);
    assert_eq!(
        acl.drops("203.0.113.1".parse().unwrap()),
        Some(DropReason::Unlisted)
    );
    assert!(!acl.is_trivially_allow());

    let refusing = IpAcl::new(vec!["192.168.0.0/16".parse().unwrap()], vec![], false);
    assert_eq!(
        refusing.check(&client("203.0.113.1")),
        AclDecision::Deny,
        "대조군이 무효입니다: 끄면 목록 밖을 거부해야 합니다"
    );
    assert_eq!(refusing.drops("203.0.113.1".parse().unwrap()), None);
}

#[test]
fn unlisted_drop_waits_for_client_id() {
    let acl = IpAcl::new(vec![], vec![], false)
        .with_ids(vec!["vip".into()], vec!["banned".into()])
        .with_unlisted_drop(true);
    let ip = "203.0.113.1";
    assert_eq!(
        acl.drops(ip.parse().unwrap()),
        None,
        "ID 를 보기 전에 버렸습니다"
    );
    assert_eq!(acl.check(&client_id(ip, "vip")), AclDecision::Allow);
    assert_eq!(acl.check(&client_id(ip, "banned")), AclDecision::Deny);
    let unlisted = AclDecision::Drop(DropReason::Unlisted);
    assert_eq!(acl.check(&client_id(ip, "other")), unlisted);
    assert_eq!(acl.check(&client(ip)), unlisted);
}

#[test]
fn unlisted_drop_is_inert_when_open() {
    let acl = IpAcl::allow_all().with_unlisted_drop(true);
    assert_eq!(acl.check(&client("203.0.113.1")), AclDecision::Allow);
    assert_eq!(acl.drops("203.0.113.1".parse().unwrap()), None);
    assert!(
        acl.is_trivially_allow(),
        "아무것도 막지 않는데 빠른 경로를 닫았습니다"
    );
}

#[test]
fn default_allow_when_open() {
    let acl = IpAcl::allow_all();
    assert!(acl.is_trivially_allow());
    assert_eq!(acl.check(&client("203.0.113.1")), AclDecision::Allow);
}

#[test]
/// The fast path trusts this answer.
fn only_unconditional_acl_reports_trivial_allow() {
    assert!(!IpAcl::new(vec![], vec![], false).is_trivially_allow());
    assert!(IpAcl::new(vec!["192.0.2.0/24".parse().unwrap()], vec![], true,).is_trivially_allow());
    assert!(!IpAcl::new(vec![], vec!["192.0.2.0/24".parse().unwrap()], true,).is_trivially_allow());
    assert!(!IpAcl::allow_all()
        .with_drop(vec!["192.0.2.0/24".parse().unwrap()])
        .is_trivially_allow());
}

fn client_id<'a>(ip: &str, id: &'a str) -> ClientInfo<'a> {
    ClientInfo {
        source_ip: ip.parse().unwrap(),
        client_id: Some(id.into()),
        transport: Transport::DoT,
        authenticated: true,
    }
}

#[test]
fn clientid_allow_and_deny() {
    let acl = IpAcl::new(vec![], vec![], false).with_ids(vec!["vip".into()], vec!["banned".into()]);
    assert_eq!(acl.check(&client_id("8.8.8.8", "vip")), AclDecision::Allow);
    assert_eq!(acl.check(&client_id("8.8.8.8", "other")), AclDecision::Deny);

    let acl2 = IpAcl::new(vec![], vec![], true).with_ids(vec![], vec!["banned".into()]);
    assert_eq!(
        acl2.check(&client_id("8.8.8.8", "banned")),
        AclDecision::Deny
    );
}

fn device(octets: [u8; 6]) -> ClientInfo<'static> {
    ClientInfo {
        client_id: Some(ClientId::Neighbor(onetdns_core::mac::MacText::new(octets))),
        ..client("8.8.8.8")
    }
}

#[test]
fn listed_ids_match_however_they_were_written() {
    let open = IpAcl::new(vec![], vec![], true).with_ids(vec![], vec!["AA-BB-CC-DD-EE-0F".into()]);
    assert_eq!(
        open.check(&device([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f])),
        AclDecision::Deny,
        "하이픈으로 적은 MAC 도 이웃 표의 주소와 맞아야 합니다"
    );
    let closed = IpAcl::new(vec![], vec![], false).with_ids(vec!["MTLS:04AB".into()], vec![]);
    assert_eq!(
        closed.check(&client_id("8.8.8.8", "mtls:04ab")),
        AclDecision::Allow,
        "대문자로 적은 ID 도 인증서 신원과 맞아야 합니다"
    );
}

#[test]
/// The neighbor table, a DHCP lease and a relay report whatever MAC address a device sends, and
/// anyone on the network can send another's.
fn a_mac_address_never_allows() {
    let acl = IpAcl::new(vec![], vec![], false).with_ids(vec!["aa:bb:cc:dd:ee:0f".into()], vec![]);
    let mac = onetdns_core::mac::MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]);
    for id in [
        ClientId::Neighbor(mac),
        ClientId::Lease(mac),
        ClientId::Relay(mac),
    ] {
        let device = ClientInfo {
            client_id: Some(id),
            ..client("8.8.8.8")
        };
        assert_eq!(
            acl.check(&device),
            AclDecision::Deny,
            "MAC 주소로는 허용 목록을 통과하지 못해야 합니다: {id:?}"
        );
    }
}

#[test]
fn a_token_allows_as_a_certificate_does() {
    let token = onetdns_core::token::TokenIdentity::of("000102030405060708090a0b0c0d0e0f").unwrap();
    let acl = IpAcl::new(vec![], vec![], false).with_ids(vec![token.as_str().into()], vec![]);
    assert_eq!(
        acl.check(&client_id("8.8.8.8", token.as_str())),
        AclDecision::Allow,
        "클라이언트 항목이 나열한 토큰은 전송 계층이 검증했으므로 허용 목록을 통과해야 합니다"
    );
}
