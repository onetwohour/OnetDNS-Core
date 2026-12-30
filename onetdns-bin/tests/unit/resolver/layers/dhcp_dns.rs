use super::*;
use crate::resolver::layers::testing::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use onetdns_proto::{Message, Name, RData, RecordType};

use crate::native::Resolver;
use onetdns_edge::dhcp::{ClientIdentity, DhcpConfig, LeasePool};

fn pool() -> LeasePool {
    LeasePool::new(&DhcpConfig {
        server_ip: Ipv4Addr::new(192, 168, 1, 1),
        range_start: Ipv4Addr::new(192, 168, 1, 100),
        range_end: Ipv4Addr::new(192, 168, 1, 200),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        router: Ipv4Addr::new(192, 168, 1, 1),
        dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
        lease_secs: 3600,
        tftp_server: None,
        boot_file: None,
        domain_name: None,
        dnr: Vec::new(),
        lease_file: None,
        static_file: None,
    })
}

#[test]
#[expect(clippy::too_many_lines)]
fn dhcp_dns_forward_reverse_and_delegate() {
    let mut pool = pool();
    let first_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    pool.commit(
        &ClientIdentity::Hardware(first_mac),
        first_mac,
        u32::from(Ipv4Addr::new(192, 168, 1, 123)),
        Some("myhost".to_string()),
    );
    let second_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xfe];
    pool.commit(
        &ClientIdentity::Hardware(second_mac),
        second_mac,
        u32::from(Ipv4Addr::new(192, 168, 1, 124)),
        Some("�".to_string()),
    );
    let inner = Mock::new(9, 0);
    let local_ttl = Arc::new(AtomicU32::new(17));
    let layer = DhcpDnsLayer::new(
        inner.clone() as Arc<dyn Resolver>,
        pool.names(),
        "lan",
        local_ttl.clone(),
    );

    let r = layer.resolve(&query("MyHost.LAN", RecordType::A)).unwrap();
    assert_eq!(r.answers.len(), 1);
    assert_eq!(r.answers[0].ttl, 17);
    match &r.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(192, 168, 1, 123)),
        other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
    }

    let raw_name = Name::from_labels(vec![vec![0xff], b"lan".to_vec()]).unwrap();
    let raw_query = Message::query(2, raw_name, RecordType::A);
    let raw_response = layer.resolve(&raw_query).unwrap();
    assert_eq!(first_a(&raw_response), Ipv4Addr::new(9, 9, 9, 9));

    let before = inner.calls.load(Ordering::SeqCst);
    let r = layer
        .resolve(&query("myhost.lan", RecordType::AAAA))
        .unwrap();
    assert!(r.answers.is_empty());
    assert_eq!(inner.calls.load(Ordering::SeqCst), before, "AAAA 미위임");

    let r = layer
        .resolve(&query("123.1.168.192.in-addr.arpa", RecordType::PTR))
        .unwrap();
    assert_eq!(r.answers.len(), 1);
    match &r.answers[0].rdata {
        RData::Ptr(n) => assert_eq!(n.to_ascii_lower().trim_end_matches('.'), "myhost.lan"),
        other => panic!("PTR 기대, got {other:?}"),
    }
    assert_eq!(r.answers[0].ttl, 17);
    local_ttl.store(23, Ordering::Release);
    assert_eq!(
        layer
            .resolve(&query("myhost.lan", RecordType::A))
            .unwrap()
            .answers[0]
            .ttl,
        23,
        "DHCP DNS도 로컬 TTL 핫 변경을 공유"
    );
    local_ttl.store(u32::MAX, Ordering::Release);
    let lease_bounded = layer
        .resolve(&query("myhost.lan", RecordType::A))
        .unwrap()
        .answers[0]
        .ttl;
    assert!(
        (1..=3_600).contains(&lease_bounded),
        "DNS TTL이 남은 DHCP 임대를 넘으면 안 됨: {lease_bounded}"
    );
    local_ttl.store(0, Ordering::Release);
    assert_eq!(
        layer
            .resolve(&query("myhost.lan", RecordType::A))
            .unwrap()
            .answers[0]
            .ttl,
        0,
        "명시한 TTL 0은 현재 응답 전용으로 보존"
    );

    let before = inner.calls.load(Ordering::SeqCst);
    let _ = layer.resolve(&query("other.lan", RecordType::A));
    let _ = layer.resolve(&query("example.com", RecordType::A));
    let _ = layer.resolve(&query("deep.myhost.lan", RecordType::A));
    let _ = layer.resolve(&query("myhost.lan", RecordType::MX));
    let _ = layer.resolve(&query("123.1.168.192.in-addr.arpa", RecordType::A));
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        before + 5,
        "임대가 답하지 않는 이름과 타입은 다음 계층으로 넘깁니다"
    );

    local_ttl.store(60, Ordering::Release);
    let late_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    pool.commit(
        &ClientIdentity::Hardware(late_mac),
        late_mac,
        u32::from(Ipv4Addr::new(192, 168, 1, 150)),
        Some("Late".to_string()),
    );
    let late = layer.resolve(&query("late.lan", RecordType::A)).unwrap();
    assert_eq!(
        first_a(&late),
        Ipv4Addr::new(192, 168, 1, 150),
        "계층을 만든 뒤에 확정한 임대도 바로 답해야 합니다"
    );
    pool.release(
        &ClientIdentity::Hardware(first_mac),
        u32::from(Ipv4Addr::new(192, 168, 1, 123)),
    );
    let before = inner.calls.load(Ordering::SeqCst);
    let _ = layer.resolve(&query("myhost.lan", RecordType::A));
    let _ = layer.resolve(&query("123.1.168.192.in-addr.arpa", RecordType::PTR));
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        before + 2,
        "반납한 임대의 이름과 역방향 이름은 더 답하지 않아야 합니다"
    );
}

#[test]
/// A lease answers to its name, forward and reverse, only when the name is one label.
fn a_name_that_is_not_one_label_has_no_records() {
    let mut pool = pool();
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let ip = u32::from(Ipv4Addr::new(192, 168, 1, 123));
    let identity = ClientIdentity::Hardware(mac);
    assert!(pool.commit(&identity, mac, ip, Some("my.host".to_string())));
    let inner = Mock::new(9, 0);
    let layer = DhcpDnsLayer::new(
        inner.clone() as Arc<dyn Resolver>,
        pool.names(),
        "lan",
        Arc::new(AtomicU32::new(17)),
    );

    let dotted = Name::from_labels(vec![b"my.host".to_vec(), b"lan".to_vec()]).unwrap();
    let _ = layer.resolve(&Message::query(2, dotted, RecordType::A));
    let _ = layer.resolve(&query("123.1.168.192.in-addr.arpa", RecordType::PTR));
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        2,
        "한 레이블이 아닌 이름에 임대가 답했습니다"
    );
}

#[test]
fn fast_paths_leave_exactly_the_lease_questions_to_the_layer() {
    let scope = LeaseNameScope::new(
        "Lan.",
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    )
    .unwrap();
    let wire = |name: &str| {
        Name::from_str(name)
            .unwrap()
            .as_uncompressed_wire()
            .to_vec()
    };
    let takes = |name: &str, qtype: RecordType| scope.takes(&wire(name), qtype.0);

    assert!(takes("printer.lan", RecordType::A));
    assert!(takes("PRINTER.LAN", RecordType::AAAA));
    assert!(takes("7.1.168.192.in-addr.arpa", RecordType::PTR));
    assert!(takes("0.1.168.192.IN-ADDR.ARPA", RecordType::PTR));

    for (name, qtype, why) in [
        ("printer.lan", RecordType::HTTPS, "임대가 답하지 않는 타입"),
        ("lan", RecordType::A, "도메인 자체"),
        ("a.printer.lan", RecordType::A, "한 단계 아래가 아닌 이름"),
        ("printer.xlan", RecordType::A, "다른 도메인"),
        ("printer.example", RecordType::A, "무관한 이름"),
        ("7.1.168.10.in-addr.arpa", RecordType::PTR, "서브넷 밖 주소"),
        ("07.1.168.192.in-addr.arpa", RecordType::PTR, "앞자리 0"),
        (
            "256.1.168.192.in-addr.arpa",
            RecordType::PTR,
            "255를 넘는 옥텟",
        ),
        (
            "1.168.192.in-addr.arpa",
            RecordType::PTR,
            "옥텟이 모자란 이름",
        ),
        (
            "5.7.1.168.192.in-addr.arpa",
            RecordType::PTR,
            "옥텟이 넘치는 이름",
        ),
        (
            "+7.1.168.192.in-addr.arpa",
            RecordType::PTR,
            "숫자가 아닌 레이블",
        ),
    ] {
        assert!(
            !takes(name, qtype),
            "{why}({name})는 빠른 경로에 남아야 합니다"
        );
    }
    assert!(LeaseNameScope::new(".", Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST).is_none());
}
