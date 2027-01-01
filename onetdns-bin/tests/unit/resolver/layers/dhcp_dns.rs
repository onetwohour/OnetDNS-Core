use super::*;
use crate::resolver::layers::testing::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use onetdns_proto::{Message, Name, RData, RecordType};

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

const TTL: u32 = 17;

struct LeasedNames {
    pool: LeasePool,
    inner: Arc<Mock>,
    ttl: Arc<AtomicU32>,
    layer: Over<DhcpDnsLayer>,
}

impl LeasedNames {
    fn new() -> Self {
        let pool = pool();
        let inner = Mock::new(9, 0);
        let ttl = Arc::new(AtomicU32::new(TTL));
        let layer = DhcpDnsLayer::new(pool.names(), "lan", ttl.clone());
        Self {
            layer: over(inner.clone(), layer),
            pool,
            inner,
            ttl,
        }
    }

    fn client(last: u8) -> ([u8; 6], u32) {
        let ip = Ipv4Addr::new(192, 168, 1, last);
        ([0xaa, 0xbb, 0xcc, 0xdd, 0xee, last], ip.into())
    }

    fn commit(&mut self, last: u8, host: &str) {
        let (mac, ip) = Self::client(last);
        let identity = ClientIdentity::Hardware(mac);
        assert!(self.pool.commit(&identity, mac, ip, Some(host.to_string())));
    }

    fn ask(&self, name: &str, qtype: RecordType) -> Message {
        self.layer.resolve(&query(name, qtype)).unwrap()
    }

    fn passes_on(&self, request: &Message) -> bool {
        let before = self.inner.calls.load(Ordering::SeqCst);
        self.layer.resolve(request).unwrap();
        self.inner.calls.load(Ordering::SeqCst) > before
    }
}

#[test]
fn a_lease_answers_its_name_and_its_address() {
    let mut leases = LeasedNames::new();
    leases.commit(123, "myhost");
    let forward = leases.ask("MyHost.LAN", RecordType::A);
    assert_eq!(forward.answers.len(), 1);
    assert_eq!(first_a(&forward), Ipv4Addr::new(192, 168, 1, 123));
    assert_eq!(forward.answers[0].ttl, TTL);
    let reverse = leases.ask("123.1.168.192.in-addr.arpa", RecordType::PTR);
    let host = RData::Ptr(Name::from_str("myhost.lan").unwrap());
    let reverse: Vec<_> = reverse.answers.iter().map(|r| (&r.rdata, r.ttl)).collect();
    assert_eq!(reverse, [(&host, TTL)]);

    let request = query("myhost.lan", RecordType::AAAA);
    assert!(!leases.passes_on(&request), "AAAA 미위임");
    assert!(leases.layer.resolve(&request).unwrap().answers.is_empty());
}

#[test]
fn a_lease_leaves_every_other_question_to_the_next_layer() {
    let mut leases = LeasedNames::new();
    leases.commit(123, "myhost");
    leases.commit(124, "\u{fffd}");
    let not_text = Name::from_labels(vec![vec![0xff], b"lan".to_vec()]).unwrap();
    assert!(leases.passes_on(&Message::query(2, not_text, RecordType::A)));
    for (name, qtype) in [
        ("other.lan", RecordType::A),
        ("example.com", RecordType::A),
        ("deep.myhost.lan", RecordType::A),
        ("myhost.lan", RecordType::MX),
        ("123.1.168.192.in-addr.arpa", RecordType::A),
    ] {
        assert!(leases.passes_on(&query(name, qtype)), "{name} {qtype:?}");
    }
}

#[test]
fn a_lease_answer_takes_the_local_ttl_up_to_what_is_left_of_the_lease() {
    let mut leases = LeasedNames::new();
    leases.commit(123, "myhost");
    let ttl = |set: u32| {
        leases.ttl.store(set, Ordering::Release);
        leases.ask("myhost.lan", RecordType::A).answers[0].ttl
    };
    assert_eq!([23, 0].map(ttl), [23, 0]);
    let bounded = ttl(u32::MAX);
    assert!((1..=3_600).contains(&bounded), "{bounded}");
}

#[test]
fn a_lease_counts_from_its_commit_to_its_release() {
    let mut leases = LeasedNames::new();
    leases.commit(150, "Late");
    let late = leases.ask("late.lan", RecordType::A);
    assert_eq!(first_a(&late), Ipv4Addr::new(192, 168, 1, 150));
    let (mac, ip) = LeasedNames::client(150);
    leases.pool.release(&ClientIdentity::Hardware(mac), ip);
    assert!(leases.passes_on(&query("late.lan", RecordType::A)));
    let reverse = query("150.1.168.192.in-addr.arpa", RecordType::PTR);
    assert!(leases.passes_on(&reverse));
}

#[test]
fn a_name_that_is_not_one_label_has_no_records() {
    let mut leases = LeasedNames::new();
    leases.commit(123, "my.host");
    let dotted = Name::from_labels(vec![b"my.host".to_vec(), b"lan".to_vec()]).unwrap();
    assert!(leases.passes_on(&Message::query(2, dotted, RecordType::A)));
    let reverse = query("123.1.168.192.in-addr.arpa", RecordType::PTR);
    assert!(leases.passes_on(&reverse));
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
