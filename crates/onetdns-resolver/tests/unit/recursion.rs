use super::*;

use std::io::{Read, Write};
use std::net::Ipv4Addr;

use onetdns_core::test_sockets::{deadline_accept, free_addr, tcp_udp_pair, udp_server};
use onetdns_core::test_time::WAIT;
use onetdns_proto::Record;

const SILENCE: Duration = Duration::from_secs(2);

fn referral(query: &Message) -> Message {
    let mut answer = query.clone();
    answer.header.response = true;
    let ns = RData::Ns(Name::from_str("a.gtld-servers.net").unwrap());
    let com = Name::from_str("com").unwrap();
    answer.authorities.push(Record::new(com, 172_800, ns));
    answer
}

fn forged(query: &Message) -> Message {
    let mut answer = query.clone();
    answer.header.response = true;
    let address = RData::A(Ipv4Addr::new(192, 0, 2, 7));
    let record = Record::new(query.asked().name.clone(), 60, address);
    answer.answers.push(record);
    answer
}

type Answer = fn(&Message) -> Message;

fn root(by_udp: Option<Answer>, by_tcp: Answer) -> SocketAddr {
    let (listener, udp, addr) = tcp_udp_pair();
    std::thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).unwrap();
        let mut query = vec![0u8; u16::from_be_bytes(length).into()];
        stream.read_exact(&mut query).unwrap();
        let answer = by_tcp(&Message::parse(&query).unwrap());
        let answer = answer.try_encode().unwrap();
        let length = u16::try_from(answer.len()).unwrap().to_be_bytes();
        stream
            .write_all(&[&length, answer.as_slice()].concat())
            .unwrap();
    });
    if let Some(by_udp) = by_udp {
        drop(udp);
        udp_server(addr, by_udp);
    } else {
        std::mem::forget(udp);
    }
    addr
}

fn check(roots: Vec<SocketAddr>, timeout: Duration) -> Option<Port53> {
    let shutdown = Arc::default();
    RootCheck {
        roots,
        timeout,
        shutdown,
    }
    .run()
}

#[test]
fn every_root_is_asked_at_once() {
    let mut roots: Vec<_> = (0..12).map(|_| root(None, forged)).collect();
    roots.push(root(Some(referral), forged));
    let started = Instant::now();
    assert_eq!(check(roots, WAIT), Some(Port53::Open));
    assert!(started.elapsed() < WAIT, "답하지 않는 루트를 기다렸습니다");
}

#[test]
fn an_address_from_a_root_shows_what_is_intercepted() {
    let udp_only = root(Some(forged), referral);
    assert_eq!(
        check(vec![udp_only], WAIT),
        Some(Port53::UdpIntercepted(udp_only))
    );
    let both = root(Some(forged), forged);
    assert_eq!(check(vec![both], WAIT), Some(Port53::Intercepted(both)));
}

#[test]
fn an_answer_to_another_query_is_not_taken() {
    let other = root(
        Some(|query| {
            let mut answer = forged(query);
            answer.header.id ^= 1;
            answer
        }),
        referral,
    );
    assert_eq!(check(vec![other], SILENCE), Some(Port53::UdpBlocked(other)));
}

#[test]
fn roots_silent_over_udp_are_asked_over_tcp_in_turn() {
    let last = root(None, referral);
    assert_eq!(
        check(vec![free_addr(), free_addr(), last], SILENCE),
        Some(Port53::UdpBlocked(last))
    );
    assert_eq!(check(vec![free_addr()], SILENCE), None);
}

#[test]
fn a_stop_ends_the_check() {
    let check = RootCheck {
        roots: vec![root(None, referral)],
        timeout: Duration::from_secs(60),
        shutdown: Arc::default(),
    };
    check.shutdown.raise();
    assert_eq!(check.run(), None);
}

#[test]
fn the_built_in_roots_follow_the_address_family() {
    let roots = |toml: &str| {
        recursor_roots(&Config::from_toml_str(&format!("backend = \"recurse\"\n{toml}")).unwrap())
    };
    let ip6_only = roots("do_ip4 = false\n");
    assert_eq!(ip6_only.len(), 13);
    assert!(
        ip6_only.iter().all(SocketAddr::is_ipv6),
        "IPv6 전용 설정에 IPv4 루트가 들어 있습니다"
    );
    assert!(roots("").iter().all(SocketAddr::is_ipv4));
    assert!(roots("prefer_ip6 = true\n").iter().all(SocketAddr::is_ipv6));
}
