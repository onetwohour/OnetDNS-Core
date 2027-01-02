use super::*;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use onetdns_core::test_sockets::{answer_for, free_addr, tcp_udp_pair_on, udp_server};
use onetdns_core::test_time::WAIT;
use onetdns_proto::Record;

use crate::testing::answer_one;

const SILENCE: Duration = Duration::from_secs(2);
const LOCAL_IP4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LOCAL_IP6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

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

fn server<A: Into<Option<Message>>>(
    ip: IpAddr,
    by_udp: impl Fn(&Message) -> A + Send + 'static,
    by_tcp: impl Fn(&Message) -> Message + Send + 'static,
) -> SocketAddr {
    let (listener, udp, addr) = tcp_udp_pair_on(ip);
    drop(udp);
    udp_server(addr, by_udp);
    std::thread::spawn(move || {
        for connection in listener.incoming().map_while(Result::ok) {
            answer_one(&connection, |query| Some(by_tcp(query)));
        }
    });
    addr
}

fn root(by_udp: Option<Answer>, by_tcp: Answer) -> SocketAddr {
    let by_udp = move |query: &Message| by_udp.map(|answer| answer(query));
    server(LOCAL_IP4, by_udp, by_tcp)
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
    let silent = root(None, forged);
    let udp_only = root(Some(forged), referral);
    assert_eq!(
        check(vec![silent, udp_only], WAIT),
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
    let started = Instant::now();
    assert_eq!(check(vec![], WAIT), None);
    assert!(
        started.elapsed() < WAIT,
        "물을 루트가 없는데 답을 기다렸습니다"
    );
}

#[test]
fn a_stop_ends_the_check() {
    let check = RootCheck {
        roots: vec![root(None, referral)],
        timeout: 2 * WAIT,
        shutdown: Arc::default(),
    };
    check.shutdown.raise();
    let started = Instant::now();
    assert_eq!(check.run(), None);
    assert!(
        started.elapsed() < WAIT,
        "멈추라는 신호가 대기를 끝내지 않았다"
    );
}

#[test]
fn the_roots_are_those_of_every_family_in_use() {
    let roots = |toml: &str| {
        let toml = format!("backend = \"recurse\"\n{toml}");
        let roots = recursor_roots(&Config::from_toml_str(&toml).unwrap());
        let ip4 = roots.iter().filter(|root| root.is_ipv4()).count();
        (ip4, roots.len() - ip4)
    };
    assert_eq!(roots(""), (13, 13));
    assert_eq!(roots("prefer_ip6 = true\n"), (13, 13));
    assert_eq!(roots("do_ip4 = false\n"), (0, 13));
    assert_eq!(roots("do_ip6 = false\n"), (13, 0));
    let hints = "root_hints = [\"192.0.2.1\", \"192.0.2.2\", \"2001:db8::1\"]\n";
    assert_eq!(roots(hints), (2, 1));
    assert_eq!(roots(&format!("{hints}do_ip4 = false\n")), (0, 1));
}

fn authority(ip: IpAddr, over_udp: u8, over_tcp: u8) -> SocketAddr {
    let respond = |last| {
        move |request: &Message| {
            let address = RData::A(Ipv4Addr::new(192, 0, 2, last));
            let mut answer = answer_for(request, address);
            answer.header.authoritative = true;
            answer
        }
    };
    server(ip, respond(over_udp), respond(over_tcp))
}

fn authorities() -> [SocketAddr; 2] {
    [authority(LOCAL_IP4, 40, 41), authority(LOCAL_IP6, 60, 61)]
}

fn first_answer(recursor: Recursor) -> u8 {
    let local = ["127.0.0.1/32", "::1/128"].map(|net| net.parse().unwrap());
    let recursor = recursor.with_server_acl(vec![], local.into());
    let found = recursor.resolve(&Name::from_str("host").unwrap(), RecordType::A);
    match found.unwrap().answers[0].rdata {
        RData::A(address) => address.octets()[3],
        ref other => panic!("{other:?}"),
    }
}

#[test]
fn what_the_roots_of_one_family_show_changes_how_only_it_is_asked() {
    let servers @ [ip4, ip6] = authorities();
    for (shown, answer) in [
        (None, 40),
        (Some(Port53::Open), 40),
        (Some(Port53::UdpIntercepted(ip4)), 41),
        (Some(Port53::UdpBlocked(ip4)), 41),
        (Some(Port53::Intercepted(ip4)), 60),
        (Some(Port53::UdpBlocked(ip6)), 40),
        (Some(Port53::Intercepted(ip6)), 40),
    ] {
        let case = format!("{shown:?}");
        let network = Arc::new(Network::default());
        heed(&network, shown);
        let recursor = Recursor::new(servers.into(), WAIT).with_network(network);
        assert_eq!(first_answer(recursor), answer, "{case}");
    }
}

#[test]
fn a_family_is_judged_by_its_own_roots() {
    for (intercepted, open, answer) in [(LOCAL_IP4, LOCAL_IP6, 41), (LOCAL_IP6, LOCAL_IP4, 61)] {
        let late = |query: &Message| {
            std::thread::sleep(Duration::from_millis(100));
            forged(query)
        };
        let roots = vec![
            server(open, referral, referral),
            server(intercepted, late, referral),
        ];
        let network = Arc::new(Network::default());
        check_port53(&network, roots, WAIT, &Arc::default());
        let mut servers = authorities();
        servers.sort_by_key(|server| server.ip() != intercepted);
        let recursor = Recursor::new(servers.into(), WAIT).with_network(network);
        assert_eq!(first_answer(recursor), answer, "{intercepted}");
    }
}

#[test]
fn what_the_check_finds_reaches_every_recursor() {
    if !onetdns_core::test_process::in_child() {
        return onetdns_core::test_process::run_alone(
            "recursion::tests::what_the_check_finds_reaches_every_recursor",
        );
    }
    let recursor = new_recursor(authorities().into(), WAIT);
    let intercepted = root(Some(forged), referral);
    let check = || detect_dns53_interception(vec![intercepted], WAIT, Arc::default());
    check().unwrap().join().unwrap();
    assert_eq!(first_answer(recursor), 41);
    assert!(check().is_none());
}
