use super::*;
use std::net::Ipv4Addr;

use onetdns_core::test_time::wait_until;
use onetdns_proto::{Name, RData, Record, RecordType};

#[test]
fn bootstrap_accepts_only_the_queried_cname_chain() {
    let start = Name::from_str("resolver.example").unwrap();
    let target = Name::from_str("edge.example").unwrap();
    let unrelated = Name::from_str("attacker.example").unwrap();
    let mut response = Message::default();
    response.header.response = true;
    response.answers.push(Record::new(
        unrelated,
        60,
        RData::A(Ipv4Addr::new(203, 0, 113, 66)),
    ));
    response
        .answers
        .push(Record::new(start.clone(), 7, RData::Cname(target.clone())));
    response.answers.push(Record::new(
        target,
        60,
        RData::A(Ipv4Addr::new(192, 0, 2, 53)),
    ));

    let (address, cname) = bootstrap_answer(&response, &start, RecordType::A, MAX_ALIASES);
    assert_eq!(address, Some(("192.0.2.53".parse().unwrap(), 7)));
    let (cname, ttl, followed) = cname.unwrap();
    assert_eq!(cname.to_ascii_lower(), "edge.example");
    assert_eq!((ttl, followed), (7, 1));

    response.answers.remove(1);
    response.answers.remove(1);
    assert_eq!(
        bootstrap_answer(&response, &start, RecordType::A, MAX_ALIASES),
        (None, None)
    );
}

#[test]
fn bootstrap_follows_max_aliases_and_no_more() {
    let link = |index: usize| Name::from_str(&format!("n{index}.example")).unwrap();
    let chain = |aliases: usize| {
        let mut response = Message::default();
        response.header.response = true;
        for index in 0..aliases {
            let alias = RData::Cname(link(index + 1));
            response.answers.push(Record::new(link(index), 60, alias));
        }
        let address = RData::A(Ipv4Addr::new(192, 0, 2, 53));
        response
            .answers
            .push(Record::new(link(aliases), 60, address));
        bootstrap_answer(&response, &link(0), RecordType::A, MAX_ALIASES).0
    };
    assert!(
        chain(MAX_ALIASES).is_some(),
        "별칭 {MAX_ALIASES}개 끝의 주소를 버렸습니다"
    );
    assert!(
        chain(MAX_ALIASES + 1).is_none(),
        "한도를 넘는 별칭을 따라갔습니다"
    );
}

#[test]
fn bootstrap_rejects_conflicting_alias_data() {
    let start = Name::from_str("resolver.example").unwrap();
    let first = Name::from_str("one.example").unwrap();
    let second = Name::from_str("two.example").unwrap();
    let mut response = Message::default();
    response.header.response = true;
    response
        .answers
        .push(Record::new(start.clone(), 60, RData::Cname(first)));
    response
        .answers
        .push(Record::new(start.clone(), 60, RData::Cname(second)));
    assert_eq!(
        bootstrap_answer(&response, &start, RecordType::A, MAX_ALIASES),
        (None, None)
    );

    response.answers.truncate(1);
    response.answers.push(Record::new(
        start.clone(),
        60,
        RData::A(Ipv4Addr::new(192, 0, 2, 53)),
    ));
    assert_eq!(
        bootstrap_answer(&response, &start, RecordType::A, MAX_ALIASES),
        (None, None)
    );
}

fn alias_server(per: usize, end: usize, delay: Duration) -> SocketAddr {
    let link = |index: usize| Name::from_str(&format!("n{index}.example")).unwrap();
    onetdns_core::test_sockets::udp_server(([127, 0, 0, 1], 0), move |request| {
        std::thread::sleep(delay);
        let question = request.asked();
        let name = question.name.to_ascii_lower();
        let start: usize = name[1..name.find('.').unwrap()].parse().unwrap();
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.question = request.question.clone();
        let last = (start + per).min(end);
        for index in start..last {
            let alias = RData::Cname(link(index + 1));
            response.answers.push(Record::new(link(index), 60, alias));
        }
        if last == end && question.qtype == RecordType::A {
            let address = RData::A(Ipv4Addr::new(192, 0, 2, 53));
            response.answers.push(Record::new(link(end), 60, address));
        }
        response
    })
}

#[test]
fn the_alias_limit_covers_the_chain_across_responses() {
    let resolve = |end| {
        resolve_via(
            "n0.example",
            &[alias_server(3, end, Duration::ZERO)],
            Duration::from_secs(5),
        )
    };
    assert!(
        resolve(MAX_ALIASES).is_some(),
        "응답 여러 개에 걸친 별칭 {MAX_ALIASES}개 끝의 주소를 버렸습니다"
    );
    assert!(
        resolve(MAX_ALIASES + 1).is_none(),
        "응답을 넘어 한도보다 많은 별칭을 따라갔습니다"
    );
}

#[test]
fn a_server_that_does_not_answer_leaves_the_next_one_time() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let servers = [
        silent.local_addr().unwrap(),
        crate::testing::mock_udp(Ipv4Addr::new(192, 0, 2, 53)),
    ];
    let found = resolve_via("resolver.example", &servers, Duration::from_secs(4));
    assert_eq!(
        found.map(|(address, _)| address),
        Some("192.0.2.53".parse().unwrap()),
        "응답 없는 첫 서버가 기한을 다 썼습니다"
    );
}

#[test]
fn an_answer_with_another_id_is_not_taken() {
    let forger = onetdns_core::test_sockets::udp_server(([127, 0, 0, 1], 0), |request| {
        let mut forged = crate::testing::answer_for(request, Ipv4Addr::new(192, 0, 2, 53));
        forged.header.id ^= 1;
        forged
    });
    let found = resolve_via("resolver.example", &[forger], Duration::from_millis(200));
    assert_eq!(found, None);
}

#[test]
fn a_lookup_with_no_time_asks_no_server() {
    let server = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let servers = [server.local_addr().unwrap()];
    assert_eq!(
        resolve_via("resolver.example", &servers, Duration::ZERO),
        None
    );
    server.set_nonblocking(true).unwrap();
    assert!(
        server.recv(&mut [0; 512]).is_err(),
        "시간이 없는데 물었습니다"
    );
}

#[test]
fn one_time_limit_covers_a_whole_alias_chain() {
    let mut limit = Duration::from_millis(50);
    wait_until("별칭마다 시간을 새로 줬습니다", || {
        limit *= 2;
        let server = alias_server(1, MAX_ALIASES, limit / 4);
        let started = Instant::now();
        let found = resolve_via("n0.example", &[server], limit);
        found.is_none() && started.elapsed() < 2 * limit
    });
}

#[test]
fn a_truncated_answer_is_asked_again_over_tcp() {
    let server = crate::testing::spawn_udp_tcp_upstream(|request| {
        let mut cut = crate::testing::answer_for(request, Ipv4Addr::new(10, 0, 0, 5));
        cut.header.truncated = true;
        cut.try_encode().unwrap()
    });
    let found = resolve_via("resolver.example", &[server], Duration::from_secs(30));
    assert_eq!(
        found.map(|(address, _)| address),
        Some("9.9.9.9".parse().unwrap()),
        "잘린 UDP 답의 주소를 그대로 썼거나 TCP 로 다시 묻지 않았습니다"
    );
}
