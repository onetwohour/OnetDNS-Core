use super::*;
use std::net::Ipv4Addr;

use onetdns_proto::{Name, RData, Record, RecordType};

#[test]
/// Otherwise it would connect to an address someone slipped in.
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

/// Answers `n<i>.example` with the aliases from it to `n<i + per>`, or to `n<end>` and its
/// address.
fn alias_server(per: usize, end: usize) -> SocketAddr {
    let link = |index: usize| Name::from_str(&format!("n{index}.example")).unwrap();
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((len, from)) = socket.recv_from(&mut buf) {
            let request = Message::parse(&buf[..len]).unwrap();
            let question = &request.questions[0];
            let name = question.name.to_ascii_lower();
            let start: usize = name[1..name.find('.').unwrap()].parse().unwrap();
            let mut response = Message::default();
            response.header.id = request.header.id;
            response.header.response = true;
            response.questions = request.questions.clone();
            let last = (start + per).min(end);
            for index in start..last {
                let alias = RData::Cname(link(index + 1));
                response.answers.push(Record::new(link(index), 60, alias));
            }
            if last == end && question.qtype == RecordType::A {
                let address = RData::A(Ipv4Addr::new(192, 0, 2, 53));
                response.answers.push(Record::new(link(end), 60, address));
            }
            let _ = socket.send_to(&response.try_encode().unwrap(), from);
        }
    });
    addr
}

#[test]
/// Each response stays within the limit, so only one count over the chain catches it.
fn the_alias_limit_covers_the_chain_across_responses() {
    let resolve = |end| {
        resolve_via(
            "n0.example",
            &[alias_server(3, end)],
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
    let found = resolve_via("resolver.example", &servers, Duration::from_millis(800));
    assert_eq!(
        found.map(|(address, _)| address),
        Some("192.0.2.53".parse().unwrap()),
        "응답 없는 첫 서버가 기한을 다 썼습니다"
    );
}

#[test]
fn bootstrap_timeout_is_an_overall_deadline() {
    let started = Instant::now();
    assert!(resolve_via_bootstrap(
        "resolver.example",
        &["192.0.2.1".parse().unwrap()],
        Duration::ZERO,
    )
    .is_none());
    assert!(started.elapsed() < Duration::from_millis(100));
}
