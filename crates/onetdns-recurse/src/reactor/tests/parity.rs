//! Limits and hand-offs the reactor shares with the sync path.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::*;
use crate::testing::{a_answer, base, referral, spawn_server};

const TARGET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 9);

fn answers_target(msg: &Message) -> bool {
    msg.answers
        .iter()
        .any(|record| matches!(record.rdata, RData::A(ip) if ip == TARGET))
}

fn submit(reactor: &mut Reactor, recursor: &Recursor, name: &Name) {
    assert!(matches!(
        reactor.submit(
            recursor,
            name.clone(),
            RecordType::A,
            1,
            Instant::now(),
            false
        ),
        SubmitOutcome::Accepted
    ));
}

#[test]
/// A name server with only an IPv6 address is found by asking AAAA, as the sync path asks it.
fn the_reactor_asks_every_address_type_of_a_glueless_name_server() {
    const PORT: u16 = 5444;
    let root = spawn_server("127.0.0.183", PORT, |req| {
        let q = req.questions.first().unwrap().clone();
        let asked = q.name.to_ascii_lower();
        let mut m = base(req);
        if asked.ends_with("v6zone.test") {
            m.authorities.push(Record::new(
                Name::from_str("v6zone.test").unwrap(),
                3600,
                RData::Ns(Name::from_str("ns.v6host.test").unwrap()),
            ));
            return m;
        }
        m.header.authoritative = true;
        if asked == "ns.v6host.test" && q.qtype == RecordType::AAAA {
            let ip = std::net::Ipv6Addr::LOCALHOST;
            m.answers.push(Record::new(q.name, 3600, RData::Aaaa(ip)));
        }
        m
    });
    spawn_server("[::1]", PORT, |req| a_answer(req, TARGET));
    let recursor = || {
        Recursor::new(vec![root], Duration::from_secs(2))
            .with_port(PORT)
            .with_test_loopback()
            .with_test_ipv6_route(true)
    };
    let name = Name::from_str("www.v6zone.test").unwrap();

    let lane = recursor();
    let mut reactor = Reactor::new(ReactorConfig::default());
    submit(&mut reactor, &lane, &name);
    let ended = first_completion(&mut reactor, &lane, Duration::from_secs(5));
    assert!(
        matches!(&ended, Some(Completion::Answer(_, msg)) if answers_target(msg)),
        "IPv6 주소만 있는 네임서버를 찾지 못했습니다"
    );
    let sync = recursor().resolve(&name, RecordType::A).expect("동기 경로");
    assert!(answers_target(&sync), "{sync:?}");
}

#[test]
/// `recursion_limit` counts the delegations followed, on both paths.
fn the_reactor_follows_no_more_delegations_than_the_limit() {
    const PORT: u16 = 5443;
    let [root, test, a] = [180, 181, 182].map(|last| Ipv4Addr::new(127, 0, 0, last));
    spawn_server(&root.to_string(), PORT, move |req| {
        referral(req, "test", "ns.test", test)
    });
    spawn_server(&test.to_string(), PORT, move |req| {
        referral(req, "a.test", "ns.a.test", a)
    });
    spawn_server(&a.to_string(), PORT, |req| a_answer(req, TARGET));
    let name = Name::from_str("host.a.test").unwrap();
    for (limit, follows) in [(1, false), (2, true)] {
        let recursor = || {
            Recursor::new(
                vec![SocketAddr::new(root.into(), PORT)],
                Duration::from_secs(2),
            )
            .with_port(PORT)
            .with_test_loopback()
            .with_recursion_limit(limit)
        };
        let lane = recursor();
        let mut reactor = Reactor::new(ReactorConfig::default());
        submit(&mut reactor, &lane, &name);
        let ended = first_completion(&mut reactor, &lane, Duration::from_secs(5));
        let expected = if follows {
            matches!(&ended, Some(Completion::Answer(_, msg)) if answers_target(msg))
        } else {
            matches!(
                ended,
                Some(Completion::Fail(_, crate::RecurseError::TooManyReferrals))
            )
        };
        assert!(expected, "리액터가 위임 {limit}번 한도를 따르지 않았습니다");
        let sync = recursor().resolve(&name, RecordType::A);
        assert_eq!(
            sync.is_ok_and(|msg| answers_target(&msg)),
            follows,
            "동기 경로가 위임 {limit}번 한도를 따르지 않았습니다"
        );
    }
}

#[test]
/// A step whose every send fails at once while names without addresses remain goes to the sync
/// path, which resolves them, as when those servers time out.
fn a_step_whose_sends_all_fail_goes_to_the_sync_path_while_names_remain() {
    const PORT: u16 = 5445;
    let root_ip = Ipv4Addr::new(127, 0, 0, 184);
    let resolved = Arc::new(AtomicBool::new(false));
    let seen = resolved.clone();
    let root = spawn_server(&root_ip.to_string(), PORT, move |req| {
        let q = req.questions.first().unwrap().clone();
        let asked = q.name.to_ascii_lower();
        if asked == "ns.other.test" && q.qtype == RecordType::A {
            seen.store(true, Ordering::SeqCst);
            return a_answer(req, root_ip);
        }
        if !asked.ends_with("bcast.test") {
            let mut m = base(req);
            m.header.authoritative = true;
            return m;
        }
        if seen.load(Ordering::SeqCst) {
            return a_answer(req, TARGET);
        }
        // A socket without SO_BROADCAST cannot send to the glued address.
        let mut m = referral(req, "bcast.test", "ns.bcast.test", Ipv4Addr::BROADCAST);
        let other = Name::from_str("ns.other.test").unwrap();
        let zone = Name::from_str("bcast.test").unwrap();
        m.authorities
            .push(Record::new(zone, 172_800, RData::Ns(other)));
        m
    });
    let recursor = Recursor::new(vec![root], Duration::from_secs(2))
        .with_port(PORT)
        .with_server_acl(
            vec![],
            vec![
                "127.0.0.0/8".parse().unwrap(),
                "255.255.255.255/32".parse().unwrap(),
            ],
        );
    let name = Name::from_str("www.bcast.test").unwrap();
    let mut reactor = Reactor::new(ReactorConfig::default());
    submit(&mut reactor, &recursor, &name);
    assert!(
        matches!(
            first_completion(&mut reactor, &recursor, Duration::from_secs(5)),
            Some(Completion::Retry(_))
        ),
        "보낼 수 없는 서버만 남은 단계를 실패로 끝냈습니다"
    );
    assert!(!resolved.load(Ordering::SeqCst));
    let sync = recursor
        .resolve(&name, RecordType::A)
        .expect("동기 경로는 남은 이름을 풀어 답합니다");
    assert!(answers_target(&sync), "{sync:?}");
}
