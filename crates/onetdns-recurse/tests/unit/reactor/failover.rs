//! What follows a reply of no use, a stale delegation, a silent server, or a name server without an
//! address, on the lane and the sync path alike.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::*;
use crate::exchange::UNKNOWN_SERVER_PATIENCE;
use crate::testing::{a_answer, base, referral, spawn_server};
use crate::RecurseError;

fn loopback(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, last)
}

fn serve(
    last: u8,
    port: u16,
    respond: impl Fn(&Message) -> Message + Send + 'static,
) -> SocketAddr {
    spawn_server(&loopback(last).to_string(), port, respond)
}

fn recursor(roots: Vec<SocketAddr>, port: u16) -> Recursor {
    Recursor::new(roots, Duration::from_secs(4))
        .with_port(port)
        .with_test_loopback()
}

/// Three failures in a row take a server out of rotation for its zone.
fn take_down(recursor: &Recursor, server: SocketAddr, zone: &Name) {
    for _ in 0..3 {
        recursor.infra_fail(server.ip(), zone);
    }
}

fn answering(rcode: ResponseCode) -> impl Fn(&Message) -> Message {
    move |req| {
        let mut m = base(req);
        m.header.rcode = rcode.0;
        m
    }
}

fn nodata(req: &Message) -> Message {
    let mut m = base(req);
    m.header.authoritative = true;
    m
}

/// A referral to `zone` naming its servers without an address.
fn glueless(req: &Message, zone: &str, servers: &[&str]) -> Message {
    let mut m = base(req);
    for server in servers {
        m.authorities.push(Record::new(
            Name::from_str(zone).unwrap(),
            3600,
            RData::Ns(Name::from_str(server).unwrap()),
        ));
    }
    m
}

fn asked(req: &Message) -> String {
    req.questions[0].name.to_ascii_lower()
}

fn lane_end(recursor: &Recursor, name: &str) -> Completion {
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    submit(&mut reactor, recursor, &Name::from_str(name).unwrap());
    reactor
        .run(recursor)
        .pop()
        .expect("레인이 해석을 끝내지 않았습니다")
}

fn lane_answers(recursor: &Recursor, name: &str) -> bool {
    matches!(lane_end(recursor, name), Completion::Answer(_, msg) if answers_target(&msg))
}

fn sync_answers(recursor: &Recursor, name: &str) -> bool {
    recursor
        .resolve(&Name::from_str(name).unwrap(), RecordType::A)
        .is_ok_and(|msg| answers_target(&msg))
}

type Path = (&'static str, fn(&Recursor, &str) -> bool);

const PATHS: [Path; 2] = [("레인", lane_answers), ("동기 경로", sync_answers)];

#[test]
/// Dropping such a reply would wait out the server's share of the time and count it as silent.
fn a_reply_of_no_use_has_the_next_server_asked_at_once() {
    const PORT: u16 = 5446;
    let good = serve(190, PORT, |req| a_answer(req, TARGET));
    for (reply, bad) in [
        (
            "SERVFAIL",
            serve(191, PORT, answering(ResponseCode::ServFail)),
        ),
        (
            "REFUSED",
            serve(192, PORT, answering(ResponseCode::Refused)),
        ),
        (
            "다른 이름의 답",
            serve(193, PORT, |req| {
                let mut m = a_answer(req, Ipv4Addr::new(192, 0, 2, 66));
                m.answers[0].name = Name::from_str("attacker.invalid").unwrap();
                m
            }),
        ),
    ] {
        for (path, answers) in PATHS {
            let recursor = recursor(vec![bad, good], PORT);
            let started = Instant::now();
            assert!(answers(&recursor, "example"), "{path}, {reply}");
            assert!(
                started.elapsed() < UNKNOWN_SERVER_PATIENCE,
                "{path}, {reply}: 답한 서버를 기다렸습니다"
            );
            let root = Name::root();
            for _ in 0..2 {
                recursor.infra_fail(bad.ip(), &root);
            }
            assert_eq!(
                recursor.order_by_infra(&[bad], &root),
                [bad],
                "{path}, {reply}: 답한 서버를 답하지 않은 서버로 기록했습니다"
            );
        }
    }
}

#[test]
fn a_server_that_refuses_minimized_names_is_asked_for_the_whole_one() {
    const PORT: u16 = 5447;
    let root = serve(194, PORT, |req| match req.questions[0].qtype {
        RecordType::A => a_answer(req, TARGET),
        _ => answering(ResponseCode::Refused)(req),
    });
    for (path, answers) in PATHS {
        assert!(
            answers(&recursor(vec![root], PORT), "www.zone.test"),
            "{path}"
        );
    }
}

#[test]
fn a_walk_that_fails_from_a_cached_delegation_starts_over_at_the_root() {
    const PORT: u16 = 5448;
    let zone = Name::from_str("moved.test").unwrap();
    let root = serve(195, PORT, |req| {
        referral(req, "moved.test", "ns.moved.test", loopback(197))
    });
    let old = serve(196, PORT, answering(ResponseCode::Refused));
    serve(197, PORT, |req| a_answer(req, TARGET));
    for (path, answers) in PATHS {
        for down in [false, true] {
            let recursor = recursor(vec![root], PORT);
            recursor.deleg_store(&zone, &[old], 3600);
            if down {
                take_down(&recursor, old, &zone);
            }
            assert!(
                answers(&recursor, "www.moved.test"),
                "{path}, 옛 서버가 내려간 것으로 기록됨: {down}"
            );
        }
    }
}

#[test]
/// The server that failed knows the port, and could forge what the root answers there.
fn a_walk_that_starts_over_leaves_from_another_port() {
    let limit = Some(Duration::from_secs(10));
    let asked_from_one_port = || {
        let [old, root] = [(); 2].map(|()| {
            let server = onetdns_core::udp::bind((loopback(1), 0)).unwrap();
            server.set_read_timeout(limit).unwrap();
            server
        });
        let recursor = recursor(vec![root.local_addr().unwrap()], 53);
        let zone = Name::from_str("moved.test").unwrap();
        recursor.deleg_store(&zone, &[old.local_addr().unwrap()], 3600);
        let poller = Poller::new().unwrap();
        let mut reactor = Reactor::new(&poller);
        let name = Name::from_str("www.moved.test").unwrap();
        submit(&mut reactor, &recursor, &name);

        let mut buf = [0; 1500];
        let (n, first) = old.recv_from(&mut buf).unwrap();
        let refusal = answering(ResponseCode::Refused)(&Message::parse(&buf[..n]).unwrap());
        old.send_to(&refusal.try_encode().unwrap(), first).unwrap();
        let mut ready = Vec::new();
        poller.wait(&mut ready, limit).unwrap();
        reactor.advance(&recursor, &ready, Instant::now(), &mut Vec::new());
        let (_, second) = root.recv_from(&mut buf).unwrap();
        first.port() == second.port()
    };
    // The ports are random, so one match may be chance.
    assert!(
        !(0..3).all(|_| asked_from_one_port()),
        "답한 서버가 아는 포트에서 루트에 다시 물었습니다"
    );
}

#[test]
/// The lane cannot go back to the names it left unresolved, so the sync path takes over.
fn the_names_left_are_looked_up_when_the_servers_known_cannot_answer() {
    const PORT: u16 = 5449;
    let root = serve(198, PORT, |req| match asked(req).as_str() {
        "ns1.a.test" => a_answer(req, loopback(199)),
        "ns2.b.test" => a_answer(req, loopback(200)),
        name if name.ends_with("lame.test") => {
            glueless(req, "lame.test", &["ns1.a.test", "ns2.b.test"])
        }
        _ => nodata(req),
    });
    serve(199, PORT, answering(ResponseCode::Refused));
    serve(200, PORT, |req| a_answer(req, TARGET));
    assert!(
        matches!(
            lane_end(&recursor(vec![root], PORT), "host.lame.test"),
            Completion::Retry(_)
        ),
        "레인이 남은 이름을 풀지 않고 해석을 끝냈습니다"
    );
    assert!(
        sync_answers(&recursor(vec![root], PORT), "host.lame.test"),
        "동기 경로가 남은 이름의 서버에 묻지 않았습니다"
    );
}

#[test]
fn a_lane_without_a_slot_for_a_lookup_leaves_the_query_to_the_sync_path() {
    const PORT: u16 = 5450;
    let root = serve(201, PORT, |req| match asked(req).as_str() {
        "ns.c.test" => a_answer(req, loopback(202)),
        name if name.ends_with("a.test") => glueless(req, "a.test", &["ns.b.test"]),
        name if name.ends_with("b.test") => glueless(req, "b.test", &["ns.c.test"]),
        _ => nodata(req),
    });
    serve(202, PORT, |req| match asked(req).as_str() {
        "ns.b.test" => a_answer(req, loopback(202)),
        _ => a_answer(req, TARGET),
    });
    // The name asked, the server its referral names, and the server of that one's zone.
    for (sockets, expected) in [(2, "동기 경로로 넘김"), (3, "답함")] {
        let recursor = recursor(vec![root], PORT);
        let poller = Poller::new().unwrap();
        let mut reactor = Reactor::new(&poller);
        reactor.set_sockets(sockets);
        submit(
            &mut reactor,
            &recursor,
            &Name::from_str("www.a.test").unwrap(),
        );
        let end = match reactor.run(&recursor).pop() {
            Some(Completion::Answer(_, msg)) if answers_target(&msg) => "답함",
            Some(Completion::Retry(_)) => "동기 경로로 넘김",
            _ => "실패",
        };
        assert_eq!(end, expected, "소켓 몫 {sockets}");
        assert_eq!(reactor.live(), 0);
    }
}

#[test]
/// The only root is down, so the first name's lookup cannot start; the second name's zone is known.
fn a_name_server_lookup_that_cannot_start_moves_on_to_the_next_name() {
    const PORT: u16 = 5451;
    let root = SocketAddr::new(loopback(203).into(), PORT);
    let known = serve(204, PORT, |req| {
        glueless(req, "deep.known.test", &["ns1.a.test", "ns2.b.test"])
    });
    let b = serve(205, PORT, |req| a_answer(req, loopback(206)));
    serve(206, PORT, |req| a_answer(req, TARGET));
    for (path, answers) in PATHS {
        let recursor = recursor(vec![root], PORT);
        for (zone, server) in [("known.test", known), ("b.test", b)] {
            recursor.deleg_store(&Name::from_str(zone).unwrap(), &[server], 3600);
        }
        take_down(&recursor, root, &Name::root());
        assert!(answers(&recursor, "www.deep.known.test"), "{path}");
    }
}

#[test]
/// `other.test` sorts before the name server's own address, so it would be asked first.
fn a_lane_takes_only_the_addresses_of_the_name_server_itself() {
    const PORT: u16 = 5452;
    let strangers = Arc::new(AtomicUsize::new(0));
    let hits = strangers.clone();
    serve(208, PORT, move |req| {
        hits.fetch_add(1, Ordering::SeqCst);
        a_answer(req, TARGET)
    });
    serve(209, PORT, |req| a_answer(req, TARGET));
    let root = serve(207, PORT, |req| match asked(req).as_str() {
        "ns.own.test" => {
            let mut m = a_answer(req, loopback(209));
            let other = Name::from_str("other.test").unwrap();
            m.answers
                .push(Record::new(other, 300, RData::A(loopback(208))));
            m
        }
        "real.test" => a_answer(req, loopback(209)),
        "ns.alias.test" => {
            let real = Name::from_str("real.test").unwrap();
            let mut m = a_answer(req, loopback(209));
            m.answers[0].name = real.clone();
            let name = req.questions[0].name.clone();
            m.answers
                .insert(0, Record::new(name, 300, RData::Cname(real)));
            m
        }
        name if name.ends_with("zone.test") => glueless(req, "zone.test", &["ns.own.test"]),
        name if name.ends_with("aliased.test") => glueless(req, "aliased.test", &["ns.alias.test"]),
        _ => nodata(req),
    });
    assert!(lane_answers(&recursor(vec![root], PORT), "www.zone.test"));
    assert_eq!(
        strangers.load(Ordering::SeqCst),
        0,
        "네임서버 이름의 것이 아닌 주소에 물었습니다"
    );
    let aliased = lane_end(&recursor(vec![root], PORT), "www.aliased.test");
    assert!(
        matches!(aliased, Completion::Retry(_)),
        "이름이 별칭인 네임서버를 동기 경로로 넘기지 않았습니다"
    );
    assert!(sync_answers(
        &recursor(vec![root], PORT),
        "www.aliased.test"
    ));
}

#[test]
/// The address only picks a destination, so the zone it lies in needs no known keys.
fn a_name_server_lookup_starts_at_a_cached_delegation_whose_keys_are_unknown() {
    const PORT: u16 = 5453;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let root = serve(210, PORT, move |req| {
        let name = asked(req);
        log.lock().unwrap().push(name.clone());
        if name.ends_with("zone.test") {
            return glueless(req, "zone.test", &["ns.b.test"]);
        }
        nodata(req)
    });
    let b = serve(211, PORT, |req| a_answer(req, loopback(211)));
    let anchor = onetdns_dnssec::Ds {
        key_tag: 1,
        algorithm: 13,
        digest_type: 2,
        digest: vec![1; 32],
    };
    let recursor = recursor(vec![root], PORT).with_trust_anchors(vec![anchor]);
    recursor.deleg_store(&Name::from_str("b.test").unwrap(), &[b], 3600);
    lane_end(&recursor, "www.zone.test");
    let seen = seen.lock().unwrap();
    assert!(seen.iter().any(|name| name.ends_with("zone.test")));
    assert!(
        !seen.iter().any(|name| name.ends_with("b.test")),
        "위임이 캐시된 네임서버 이름을 루트부터 물었습니다: {seen:?}"
    );
}

#[test]
/// Each forged reply answers the name with an address of its own.
fn a_lane_drops_datagrams_that_do_not_answer_its_query() {
    let forgeries: [(&str, fn(&mut Message)); 4] = [
        ("ID", |m| m.header.id ^= 1),
        ("질의", |m| m.header.response = false),
        ("opcode", |m| m.header.opcode = 4),
        ("질문", |m| {
            m.questions[0].name = Name::from_str("other.").unwrap();
        }),
    ];
    let other_case = |m: &mut Message| {
        let mut wire = m.questions[0].name.as_uncompressed_wire().to_vec();
        wire[1] ^= 0x20;
        let label = wire[1..wire.len() - 1].to_vec();
        m.questions[0].name = Name::from_labels(vec![label]).unwrap();
    };
    for caps_for_id in [true, false] {
        let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let root = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let Ok(req) = Message::parse(&buf[..n]) else {
                    continue;
                };
                let forged = a_answer(&req, Ipv4Addr::new(192, 0, 2, 66));
                let mut replies = Vec::new();
                for (_, forge) in &forgeries {
                    replies.push(forged.clone());
                    forge(replies.last_mut().unwrap());
                }
                if caps_for_id {
                    replies.push(forged.clone());
                    other_case(replies.last_mut().unwrap());
                }
                replies.push(a_answer(&req, TARGET));
                for reply in replies {
                    let _ = sock.send_to(&reply.try_encode().unwrap(), from);
                }
            }
        });
        let recursor = recursor(vec![root], root.port()).with_caps_for_id(caps_for_id);
        assert!(
            lane_answers(&recursor, "example"),
            "0x20 {caps_for_id}: 질의에 맞지 않는 데이터그램을 답으로 썼습니다"
        );
    }
}

/// Runs `reactor` until `live` of its slots are taken.
fn run_until_live(reactor: &mut Reactor, recursor: &Recursor, live: usize) {
    let (mut ready, mut out) = (Vec::new(), Vec::new());
    while reactor.live() < live {
        let limit = Duration::from_secs(10);
        reactor.poller.wait(&mut ready, Some(limit)).unwrap();
        assert!(!ready.is_empty(), "루트의 답이 오지 않았습니다");
        reactor.advance(recursor, &ready, Instant::now(), &mut out);
    }
}

#[test]
/// The lookup of the name server's address shares the queries, and starts at a delegation that is
/// still good.
fn a_resolution_out_of_queries_fails_as_such_and_keeps_the_cached_path() {
    const PORT: u16 = 5455;
    let root = serve(214, PORT, |req| {
        glueless(req, "zone.test", &["ns.deep.b.test"])
    });
    let b = serve(215, PORT, |req| {
        referral(req, "deep.b.test", "ns.deep.b.test", loopback(216))
    });
    let cached = Name::from_str("b.test").unwrap();
    for (live, when) in [(1, "찾기 전"), (2, "찾는 동안")] {
        let recursor = recursor(vec![root], PORT);
        recursor.deleg_store(&cached, &[b], 3600);
        let poller = Poller::new().unwrap();
        let mut reactor = Reactor::new(&poller);
        let name = Name::from_str("www.zone.test").unwrap();
        submit(&mut reactor, &recursor, &name);
        run_until_live(&mut reactor, &recursor, live);
        let budget = &reactor.slots[0].as_ref().unwrap().session.budget;
        while budget.take_query() {}
        let ended = reactor.run(&recursor);
        assert!(
            matches!(
                ended.as_slice(),
                [Completion::Fail(1, RecurseError::TooManyQueries)]
            ),
            "주소를 {when} 질의를 다 쓴 해석이 다른 이유로 끝났습니다"
        );
        assert!(
            recursor.deleg_cached(&cached).is_some(),
            "주소를 {when} 질의를 다 썼을 뿐인데 멀쩡한 위임을 버렸습니다"
        );
    }
}

#[test]
/// The step that met the referral left a timer, which comes up while the address is looked up.
fn a_resolution_waiting_on_a_lookup_asks_nothing() {
    const PORT: u16 = 5456;
    let asks = Arc::new(AtomicUsize::new(0));
    let roots = [217, 218].map(|last| {
        let asks = asks.clone();
        serve(last, PORT, move |req| match asked(req).as_str() {
            name if name.ends_with("zone.test") => {
                asks.fetch_add(1, Ordering::SeqCst);
                glueless(req, "zone.test", &["ns.b.test"])
            }
            "ns.b.test" => a_answer(req, loopback(219)),
            _ => nodata(req),
        })
    });
    serve(219, PORT, |req| a_answer(req, TARGET));
    let recursor = recursor(roots.into(), PORT);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let name = Name::from_str("www.zone.test").unwrap();
    submit(&mut reactor, &recursor, &name);
    run_until_live(&mut reactor, &recursor, 2);
    let later = Instant::now() + 2 * UNKNOWN_SERVER_PATIENCE;
    reactor.advance(&recursor, &[], later, &mut Vec::new());
    let ended = reactor.run(&recursor);
    assert!(matches!(ended.as_slice(), [Completion::Answer(1, msg)] if answers_target(msg)));
    assert_eq!(
        asks.load(Ordering::SeqCst),
        1,
        "네임서버의 주소를 기다리는 해석이 루트에 다시 물었습니다"
    );
}

#[test]
/// The query's time ran out before the server had its patience, so its silence tells nothing. A
/// server given all of the query's time and silent throughout is at fault.
fn a_lane_blames_a_silent_server_only_past_its_patience() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = silent.local_addr().unwrap();
    let poller = Poller::new().unwrap();
    let place = Place {
        poller: &poller,
        slot: 0,
    };
    for (given, blamed) in [
        (Duration::from_millis(50), false),
        (Duration::from_secs(4), true),
    ] {
        let recursor = recursor(vec![server], server.port());
        for _ in 0..3 {
            let now = Instant::now();
            let end = now + given;
            let mut session = Session::start(
                &recursor,
                Name::from_str("example").unwrap(),
                RecordType::A,
                Start::Closest { validated: true },
                QueryBudget::new(&Budgets::default(), end),
                place,
                now,
            )
            .unwrap();
            assert!(matches!(
                session.on_timers(&recursor, place, end),
                Some(SessionEnd::Failed(RecurseError::NoResponse))
            ));
        }
        assert_eq!(
            recursor.order_by_infra(&[server], &Name::root()).is_empty(),
            blamed,
            "서버에 준 시간 {given:?}"
        );
    }
}

#[test]
fn a_referral_read_past_the_deadline_is_not_followed() {
    const PORT: u16 = 5454;
    let root = serve(212, PORT, |req| {
        referral(req, "zone.test", "ns.zone.test", loopback(213))
    });
    let child = onetdns_core::udp::bind(SocketAddr::new(loopback(213).into(), PORT)).unwrap();
    child.set_nonblocking(true).unwrap();
    let recursor = recursor(vec![root], PORT);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    submit(
        &mut reactor,
        &recursor,
        &Name::from_str("www.zone.test").unwrap(),
    );
    let mut ready = Vec::new();
    poller
        .wait(&mut ready, Some(Duration::from_secs(10)))
        .unwrap();
    assert!(!ready.is_empty(), "루트의 답이 오지 않았습니다");
    let mut out = Vec::new();
    let late = Instant::now() + recursor.timeout;
    reactor.advance(&recursor, &ready, late, &mut out);
    assert!(matches!(
        out.as_slice(),
        [Completion::Fail(1, RecurseError::NoResponse)]
    ));
    assert!(
        child.recv_from(&mut [0; 512]).is_err(),
        "질의의 시간이 다한 뒤에 다음 서버에 물었습니다"
    );
}
