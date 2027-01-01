use std::net::Ipv6Addr;
use std::sync::Mutex;

use onetdns_core::poll::{AsSocket, Interest, PollSet};

use super::*;
use crate::exchange::UNKNOWN_SERVER_PATIENCE;
use crate::testing::{asking_order, referral, spawn_tcp_server};
use crate::Network;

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

/// Three failures in a row take a server out of rotation for its zone.
fn take_down(recursor: &Recursor, server: SocketAddr, zone: &Name) {
    for _ in 0..3 {
        recursor.infra_fail(server.ip(), zone, Instant::now());
    }
}

fn answering(rcode: ResponseCode) -> impl Fn(&Message) -> Message {
    move |req| {
        let mut m = base(req);
        m.header.rcode = rcode.0;
        m
    }
}

fn silent_servers() -> ([UdpSocket; 2], Recursor) {
    let servers = [(); 2].map(|()| {
        let server = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        server.set_read_timeout(Some(AMPLE)).unwrap();
        server
    });
    let roots = servers.iter().map(|server| server.local_addr().unwrap());
    let recursor = recursor(roots.collect(), AMPLE);
    (servers, recursor)
}

fn session(recursor: &Recursor, deadline: Instant) -> Session {
    let budget = QueryBudget::new(&Budgets::default(), deadline);
    let qname = name("example");
    Session::new(recursor, qname, RecordType::A, false, None, budget)
}

fn place<'p, 'a>(udp: &'p mut UdpSockets<'a>) -> Place<'p, 'a> {
    Place {
        udp,
        tag: 0,
        crowded: false,
    }
}

fn finds_target(recursor: &Recursor, qname: &str) -> bool {
    recursor
        .resolve(&name(qname), RecordType::A)
        .is_ok_and(|msg| answers_target(&msg))
}

fn finds_target_at_once(recursor: &Recursor, qname: &str) -> bool {
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, recursor, qname);
    let now = Instant::now();
    answers_at(&mut reactor, recursor, now, AMPLE)
        && matches!(&reactor.done[0].result, Ok(found) if answers_target(&found.message))
}

#[test]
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
                m.answers[0].name = name("attacker.invalid");
                m
            }),
        ),
    ] {
        let recursor = recursor(vec![bad, good], AMPLE);
        assert!(
            finds_target_at_once(&recursor, "example"),
            "{reply}: 답한 서버를 기다렸습니다"
        );
        let unknown = SocketAddr::new(loopback(250).into(), PORT);
        assert_eq!(
            asking_order(&recursor, &[bad, unknown], &Name::root()),
            [unknown, bad],
            "{reply}: 쓸모없는 답을 한 서버를 뒤로 미루지 않았습니다"
        );
        for _ in 0..2 {
            recursor.infra_fail(bad.ip(), &Name::root(), Instant::now());
        }
        assert_eq!(
            asking_order(&recursor, &[bad], &Name::root()),
            [bad],
            "{reply}: 답한 서버를 답하지 않은 서버로 기록했습니다"
        );
    }
}

#[test]
fn a_family_found_intercepted_is_asked_over_tcp_from_then_on() {
    const PORT: u16 = 5422;
    let network = Arc::new(Network::default());
    let found = network.clone();
    let refuse = answering(ResponseCode::Refused);
    let first = serve(88, PORT, move |req| {
        found.family(false).use_tcp();
        refuse(req)
    });
    let second = serve(89, PORT, |req| a_answer(req, Ipv4Addr::new(10, 9, 9, 88)));
    spawn_tcp_server(second, |req| a_answer(req, TARGET));
    let recursor = recursor(vec![first, second], AMPLE).with_network(network);
    assert!(
        finds_target_at_once(&recursor, "host"),
        "판정이 켜진 뒤에도 UDP로 물어 가로챈 답을 받았습니다"
    );
}

fn preferred_ip6_server_and_ip4_server() -> ([UdpSocket; 2], Recursor) {
    let servers = [
        IpAddr::from(Ipv6Addr::LOCALHOST),
        Ipv4Addr::LOCALHOST.into(),
    ]
    .map(|ip| onetdns_core::udp::bind((ip, 0)).unwrap());
    let roots = servers.iter().map(|server| server.local_addr().unwrap());
    let recursor = recursor(roots.collect(), AMPLE).with_ip_family(true, true, Some(true));
    (servers, recursor)
}

fn next_query(servers: &[UdpSocket]) -> (usize, Message, SocketAddr) {
    let mut poll = PollSet::default();
    let sockets = servers.iter().map(|server| server as &dyn AsSocket);
    poll.wait(sockets.map(|socket| (socket, Interest::Read)), AMPLE)
        .unwrap();
    let to = (0..servers.len()).find(|&at| poll.ready(at));
    let to = to.expect("질의가 오지 않았습니다");
    let mut buf = [0; 512];
    let (n, from) = servers[to].recv_from(&mut buf).unwrap();
    (to, Message::parse(&buf[..n]).unwrap(), from)
}

#[test]
fn a_family_that_is_down_is_asked_last_and_tried_by_one_query() {
    let (servers, recursor) = preferred_ip6_server_and_ip4_server();
    let poller = Poller::new().unwrap();
    let mut udp = UdpSockets::new(&poller);
    let place = &mut place(&mut udp);
    let mut asked_first = |now| {
        let mut session = session(&recursor, now + AMPLE);
        assert!(session.ask(&recursor, place, now).is_none());
        session.close(place.udp);
        next_query(&servers).0
    };
    let take_down = |ip6, now| {
        for _ in 0..3 {
            recursor.network.family(ip6).unanswered(now);
        }
    };
    let now = Instant::now();
    assert_eq!(asked_first(now), 0);
    take_down(true, now);
    assert_eq!(asked_first(now), 1);
    let back_off_ends = now + Duration::from_secs(1);
    assert_eq!([(); 3].map(|()| asked_first(back_off_ends)), [0, 1, 1]);
    take_down(false, back_off_ends);
    assert_eq!(
        asked_first(back_off_ends),
        0,
        "두 계열이 모두 답하지 않을 때 가장 나은 서버에 묻지 않았습니다"
    );
}

fn answer_past_the_patience_of_the_first(
    server: &UdpSocket,
    reactor: &mut Reactor,
    recursor: &Recursor,
) {
    let late = Instant::now() + UNKNOWN_SERVER_PATIENCE;
    pass_to(reactor, recursor, late);
    let (_, query, from) = next_query(std::slice::from_ref(server));
    let answer = a_answer(&query, TARGET).try_encode().unwrap();
    server.send_to(&answer, from).unwrap();
    assert!(answers_at(reactor, recursor, late, AMPLE));
}

#[test]
fn a_family_goes_down_with_exchanges_that_a_later_one_beat() {
    for (winner, blamed) in [(1, true), (0, false)] {
        let network = Arc::new(Network::default());
        let loser = network.family(winner == 1);
        for _ in 0..3 {
            assert!(!loser.is_down());
            let (servers, recursor) = preferred_ip6_server_and_ip4_server();
            let recursor = recursor.with_network(network.clone());
            let poller = Poller::new().unwrap();
            let mut reactor = Reactor::new(&poller);
            start(&mut reactor, &recursor, "example");
            answer_past_the_patience_of_the_first(&servers[winner], &mut reactor, &recursor);
        }
        assert_eq!(
            loser.is_down(),
            blamed,
            "먼저 물은 서버가 {}",
            if blamed {
                "답하지 않았습니다"
            } else {
                "늦게 답했습니다"
            }
        );
    }
}

#[test]
fn a_server_that_took_the_connection_does_not_count_against_its_family() {
    let network = Arc::new(Network::default());
    let family = network.family(true);
    family.use_tcp();
    for _ in 0..3 {
        let silent = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let good = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let roots = vec![silent.local_addr().unwrap(), good.local_addr().unwrap()];
        let recursor = recursor(roots, AMPLE)
            .with_ip_family(true, true, Some(true))
            .with_network(network.clone());
        let poller = Poller::new().unwrap();
        let mut reactor = Reactor::new(&poller);
        start(&mut reactor, &recursor, "example");
        let asked = std::thread::spawn(move || {
            let (mut stream, _) = silent.accept().unwrap();
            std::io::Read::read_exact(&mut stream, &mut [0; 2]).unwrap();
            stream
        });
        let mut ready = Vec::new();
        wait_until("TCP 로 묻지 않았습니다", || {
            poller.wait(&mut ready, Some(Duration::ZERO)).unwrap();
            reactor.advance(&recursor, &ready, Instant::now());
            asked.is_finished()
        });
        let _open = asked.join().unwrap();
        answer_past_the_patience_of_the_first(&good, &mut reactor, &recursor);
    }
    assert!(!family.is_down());
}

#[test]
fn three_silent_servers_of_one_family_have_the_other_asked() {
    let silent = [(); 5].map(|()| onetdns_core::udp::bind((Ipv6Addr::LOCALHOST, 0)).unwrap());
    let other = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let roots = silent.iter().chain([&other]);
    let roots: Vec<_> = roots.map(|server| server.local_addr().unwrap()).collect();
    let per_server = AMPLE / 4;
    let recursor = recursor(roots, AMPLE).with_ip_family(true, true, Some(true));
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "example");
    pass_to(&mut reactor, &recursor, Instant::now() + 2 * per_server);
    next_query(&[other]);
    let [asked @ .., last] = &silent;
    for server in asked {
        next_query(std::slice::from_ref(server));
    }
    last.set_nonblocking(true).unwrap();
    assert!(
        last.recv_from(&mut [0; 512]).is_err(),
        "답하지 않는 계열의 서버에 계속 물었습니다"
    );
}

#[test]
fn any_reply_shows_that_its_family_answers() {
    const PORT: u16 = 5499;
    let cut = |req: &Message| {
        let mut m = base(req);
        m.header.truncated = true;
        m
    };
    let cut = serve(251, PORT, cut);
    let closing = TcpListener::bind(cut).unwrap();
    std::thread::spawn(move || closing.incoming().for_each(drop));
    let refusing = serve(252, PORT, answering(ResponseCode::Refused));
    let good = serve(253, PORT, |req| a_answer(req, TARGET));
    for server in [cut, refusing, good] {
        let recursor = recursor(vec![server], AMPLE);
        let family = recursor.network.family(false);
        for asked in 0..2 {
            for _ in 0..2 {
                family.unanswered(Instant::now());
            }
            let _ = recursor.resolve(&name(&format!("host{asked}")), RecordType::A);
        }
        assert!(!family.is_down(), "{server} 의 답을 세지 않았습니다");
    }
}

#[test]
fn a_server_that_refuses_minimized_names_is_asked_for_the_whole_one() {
    const PORT: u16 = 5447;
    let root = serve(194, PORT, |req| {
        let name = req.asked().name.to_ascii_lower();
        match name.rsplit('.').next().unwrap() {
            _ if req.asked().qtype == RecordType::A => a_answer(req, TARGET),
            "refused" => answering(ResponseCode::Refused)(req),
            "missing" => answering(ResponseCode::NXDomain)(req),
            "upward" => referral(req, ".", "ns.test", loopback(193)),
            _ => base(req),
        }
    });
    serve(193, PORT, |req| a_answer(req, loopback(1)));
    for name in ["www.refused", "www.missing", "www.upward", "www.empty"] {
        assert!(finds_target(&recursor(vec![root], AMPLE), name), "{name}");
    }
}

#[test]
fn a_walk_that_fails_from_a_cached_delegation_starts_over_at_the_root() {
    const PORT: u16 = 5448;
    let zone = name("moved.test");
    let root = serve(195, PORT, |req| {
        referral(req, "moved.test", "ns.moved.test", loopback(197))
    });
    let old = serve(196, PORT, answering(ResponseCode::Refused));
    serve(197, PORT, |req| a_answer(req, TARGET));
    for down in [false, true] {
        let recursor = recursor(vec![root], AMPLE);
        recursor.deleg_store(&zone, &[old], 3600);
        if down {
            take_down(&recursor, old, &zone);
        }
        assert!(
            finds_target(&recursor, "www.moved.test"),
            "옛 서버가 내려간 것으로 기록됨: {down}"
        );
    }
}

struct Above {
    asks: [usize; 2],
    found: bool,
    recursor: Recursor,
}

fn ask_above(port: u16, known: &[(&str, u8)]) -> Above {
    let asks = [195, 194].map(|last| {
        let count = Arc::new(AtomicUsize::new(0));
        let asks = count.clone();
        serve(last, port, move |req| {
            asks.fetch_add(1, Ordering::SeqCst);
            referral(req, "moved.test", "ns.moved.test", loopback(197))
        });
        count
    });
    let at = |last| SocketAddr::new(loopback(last).into(), port);
    let recursor = recursor(vec![at(195)], AMPLE);
    recursor.deleg_store(&name("test"), &[at(194)], 3600);
    for &(zone, last) in known {
        recursor.deleg_store(&name(zone), &[at(last)], 3600);
    }
    Above {
        found: finds_target(&recursor, "www.moved.test"),
        asks: asks.map(|count| count.load(Ordering::SeqCst)),
        recursor,
    }
}

#[test]
fn a_walk_that_fails_where_it_starts_goes_back_to_the_zone_known_above() {
    const PORT: u16 = 5484;
    serve(196, PORT, answering(ResponseCode::Refused));
    serve(197, PORT, |req| a_answer(req, TARGET));
    let above = ask_above(PORT, &[("moved.test", 196)]);
    assert!(above.found);
    assert_eq!(above.asks, [0, 1]);
    assert!(above.recursor.deleg_cached(&name("test")).is_some());
}

#[test]
fn a_walk_tries_every_zone_known_above_in_turn() {
    const PORT: u16 = 5488;
    let above = |last| {
        let server = SocketAddr::new(loopback(last).into(), PORT);
        serve(last, PORT, answering(ResponseCode::Refused));
        [server]
    };
    let (test, moved) = (above(194), above(196));
    serve(195, PORT, |req| {
        referral(req, "moved.test", "ns.moved.test", loopback(197))
    });
    serve(197, PORT, |req| a_answer(req, TARGET));
    let recursor = recursor(vec![SocketAddr::new(loopback(195).into(), PORT)], AMPLE);
    recursor.deleg_store(&name("test"), &test, 3600);
    recursor.deleg_store(&name("moved.test"), &moved, 3600);
    assert!(finds_target(&recursor, "www.moved.test"));
}

#[test]
fn a_zone_that_fails_leaves_the_delegation_that_led_to_it() {
    const PORT: u16 = 5485;
    serve(197, PORT, answering(ResponseCode::Refused));
    let above = ask_above(PORT, &[]);
    assert!(!above.found);
    assert_eq!(above.asks, [0, 1], "멀쩡한 위임을 버리고 다시 물었습니다");
    assert!(above.recursor.deleg_cached(&name("test")).is_some());
}

#[test]
fn a_walk_that_starts_over_leaves_from_another_port() {
    let limit = Some(Duration::from_secs(10));
    let asked_from_one_port = || {
        let [old, root] = [(); 2].map(|()| {
            let server = onetdns_core::udp::bind((loopback(1), 0)).unwrap();
            server.set_read_timeout(limit).unwrap();
            server
        });
        let recursor = recursor(vec![root.local_addr().unwrap()], AMPLE);
        let zone = name("moved.test");
        recursor.deleg_store(&zone, &[old.local_addr().unwrap()], 3600);
        let poller = Poller::new().unwrap();
        let mut reactor = Reactor::new(&poller);
        start(&mut reactor, &recursor, "www.moved.test");

        let mut buf = [0; 1500];
        let (n, first) = old.recv_from(&mut buf).unwrap();
        let refusal = answering(ResponseCode::Refused)(&Message::parse(&buf[..n]).unwrap());
        old.send_to(&refusal.try_encode().unwrap(), first).unwrap();
        let mut ready = Vec::new();
        poller.wait(&mut ready, limit).unwrap();
        reactor.advance(&recursor, &ready, Instant::now());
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
fn the_names_left_are_looked_up_when_the_servers_known_cannot_answer() {
    const PORT: u16 = 5449;
    let root = serve(198, PORT, |req| match asked(req).as_str() {
        "ns1.a.test" => a_answer(req, loopback(199)),
        "ns2.b.test" => a_answer(req, loopback(200)),
        qname if qname.ends_with("lame.test") => {
            glueless(req, "lame.test", &["ns1.a.test", "ns2.b.test"])
        }
        _ => nodata(req),
    });
    serve(199, PORT, answering(ResponseCode::Refused));
    serve(200, PORT, |req| a_answer(req, TARGET));
    assert!(finds_target(&recursor(vec![root], AMPLE), "host.lame.test"));
}

#[test]
fn a_server_that_failed_is_not_asked_again_beside_those_found_since() {
    const PORT: u16 = 5466;
    let root = serve(235, PORT, |req| match asked(req).as_str() {
        "ns.other.test" => a_answer(req, loopback(237)),
        qname if qname.ends_with("lame.test") => {
            let mut m = referral(req, "lame.test", "ns.lame.test", loopback(236));
            let other = glueless(req, "lame.test", &["ns.other.test"]);
            m.authorities.extend(other.authorities);
            m
        }
        _ => nodata(req),
    });
    let asks = [236, 237].map(|last| {
        let count = Arc::new(AtomicUsize::new(0));
        let asks = count.clone();
        let refuse = answering(ResponseCode::Refused);
        serve(last, PORT, move |req| {
            asks.fetch_add(1, Ordering::SeqCst);
            refuse(req)
        });
        count
    });
    let result = recursor(vec![root], AMPLE).resolve(&name("www.lame.test"), RecordType::A);
    assert_eq!(result.err(), Some(RecurseError::NoReachableNs));
    assert_eq!(asks.map(|count| count.load(Ordering::SeqCst)), [1, 1]);
}

#[test]
fn the_names_left_are_looked_up_when_nothing_can_be_sent() {
    const PORT: u16 = 5445;
    let root = serve(184, PORT, |req| match asked(req).as_str() {
        "ns.other.test" => a_answer(req, loopback(185)),
        qname if qname.ends_with("bcast.test") => {
            let mut m = referral(req, "bcast.test", "ns.bcast.test", Ipv4Addr::BROADCAST);
            let other = glueless(req, "bcast.test", &["ns.other.test"]);
            m.authorities.extend(other.authorities);
            m
        }
        _ => nodata(req),
    });
    serve(185, PORT, |req| a_answer(req, TARGET));
    let reachable = ["127.0.0.0/8", "255.255.255.255/32"].map(|net| net.parse().unwrap());
    let recursor = recursor(vec![root], AMPLE).with_server_acl(vec![], reachable.into());
    assert!(
        finds_target_at_once(&recursor, "www.bcast.test"),
        "보내지 못한 서버를 기다렸습니다"
    );
}

#[test]
fn a_name_server_lookup_that_cannot_start_moves_on_to_the_next_name() {
    const PORT: u16 = 5451;
    let root = SocketAddr::new(loopback(203).into(), PORT);
    let known = serve(204, PORT, |req| {
        glueless(req, "deep.known.test", &["ns1.a.test", "ns2.b.test"])
    });
    let b = serve(205, PORT, |req| a_answer(req, loopback(206)));
    serve(206, PORT, |req| a_answer(req, TARGET));
    let recursor = recursor(vec![root], AMPLE);
    for (zone, server) in [("known.test", known), ("b.test", b)] {
        recursor.deleg_store(&name(zone), &[server], 3600);
    }
    take_down(&recursor, root, &Name::root());
    assert!(finds_target_at_once(&recursor, "www.deep.known.test"));
}

#[test]
fn only_the_addresses_of_the_name_server_itself_are_asked() {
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
            let other = name("other.test");
            m.answers
                .push(Record::new(other, 300, RData::A(loopback(208))));
            m
        }
        "real.test" => a_answer(req, loopback(209)),
        "ns.alias.test" => {
            let mut m = nodata(req);
            m.answers.push(alias("ns.alias.test", "real.test"));
            m
        }
        qname if qname.ends_with("zone.test") => glueless(req, "zone.test", &["ns.own.test"]),
        qname if qname.ends_with("aliased.test") => {
            glueless(req, "aliased.test", &["ns.alias.test"])
        }
        _ => nodata(req),
    });
    let recursor = recursor(vec![root], AMPLE);
    for qname in ["www.zone.test", "www.aliased.test"] {
        assert!(finds_target(&recursor, qname), "{qname}");
    }
    assert_eq!(
        strangers.load(Ordering::SeqCst),
        0,
        "네임서버 이름의 것이 아닌 주소에 물었습니다"
    );
}

#[test]
fn a_name_server_behind_endless_aliases_is_passed_over() {
    const PORT: u16 = 5465;
    let count = Arc::new(AtomicUsize::new(0));
    let asks = count.clone();
    let root = serve(233, PORT, move |req| match asked(req).as_str() {
        "ns.other.test" => a_answer(req, loopback(234)),
        qname if qname.ends_with(".endless.test") => {
            let link = asks.fetch_add(1, Ordering::SeqCst);
            let mut m = nodata(req);
            m.answers
                .push(alias(qname, &format!("link{link}.endless.test")));
            m
        }
        qname if qname.ends_with("zone.test") => {
            glueless(req, "zone.test", &["ns.endless.test", "ns.other.test"])
        }
        _ => nodata(req),
    });
    serve(234, PORT, |req| a_answer(req, TARGET));
    let recursor = recursor(vec![root], AMPLE);
    assert!(finds_target(&recursor, "www.zone.test"));
    assert_eq!(count.load(Ordering::SeqCst), 1 + MAX_ALIASES);
}

#[test]
fn a_name_server_lookup_starts_at_a_cached_delegation_whose_keys_are_unknown() {
    const PORT: u16 = 5453;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let root = serve(210, PORT, move |req| {
        let qname = asked(req);
        log.lock().unwrap().push(qname.clone());
        if qname.ends_with("zone.test") {
            return glueless(req, "zone.test", &["ns.b.test"]);
        }
        nodata(req)
    });
    let b = serve(211, PORT, |req| a_answer(req, loopback(211)));
    let zones = SignedZones::new("127.0.0.1", SignAlgorithm::default(), &[], &[]);
    let recursor = recursor(vec![root], AMPLE).with_trust_anchors(vec![zones.anchor]);
    recursor.deleg_store(&name("b.test"), &[b], 3600);
    let _ = recursor.resolve(&name("www.zone.test"), RecordType::A);
    let seen = seen.lock().unwrap();
    assert!(seen.iter().any(|qname| qname.ends_with("zone.test")));
    assert!(
        !seen.iter().any(|qname| qname.ends_with("b.test")),
        "위임이 캐시된 네임서버 이름을 루트부터 물었습니다: {seen:?}"
    );
}

#[test]
fn datagrams_that_do_not_answer_the_query_are_dropped() {
    let forgeries: [fn(&mut Message); 4] = [
        |m| m.header.id ^= 1,
        |m| m.header.response = false,
        |m| m.header.opcode = 4,
        |m| m.question.as_mut().unwrap().name = name("other"),
    ];
    let [server, stranger] =
        [(); 2].map(|()| onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let root = server.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0; 1500];
        while let Ok((n, from)) = server.recv_from(&mut buf) {
            let req = Message::parse(&buf[..n]).unwrap();
            let forged = a_answer(&req, Ipv4Addr::new(192, 0, 2, 66));
            let send = |socket: &std::net::UdpSocket, reply: &Message| {
                socket.send_to(&reply.try_encode().unwrap(), from).unwrap();
            };
            send(&stranger, &forged);
            for forge in forgeries {
                let mut reply = forged.clone();
                forge(&mut reply);
                send(&server, &reply);
            }
            send(&server, &a_answer(&req, TARGET));
        }
    });
    assert!(finds_target(&recursor(vec![root], AMPLE), "example"));
}

#[test]
fn a_resolution_out_of_queries_fails_as_such_and_keeps_the_cached_path() {
    const PORT: u16 = 5455;
    let root = serve(214, PORT, |req| {
        glueless(req, "zone.test", &["ns.deep.b.test"])
    });
    let b = serve(215, PORT, |req| {
        referral(req, "deep.b.test", "ns.deep.b.test", loopback(216))
    });
    let cached = name("b.test");
    for (slots, when) in [(1, "찾기 전"), (2, "찾는 동안")] {
        let recursor = recursor(vec![root], AMPLE);
        recursor.deleg_store(&cached, &[b], 3600);
        let poller = Poller::new().unwrap();
        let mut reactor = Reactor::new(&poller);
        start(&mut reactor, &recursor, "www.zone.test");
        drive_until(&mut reactor, &recursor, |reactor| live(reactor) == slots);
        let budget = &reactor.slots[0].as_ref().unwrap().session.budget;
        while budget.take_query() {}
        let ended = drive(&mut reactor, &recursor);
        assert!(
            matches!(
                ended.as_slice(),
                [Completion {
                    result: Err(RecurseError::TooManyQueries),
                    ..
                }]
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
fn a_resolution_waiting_on_a_lookup_asks_nothing() {
    const PORT: u16 = 5456;
    let asks = Arc::new(AtomicUsize::new(0));
    let roots = [217, 218].map(|last| {
        let asks = asks.clone();
        serve(last, PORT, move |req| match asked(req).as_str() {
            qname if qname.ends_with("zone.test") => {
                asks.fetch_add(1, Ordering::SeqCst);
                glueless(req, "zone.test", &["ns.b.test"])
            }
            "ns.b.test" => a_answer(req, loopback(219)),
            _ => nodata(req),
        })
    });
    serve(219, PORT, |req| a_answer(req, TARGET));
    let recursor = recursor(roots.into(), AMPLE);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "www.zone.test");
    drive_until(&mut reactor, &recursor, |reactor| live(reactor) == 2);
    let later = Instant::now() + 2 * UNKNOWN_SERVER_PATIENCE;
    reactor.advance(&recursor, &[], later);
    let ended = drive(&mut reactor, &recursor);
    assert!(
        matches!(ended.as_slice(), [Completion { result: Ok(found), .. }] if answers_target(&found.message))
    );
    assert_eq!(
        asks.load(Ordering::SeqCst),
        1,
        "네임서버의 주소를 기다리는 해석이 루트에 다시 물었습니다"
    );
}

#[test]
fn a_silent_server_is_asked_again_as_it_was() {
    let server = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server.set_read_timeout(Some(AMPLE)).unwrap();
    let root = server.local_addr().unwrap();
    let mut buf = [0; 512];
    let mut asked = || {
        let (n, from) = server.recv_from(&mut buf).unwrap();
        (buf[..n].to_vec(), from)
    };
    let poller = Poller::new().unwrap();
    let mut udp = UdpSockets::new(&poller);
    let place = &mut place(&mut udp);
    for (rtt, first) in [(None, 1_000), (Some(50), 150)] {
        let recursor = recursor(vec![root], AMPLE);
        if let Some(rtt) = rtt {
            recursor.record_rtt(root.ip(), Duration::from_millis(rtt));
        }
        let mut at = Instant::now();
        let mut session = session(&recursor, at + AMPLE);
        assert!(session.ask(&recursor, place, at).is_none());
        let query = asked();
        for doublings in 0..3 {
            at += Duration::from_millis(first << doublings);
            assert_eq!(session.next_wake(), Some(at));
            assert!(session.on_timers(&recursor, place, at).is_none());
            assert_eq!(
                asked(),
                query,
                "잰 왕복 시간 {rtt:?} ms: 처음과 다른 질의나 포트로 다시 물었습니다"
            );
        }
        session.close(place.udp);
    }
}

#[test]
fn a_server_asked_again_before_it_answered_is_given_longer() {
    let server = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server.set_read_timeout(Some(AMPLE)).unwrap();
    let root = server.local_addr().unwrap();
    let recursor = recursor(vec![root], AMPLE);
    recursor.record_rtt(root.ip(), Duration::from_millis(50));
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "example");
    let mut buf = [0; 512];
    let (n, from) = server.recv_from(&mut buf).unwrap();
    let again = reactor.next_wake().unwrap();
    reactor.advance(&recursor, &[], again);
    server.recv_from(&mut [0; 512]).unwrap();

    let answer = a_answer(&Message::parse(&buf[..n]).unwrap(), TARGET);
    server.send_to(&answer.try_encode().unwrap(), from).unwrap();
    let mut ready = Vec::new();
    poller.wait(&mut ready, Some(AMPLE)).unwrap();
    reactor.advance(&recursor, &ready, again + Duration::from_millis(50));
    assert!(reactor.done[0].result.is_ok());
    assert_eq!(recursor.srtt(root.ip()), Some((7 * 50 + 200) / 8));
}

#[test]
fn a_silent_server_is_blamed_only_past_its_patience() {
    let silent = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let server = silent.local_addr().unwrap();
    let poller = Poller::new().unwrap();
    let mut udp = UdpSockets::new(&poller);
    let place = &mut place(&mut udp);
    for (given, blamed) in [(Duration::from_millis(50), false), (AMPLE, true)] {
        let recursor = recursor(vec![server], AMPLE);
        for _ in 0..3 {
            let now = Instant::now();
            let end = now + given;
            let mut session = session(&recursor, end);
            assert!(session.ask(&recursor, place, now).is_none());
            assert!(matches!(
                session.on_timers(&recursor, place, end),
                Some(SessionEnd::Failed(RecurseError::NoResponse))
            ));
        }
        assert_eq!(
            asking_order(&recursor, &[server], &Name::root()).is_empty(),
            blamed,
            "서버에 준 시간 {given:?}"
        );
    }
}

#[test]
fn the_next_server_is_asked_once_a_measured_one_is_late() {
    let ([_first, next], recursor) = silent_servers();
    recursor.record_rtt(Ipv4Addr::LOCALHOST.into(), Duration::from_millis(40));
    let poller = Poller::new().unwrap();
    let mut udp = UdpSockets::new(&poller);
    let place = &mut place(&mut udp);
    let now = Instant::now();
    let mut session = session(&recursor, now + AMPLE);
    assert!(session.ask(&recursor, place, now).is_none());
    let late = now + Duration::from_millis(3 * 40);
    assert_eq!(session.next_wake(), Some(late));
    assert!(session.on_timers(&recursor, place, late).is_none());
    next.recv_from(&mut [0; 512])
        .expect("첫 서버가 평소보다 늦은데도 다음 서버에 묻지 않았습니다");
}

#[test]
fn the_next_server_is_asked_once_a_measured_one_is_late_over_tcp() {
    let (_listener, first, addr) = onetdns_core::test_sockets::tcp_udp_pair();
    first.set_read_timeout(Some(AMPLE)).unwrap();
    let next = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    next.set_nonblocking(true).unwrap();
    let recursor = recursor(vec![addr, next.local_addr().unwrap()], AMPLE);
    recursor.record_rtt(addr.ip(), Duration::from_millis(40));
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "example");

    let mut buf = [0; 512];
    let (n, from) = first.recv_from(&mut buf).unwrap();
    let mut cut = base(&Message::parse(&buf[..n]).unwrap());
    cut.header.truncated = true;
    first.send_to(&cut.try_encode().unwrap(), from).unwrap();
    let mut ready = Vec::new();
    poller.wait(&mut ready, Some(AMPLE)).unwrap();
    let now = Instant::now();
    reactor.advance(&recursor, &ready, now);
    let measured = Duration::from_millis(recursor.srtt(addr.ip()).unwrap().into());
    assert!(next.recv_from(&mut buf).is_err());
    reactor.advance(&recursor, &[], now + measured * 3);
    next.set_nonblocking(false).unwrap();
    next.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    next.recv_from(&mut buf)
        .expect("첫 서버가 TCP 로 평소보다 늦은데도 다음 서버에 묻지 않았습니다");
}

#[test]
fn the_next_server_is_not_asked_past_the_deadline() {
    let ([first, next], recursor) = silent_servers();
    let poller = Poller::new().unwrap();
    let mut udp = UdpSockets::new(&poller);
    let place = &mut place(&mut udp);
    let now = Instant::now();
    let end = now + AMPLE;
    let mut session = session(&recursor, end);
    assert!(session.ask(&recursor, place, now).is_none());
    assert!(matches!(
        session.on_timers(&recursor, place, end),
        Some(SessionEnd::Failed(RecurseError::NoResponse))
    ));
    first.recv_from(&mut [0; 512]).unwrap();
    next.set_nonblocking(true).unwrap();
    assert!(next.recv_from(&mut [0; 512]).is_err());
}

#[test]
fn a_query_out_of_time_does_not_take_the_probe_of_a_server() {
    let root = SocketAddr::new(loopback(250).into(), 53);
    let recursor = recursor(vec![root], AMPLE);
    take_down(&recursor, root, &Name::root());
    let backed_off = Instant::now() + Duration::from_secs(600);
    let poller = Poller::new().unwrap();
    let mut udp = UdpSockets::new(&poller);
    let place = &mut place(&mut udp);
    assert!(matches!(
        session(&recursor, backed_off).ask(&recursor, place, backed_off),
        Some(SessionEnd::Failed(RecurseError::NoResponse))
    ));
    let health = recursor.health(root.ip(), &Name::root(), backed_off);
    assert!(health.is_some());
}

#[test]
fn a_referral_read_past_the_deadline_is_not_followed() {
    const PORT: u16 = 5454;
    let root = serve(212, PORT, |req| {
        referral(req, "zone.test", "ns.zone.test", loopback(213))
    });
    let child = onetdns_core::udp::bind((loopback(213), PORT)).unwrap();
    child.set_nonblocking(true).unwrap();
    let recursor = recursor(vec![root], AMPLE);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "www.zone.test");
    let mut ready = Vec::new();
    poller
        .wait(&mut ready, Some(Duration::from_secs(10)))
        .unwrap();
    assert!(!ready.is_empty(), "루트의 답이 오지 않았습니다");
    reactor.advance(&recursor, &ready, Instant::now() + AMPLE);
    assert!(matches!(
        reactor.done.as_slice(),
        [Completion {
            result: Err(RecurseError::NoResponse),
            ..
        }]
    ));
    assert!(
        child.recv_from(&mut [0; 512]).is_err(),
        "질의의 시간이 다한 뒤에 다음 서버에 물었습니다"
    );
}
