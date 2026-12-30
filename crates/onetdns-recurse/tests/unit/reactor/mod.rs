use super::*;

use std::cell::Cell;
use std::collections::HashSet;
use std::net::UdpSocket;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;

use onetdns_dnssec::sign::SignAlgorithm;
use onetdns_proto::{RData, ResponseCode};

use crate::testing::{a_answer, base, referral, spawn_authority, spawn_server, SignedZones, AMPLE};

mod failover;

const TARGET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 9);

fn name(text: &str) -> Name {
    Name::from_str(text).unwrap()
}

fn answers_target(msg: &Message) -> bool {
    msg.answers
        .iter()
        .any(|record| matches!(record.rdata, RData::A(ip) if ip == TARGET))
}

fn alias(owner: &str, target: &str) -> Record {
    Record::new(name(owner), 300, RData::Cname(name(target)))
}

fn nodata(req: &Message) -> Message {
    let mut m = base(req);
    m.header.authoritative = true;
    m
}

/// A referral to `zone` naming its servers without an address.
fn glueless(req: &Message, zone: &str, servers: &[impl AsRef<str>]) -> Message {
    let mut m = base(req);
    m.authorities.extend(
        servers
            .iter()
            .map(|server| Record::new(name(zone), 3600, RData::Ns(name(server.as_ref())))),
    );
    m
}

fn asked(req: &Message) -> String {
    req.questions[0].name.to_ascii_lower()
}

fn recursor(roots: Vec<SocketAddr>, timeout: Duration) -> Recursor {
    let port = roots[0].port();
    Recursor::new(roots, timeout)
        .with_port(port)
        .with_test_loopback()
}

thread_local! {
    static SOCKETS: Cell<usize> = const { Cell::new(0) };
}

impl Reactor<'_> {
    fn set_sockets(&mut self, sockets: usize) {
        SOCKETS.set(sockets);
        self.left = || SOCKETS.get();
    }
}

fn submit(reactor: &mut Reactor, r: &Recursor, qname: &str, token: Token) -> SubmitOutcome {
    let validate = r.validates(false);
    let now = Instant::now();
    reactor.submit(r, name(qname), RecordType::A, validate, token, now)
}

fn start(reactor: &mut Reactor, r: &Recursor, qname: &str) {
    assert!(matches!(
        submit(reactor, r, qname, 1),
        SubmitOutcome::Accepted
    ));
}

/// Runs `reactor` until `over` says so, and returns the queries that ended.
fn drive_until(
    reactor: &mut Reactor,
    r: &Recursor,
    over: impl Fn(&Reactor) -> bool,
) -> Vec<Completion> {
    let give_up = Instant::now() + Duration::from_secs(10);
    let mut ready = Vec::new();
    loop {
        let now = Instant::now();
        reactor.advance(r, &ready, now);
        let slots = reactor.slots.iter().flatten();
        let held: usize = slots.map(|slot| slot.session.sockets()).sum();
        assert!(
            held <= (reactor.left)().max(1),
            "몫보다 많은 소켓 {held}개를 열었습니다"
        );
        if over(reactor) {
            return std::mem::take(&mut reactor.done);
        }
        assert!(now < give_up, "해석이 10초 안에 끝나지 않았습니다");
        let wake = reactor.next_wake().map_or(give_up, |at| at.min(give_up));
        let left = wake.saturating_duration_since(now);
        reactor.udp.poller.wait(&mut ready, Some(left)).unwrap();
    }
}

fn drive(reactor: &mut Reactor, r: &Recursor) -> Vec<Completion> {
    drive_until(reactor, r, |reactor| !reactor.done.is_empty())
}

fn live(reactor: &Reactor) -> usize {
    reactor.slots.len() - reactor.free.len()
}

fn assert_idle(reactor: &Reactor) {
    assert_eq!(live(reactor), 0, "끝난 해석의 슬롯이 남았습니다");
    assert!(reactor.inflight.is_empty() && reactor.key_fetches.is_empty());
    assert_eq!(reactor.extra, 0, "닫은 소켓을 아직 셉니다");
}

#[test]
/// The name is an alias, so the resolution ends at another name than the one it was asked for.
fn queries_for_one_question_share_a_resolution() {
    let root = spawn_server("127.0.0.1", 0, |req| match asked(req).as_str() {
        "alias" => {
            let mut m = nodata(req);
            m.answers.push(alias("alias", "target"));
            m
        }
        _ => a_answer(req, TARGET),
    });
    let recursor = recursor(vec![root], AMPLE);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "alias");
    for token in [2, 3] {
        assert!(matches!(
            submit(&mut reactor, &recursor, "ALIAS", token),
            SubmitOutcome::Merged
        ));
    }
    let done = drive(&mut reactor, &recursor);
    let [Completion {
        leader: 1,
        merged,
        result: Ok(found),
    }] = done.as_slice()
    else {
        panic!("같은 질문 셋을 해석 하나로 끝내지 않았습니다");
    };
    assert_eq!(merged, &[2, 3]);
    assert!(answers_target(&found.message));
    assert_idle(&reactor);
    assert!(
        matches!(
            submit(&mut reactor, &recursor, "alias", 4),
            SubmitOutcome::Accepted
        ),
        "끝난 해석에 합쳤습니다"
    );
}

#[test]
fn a_reply_sent_twice_ends_one_wait_after_its_query() {
    let limit = Some(Duration::from_secs(10));
    let root = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    root.set_read_timeout(limit).unwrap();
    let server = root.local_addr().unwrap();
    let recursor = recursor(vec![server], AMPLE);
    let poller = Poller::new().unwrap();
    for slot_reused in [false, true] {
        let mut reactor = Reactor::new(&poller);
        start(&mut reactor, &recursor, "example");
        let source = onetdns_forward::outgoing_bind(server);
        let spare = reactor.udp.open(source, 0).unwrap();

        let mut buf = [0; 1500];
        let (n, from) = root.recv_from(&mut buf).unwrap();
        let reply = a_answer(&Message::parse(&buf[..n]).unwrap(), TARGET);
        for _ in 0..2 {
            root.send_to(&reply.try_encode().unwrap(), from).unwrap();
        }
        assert_eq!(drive(&mut reactor, &recursor).len(), 1);
        reactor.udp.close(spare);
        if slot_reused {
            start(&mut reactor, &recursor, "another");
            root.recv_from(&mut buf).unwrap();
        }

        let mut ready = Vec::new();
        poller.wait(&mut ready, Some(Duration::ZERO)).unwrap();
        reactor.advance(&recursor, &ready, Instant::now());
        poller.wait(&mut ready, Some(Duration::ZERO)).unwrap();
        assert_eq!(ready, [], "끝난 해석의 소켓이 대기를 거듭 깨웁니다");
    }
}

#[test]
fn a_query_to_validate_does_not_join_one_that_is_not() {
    let root = spawn_server("127.0.0.1", 0, |req| a_answer(req, TARGET));
    let zones = SignedZones::new("127.0.0.1", SignAlgorithm::default(), &[], &[]);
    let recursor = recursor(vec![root], AMPLE).with_trust_anchors(vec![zones.anchor]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let mut submit = |validate| {
        let now = Instant::now();
        reactor.submit(&recursor, name("example"), RecordType::A, validate, 1, now)
    };
    assert!(matches!(submit(false), SubmitOutcome::Accepted));
    assert!(matches!(submit(true), SubmitOutcome::Accepted));
    assert!(matches!(submit(false), SubmitOutcome::Merged));
    assert!(matches!(submit(true), SubmitOutcome::Merged));
}

#[test]
fn as_many_resolutions_start_as_sockets_are_left_for_them() {
    let silent = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let recursor = recursor(vec![silent.local_addr().unwrap()], AMPLE);
    let poller = Poller::new().unwrap();
    // A share of none still resolves one query at a time.
    for (sockets, taken) in [(0, 1), (1, 1), (3, 3)] {
        let mut reactor = Reactor::new(&poller);
        reactor.set_sockets(sockets);
        let accepts = |reactor: &mut Reactor, token: Token| {
            let outcome = submit(reactor, &recursor, &format!("n{token}"), token);
            matches!(outcome, SubmitOutcome::Accepted)
        };
        let accepted = (0..).take_while(|&token| accepts(&mut reactor, token));
        assert_eq!(accepted.count(), taken, "소켓 몫 {sockets}");
        assert!(
            matches!(
                submit(&mut reactor, &recursor, "n0", 9),
                SubmitOutcome::Merged
            ),
            "소켓이 들지 않는 합치기까지 거절했습니다"
        );
        reactor.set_sockets(taken + 1);
        assert!(accepts(&mut reactor, 10), "늘어난 몫을 쓰지 않았습니다");
    }
}

#[test]
/// Over TCP each exchange takes a socket of its own; over UDP both leave from one. The first server
/// says nothing.
fn the_next_server_is_asked_beside_a_slow_one_only_with_a_socket_left() {
    const PORT: u16 = 5462;
    let slow = SocketAddr::from(([127, 0, 0, 229], PORT));
    let _silent = TcpListener::bind(slow).unwrap();
    let _silent = onetdns_core::udp::bind(slow).unwrap();
    let good = spawn_authority("127.0.0.230", PORT, |req| a_answer(req, TARGET));
    let servers = vec![slow, good];
    let timeout = Duration::from_secs(1);
    let per_server = timeout / servers.len() as u32;
    for (tcp, sockets, beside) in [(true, 1, false), (true, 2, true), (false, 1, true)] {
        let recursor =
            recursor(servers.clone(), timeout).with_authority_tcp(Arc::new(AtomicBool::new(tcp)));
        // Asked first, and not waited for long.
        recursor.record_rtt(slow.ip(), Duration::from_millis(1));
        let poller = Poller::new().unwrap();
        let mut reactor = Reactor::new(&poller);
        reactor.set_sockets(sockets);
        let started = Instant::now();
        start(&mut reactor, &recursor, "example");
        let done = drive(&mut reactor, &recursor);
        let took = started.elapsed();
        assert!(matches!(
            done.as_slice(),
            [Completion { result: Ok(found), .. }] if answers_target(&found.message)
        ));
        assert_eq!(
            took < per_server,
            beside,
            "TCP {tcp}, 소켓 몫 {sockets}: {took:?}"
        );
    }
}

#[test]
/// `drive_until` checks the sockets held after every step.
fn a_validated_answer_is_found_within_any_share_of_sockets() {
    const PORT: u16 = 5457;
    let zones = SignedZones::new(
        "127.0.0.221",
        SignAlgorithm::default(),
        &[
            alias("alias.test", "host.test"),
            Record::new(name("host.test"), 300, RData::A(TARGET)),
        ],
        &[],
    );
    let anchor = zones.anchor.clone();
    let zones = Arc::new(zones);
    let test = zones.clone();
    spawn_authority("127.0.0.221", PORT, move |req| test.test_answer(req));
    let root = spawn_authority("127.0.0.220", PORT, move |req| zones.root_answer(req));

    for share in 1..=4 {
        let recursor =
            recursor(vec![root], Duration::from_secs(5)).with_trust_anchors(vec![anchor.clone()]);
        let poller = Poller::new().unwrap();
        let mut reactor = Reactor::new(&poller);
        reactor.set_sockets(share);
        let mut left = vec!["alias.test", "host.test", "missing.test", "other.test"];
        let mut answered = 0;
        while answered < 4 {
            while reactor.has_capacity() {
                let Some(qname) = left.pop() else { break };
                start(&mut reactor, &recursor, qname);
            }
            for done in drive(&mut reactor, &recursor) {
                let found = done.result.expect("해석 성공").message;
                assert!(found.header.authentic_data, "소켓 몫 {share}: {found:?}");
                answered += 1;
            }
        }
        assert_idle(&reactor);
    }
}

#[test]
/// The name asked, the server its referral names, and the server of that one's zone.
fn nested_name_server_lookups_need_one_socket() {
    const PORT: u16 = 5450;
    let root = spawn_server("127.0.0.201", PORT, |req| match asked(req).as_str() {
        "ns.c.test" => a_answer(req, Ipv4Addr::new(127, 0, 0, 202)),
        qname if qname.ends_with("a.test") => glueless(req, "a.test", &["ns.b.test"]),
        qname if qname.ends_with("b.test") => glueless(req, "b.test", &["ns.c.test"]),
        _ => nodata(req),
    });
    spawn_server("127.0.0.202", PORT, |req| match asked(req).as_str() {
        "ns.b.test" => a_answer(req, Ipv4Addr::new(127, 0, 0, 202)),
        _ => a_answer(req, TARGET),
    });
    let recursor = recursor(vec![root], AMPLE);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    reactor.set_sockets(1);
    start(&mut reactor, &recursor, "www.a.test");
    let done = drive(&mut reactor, &recursor);
    let [Completion {
        result: Ok(found), ..
    }] = done.as_slice()
    else {
        panic!("소켓 하나로 답을 찾지 못했습니다");
    };
    assert!(answers_target(&found.message));
    assert_idle(&reactor);
}

#[test]
fn name_server_lookups_nest_no_deeper_than_the_limit() {
    const DEPTH: usize = 5;
    let serial = AtomicUsize::new(0);
    let root = spawn_server("127.0.0.1", 0, move |req| {
        let serial = serial.fetch_add(1, Ordering::SeqCst);
        glueless(req, "chain", &[format!("ns{serial}.chain")])
    });
    let recursor = recursor(vec![root], AMPLE)
        .with_ns_lookup_depth(DEPTH)
        .with_test_ipv6_route(false);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "victim.chain");
    let done = drive(&mut reactor, &recursor);
    assert!(matches!(
        done.as_slice(),
        [Completion {
            result: Err(RecurseError::NoReachableNs),
            ..
        }]
    ));
    // The table grows by a slot only when all are taken.
    assert_eq!(reactor.slots.len(), 1 + DEPTH);
}

#[test]
/// Every referral names eight servers in a new zone without glue, and finding any one's address
/// meets another such referral, so the lookups multiply as in NXNSAttack.
fn lookups_that_multiply_share_the_queries_of_one_resolution() {
    let count = Arc::new(AtomicUsize::new(0));
    let asks = count.clone();
    let root = spawn_server("127.0.0.1", 0, move |req| {
        let serial = asks.fetch_add(1, Ordering::SeqCst);
        let servers: Vec<_> = (0..8).map(|at| format!("ns{at}.tld{serial}")).collect();
        glueless(req, &asked(req), &servers)
    });
    let recursor = recursor(vec![root], Duration::from_secs(5));
    assert_eq!(
        recursor
            .resolve(&name("victim.attack"), RecordType::A)
            .err(),
        Some(RecurseError::TooManyQueries)
    );
    assert_eq!(count.load(Ordering::SeqCst), crate::MAX_TOTAL_QUERIES);
}

#[test]
/// A key fetch can outlive the query that started it, so a budget is reused only once the last
/// session holding it has ended.
fn a_query_budget_is_not_reused_while_a_session_holds_it() {
    let budgets = Budgets::default();
    let deadline = Instant::now();
    let root = QueryBudget::new(&budgets, deadline);
    let child = root.clone();
    drop(root);
    let next = QueryBudget::new(&budgets, deadline);
    while child.take_query() {}
    assert!(next.take_query(), "세션이 쥔 예산을 새 질의에 넘겼다");
    drop(child);
    let reused = QueryBudget::new(&budgets, deadline);
    assert!(
        reused.take_query(),
        "다시 쓰는 예산을 처음 값으로 되돌리지 않았다"
    );
}

#[test]
/// The servers found by nested lookups are silent, and each lookup would wait out a time of its
/// own.
fn nested_lookups_end_with_the_query() {
    const TIMEOUT: Duration = Duration::from_millis(900);
    let server = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let root = server.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0; 1500];
        let mut serial = 0;
        while let Ok((n, from)) = server.recv_from(&mut buf) {
            let req = Message::parse(&buf[..n]).unwrap();
            let next = match asked(&req) {
                qname if qname.ends_with("deep") => continue,
                qname if qname.ends_with("chain") => "deep",
                _ => "chain",
            };
            serial += 1;
            let servers: Vec<_> = (0..8)
                .map(|at| format!("ns{at}.z{serial}.{next}"))
                .collect();
            let reply = glueless(&req, &asked(&req), &servers);
            server.send_to(&reply.try_encode().unwrap(), from).unwrap();
        }
    });
    let recursor = recursor(vec![root], TIMEOUT);
    let started = Instant::now();
    let result = recursor.resolve(&name("victim.slow"), RecordType::A);
    assert!(result.is_err());
    let took = started.elapsed();
    assert!(
        took < TIMEOUT * 2,
        "주소 찾기에 질의의 시한을 넘겨 {took:?} 걸렸습니다"
    );
}

#[test]
/// Here only the last one has an address.
fn name_servers_are_looked_up_until_one_has_an_address() {
    let servers: Vec<_> = (0..13).map(|at| format!("ns{at}.other")).collect();
    let root = spawn_server("127.0.0.1", 0, move |req| {
        let qname = asked(req);
        if qname.ends_with("example") {
            return glueless(req, "example", &servers);
        }
        match req.questions[0].qtype {
            RecordType::A if servers.last() == Some(&qname) => {
                a_answer(req, Ipv4Addr::new(127, 0, 0, 2))
            }
            _ => nodata(req),
        }
    });
    spawn_server("127.0.0.2", root.port(), |req| a_answer(req, TARGET));
    let recursor = recursor(vec![root], AMPLE);
    let found = recursor.resolve(&name("www.example"), RecordType::A);
    assert!(found.is_ok_and(|msg| answers_target(&msg)));
}

#[test]
/// Each link takes three quarters of the time, so the second ends the query unless each got a time
/// of its own.
fn aliases_share_the_time_of_the_query() {
    const TIMEOUT: Duration = Duration::from_secs(10);
    let root = spawn_server("127.0.0.1", 0, |req| {
        let qname = asked(req);
        let mut m = nodata(req);
        m.answers.push(alias(&qname, &format!("{qname}-next")));
        m
    });
    let recursor = recursor(vec![root], TIMEOUT);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "victim");
    let started = Instant::now();
    let mut ready = Vec::new();
    for link in 1..=2 {
        assert!(reactor.done.is_empty(), "시한 전에 끝냈습니다");
        poller.wait(&mut ready, Some(TIMEOUT)).unwrap();
        reactor.advance(&recursor, &ready, started + TIMEOUT * 3 / 4 * link);
    }
    let [Completion { result, .. }] = reactor.done.as_slice() else {
        panic!("별칭마다 시한을 새로 셉니다");
    };
    assert_eq!(result.as_ref().err(), Some(&RecurseError::NoResponse));
}

#[test]
fn dname_links_count_against_a_limit_of_their_own() {
    const LINKS: u8 = 3;
    let root = spawn_server("127.0.0.1", 0, |req| {
        let qname = asked(req);
        let link = qname.strip_prefix("www.d").and_then(|at| at.parse().ok());
        match link {
            Some(link @ 0..LINKS) => {
                let mut m = nodata(req);
                let target = RData::Dname(name(&format!("d{}", link + 1)));
                m.answers
                    .push(Record::new(name(&format!("d{link}")), 60, target));
                m
            }
            Some(LINKS) => a_answer(req, TARGET),
            _ => nodata(req),
        }
    });
    for (limit, expected) in [
        (LINKS, None),
        (LINKS - 1, Some(RecurseError::TooManyDnames)),
    ] {
        let recursor = recursor(vec![root], AMPLE)
            .with_cname_limit(1)
            .with_dname_limit(limit);
        let found = recursor.resolve(&name("www.d0"), RecordType::A);
        assert_eq!(found.as_ref().err(), expected.as_ref(), "한도 {limit}");
        if let Ok(msg) = found {
            assert!(answers_target(&msg));
            let dnames = msg.answers.iter();
            let dnames = dnames.filter(|record| record.rtype == RecordType::DNAME);
            assert_eq!(dnames.count(), usize::from(LINKS));
        }
    }
}

fn waiting_for_keys(reactor: &Reactor) -> usize {
    let slots = reactor.slots.iter().flatten();
    slots
        .filter(|slot| matches!(slot.wait, Some(Wait::Keys(_))))
        .count()
}

/// Serves `respond`, None being silence, but hands over the queries for keys, to be answered from
/// the socket. One that is sent again is handed over once.
fn serve_holding_keys(
    server: SocketAddr,
    respond: impl Fn(&Message) -> Option<Message> + Send + 'static,
) -> (UdpSocket, Receiver<(Message, SocketAddr)>) {
    let server = onetdns_core::udp::bind(server).unwrap();
    let (held, keys_asked) = channel();
    let socket = server.try_clone().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0; 1500];
        let mut handed_over = HashSet::new();
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let req = Message::parse(&buf[..n]).unwrap();
            if req.questions[0].qtype == RecordType::DNSKEY {
                if handed_over.insert((req.header.id, from)) {
                    let _ = held.send((req, from));
                }
            } else if let Some(reply) = respond(&req) {
                let reply = reply.try_encode().unwrap();
                socket.send_to(&reply, from).unwrap();
            }
        }
    });
    (server, keys_asked)
}

#[test]
/// The host's trouble, not the zone's.
fn a_shortage_met_while_fetching_keys_is_what_the_query_ends_with() {
    let anchor = SignedZones::new("127.0.0.1", SignAlgorithm::default(), &[], &[]).anchor;
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (server, _keys_asked) = serve_holding_keys(any, |req| Some(a_answer(req, TARGET)));
    let root = server.local_addr().unwrap();
    let recursor = recursor(vec![root], Duration::from_secs(5)).with_trust_anchors(vec![anchor]);
    let poller = Poller::new().unwrap();
    for shortage in [RecurseError::Busy, RecurseError::TooManyQueries] {
        let mut reactor = Reactor::new(&poller);
        start(&mut reactor, &recursor, "www");
        drive_until(&mut reactor, &recursor, |reactor| {
            waiting_for_keys(reactor) == 1
        });
        let fetch = reactor.key_fetches[&Name::root().canonical_key()];
        let now = Instant::now();
        reactor.settle(&recursor, fetch, SessionEnd::Failed(shortage.clone()), now);
        reactor.settle_all(&recursor, now);
        let [ended] = reactor.done.as_slice() else {
            panic!("{shortage:?}: 기다리던 질의가 끝나지 않았습니다");
        };
        assert_eq!(ended.result.as_ref().err(), Some(&shortage));
        assert_idle(&reactor);
    }
}

#[test]
/// One server has the zones `a`, `b.a` and `c.b.a` under a root of its own, each with a DS.
fn the_keys_of_the_zones_entered_are_fetched_one_zone_at_a_time() {
    let server: SocketAddr = "127.0.0.231:5463".parse().unwrap();
    let anchor = SignedZones::new("127.0.0.231", SignAlgorithm::default(), &[], &[]).anchor;
    let ds = RData::Unknown(RecordType::DS.0, anchor.rdata_bytes());
    let (socket, keys_asked) = serve_holding_keys(server, move |req| {
        let zone = asked(req);
        if zone.starts_with("www") {
            return None;
        }
        let glue = Ipv4Addr::new(127, 0, 0, 231);
        let mut reply = referral(req, &zone, &format!("ns.{zone}"), glue);
        let ds = Record::new(name(&zone), 300, ds.clone());
        reply.authorities.push(ds);
        Some(reply)
    });
    let recursor = recursor(vec![server], Duration::from_secs(5)).with_trust_anchors(vec![anchor]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "www.c.b.a");
    let zones = |reactor: &Reactor| reactor.slots[0].as_ref().unwrap().session.walk.chain.len();
    drive_until(&mut reactor, &recursor, |reactor| zones(reactor) == 4);
    for zone in ["", "a", "b.a", "c.b.a"] {
        let (req, from) = keys_asked.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(asked(&req), zone);
        let fetched = reactor.key_fetches.keys().collect::<Vec<_>>();
        assert_eq!(fetched, [&name(zone).canonical_key()]);
        let mut refusal = base(&req);
        refusal.header.rcode = ResponseCode::Refused.0;
        let refusal = refusal.try_encode().unwrap();
        socket.send_to(&refusal, from).unwrap();
        let of_it = name(zone).canonical_key();
        drive_until(&mut reactor, &recursor, |reactor| {
            !reactor.key_fetches.contains_key(&of_it)
        });
    }
}

#[test]
/// The server of `test` holds its keys back until the time of the first query is over.
fn a_key_fetch_serves_the_queries_that_still_have_time() {
    const PORT: u16 = 5458;
    const TIMEOUT: Duration = Duration::from_secs(4);
    let hosts = ["one.test", "two.test"];
    let records = hosts.map(|host| Record::new(name(host), 300, RData::A(TARGET)));
    let zones = SignedZones::new("127.0.0.223", SignAlgorithm::default(), &records, &[]);
    let zones = Arc::new(zones);
    let of_root = zones.clone();
    let root = spawn_authority("127.0.0.222", PORT, move |req| of_root.root_answer(req));
    let of_test = zones.clone();
    let server = SocketAddr::from(([127, 0, 0, 223], PORT));
    let (server, keys_asked) =
        serve_holding_keys(server, move |req| Some(of_test.test_answer(req)));

    let recursor = recursor(vec![root], TIMEOUT).with_trust_anchors(vec![zones.anchor.clone()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let started = Instant::now();
    let submit = |reactor: &mut Reactor, token: Token, now| {
        let qname = name(hosts[token as usize]);
        reactor.submit(&recursor, qname, RecordType::A, true, token, now)
    };
    submit(&mut reactor, 0, started);
    let later = started + TIMEOUT / 2;
    submit(&mut reactor, 1, later);
    let mut ready = Vec::new();
    while waiting_for_keys(&reactor) < hosts.len() {
        poller
            .wait(&mut ready, Some(Duration::from_secs(10)))
            .unwrap();
        assert!(!ready.is_empty(), "서버의 답이 오지 않았습니다");
        reactor.advance(&recursor, &ready, later);
    }
    assert!(reactor.done.is_empty());

    reactor.advance(&recursor, &[], started + TIMEOUT);
    let [Completion {
        leader: 0,
        result: Ok(found),
        ..
    }] = reactor.done.as_slice()
    else {
        panic!("시한이 다한 질의 하나만 끝나야 합니다");
    };
    assert_eq!(found.message.header.rcode, ResponseCode::ServFail.0);
    reactor.done.clear();

    let (req, from) = keys_asked.recv_timeout(Duration::from_secs(10)).unwrap();
    let keys = zones.test_answer(&req).try_encode().unwrap();
    server.send_to(&keys, from).unwrap();
    poller
        .wait(&mut ready, Some(Duration::from_secs(10)))
        .unwrap();
    reactor.advance(&recursor, &ready, started + TIMEOUT);
    let [Completion {
        leader: 1,
        result: Ok(found),
        ..
    }] = reactor.done.as_slice()
    else {
        panic!("받은 키로 남은 질의에 답하지 않았습니다");
    };
    assert!(found.message.header.authentic_data);
    assert!(
        keys_asked.try_recv().is_err(),
        "영역의 키를 두 번 물었습니다"
    );
    assert_idle(&reactor);
}
