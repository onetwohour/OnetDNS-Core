use super::*;

use std::cell::Cell;
use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::quota::EXCHANGE_HEAP;
use onetdns_core::test_time::wait_until;
use onetdns_dnssec::sign::SignAlgorithm;
use onetdns_proto::alias::{answers_question, MAX_ALIASES};
use onetdns_proto::{RData, ResponseCode};

use crate::reactor::children::MAX_NS_DEPTH;
use crate::testing::{a_answer, base, referral, spawn_authority, spawn_server, SignedZones, AMPLE};

mod failover;
mod kept;
mod lookups;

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
    req.asked().name.to_ascii_lower()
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

fn drive_until(
    reactor: &mut Reactor,
    r: &Recursor,
    over: impl Fn(&Reactor) -> bool,
) -> Vec<Completion> {
    let give_up = Instant::now() + AMPLE;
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
        assert!(now < give_up, "해석이 끝나지 않았습니다");
        let wake = reactor.next_wake().map_or(give_up, |at| at.min(give_up));
        let left = wake.saturating_duration_since(now);
        reactor.udp.poller.wait(&mut ready, Some(left)).unwrap();
    }
}

fn drive(reactor: &mut Reactor, r: &Recursor) -> Vec<Completion> {
    drive_until(reactor, r, |reactor| !reactor.done.is_empty())
}

fn pass_to(reactor: &mut Reactor, r: &Recursor, at: Instant) {
    while let Some(wake) = reactor.next_wake().filter(|&wake| wake <= at) {
        reactor.advance(r, &[], wake);
    }
}

fn answers_at(reactor: &mut Reactor, r: &Recursor, now: Instant, within: Duration) -> bool {
    let mut ready = Vec::new();
    while reactor.done.is_empty() {
        reactor.udp.poller.wait(&mut ready, Some(within)).unwrap();
        if ready.is_empty() {
            return false;
        }
        reactor.advance(r, &ready, now);
    }
    true
}

fn live(reactor: &Reactor) -> usize {
    reactor.slots.len() - reactor.free.len()
}

fn assert_idle(reactor: &Reactor) {
    assert_eq!(live(reactor), 0, "끝난 해석의 슬롯이 남았습니다");
    assert!(reactor.inflight.is_empty() && reactor.key_fetches.is_empty());
    assert!(reactor.lookups.is_empty(), "끝난 주소 조회가 남았습니다");
    assert_eq!(reactor.extra, 0, "닫은 소켓을 아직 셉니다");
    assert_eq!(reactor.memory.bytes, 0, "놓은 메모리를 아직 셉니다");
}

#[test]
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
fn a_query_joins_only_one_of_its_type_and_validation() {
    let root = spawn_server("127.0.0.1", 0, |req| a_answer(req, TARGET));
    let zones = SignedZones::new("127.0.0.1", SignAlgorithm::default(), &[], &[]);
    let recursor = recursor(vec![root], AMPLE).with_trust_anchors(vec![zones.anchor]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let mut submit = |qtype, validate| {
        let now = Instant::now();
        reactor.submit(&recursor, name("example"), qtype, validate, 1, now)
    };
    let questions = [
        (RecordType::A, false),
        (RecordType::A, true),
        (RecordType::AAAA, false),
    ];
    for (qtype, validate) in questions {
        assert!(matches!(submit(qtype, validate), SubmitOutcome::Accepted));
    }
    for (qtype, validate) in questions {
        assert!(matches!(submit(qtype, validate), SubmitOutcome::Merged));
    }
}

#[test]
fn as_many_resolutions_start_as_sockets_are_left_for_them() {
    let silent = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let recursor = recursor(vec![silent.local_addr().unwrap()], AMPLE);
    let poller = Poller::new().unwrap();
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
fn the_next_server_is_asked_beside_a_slow_one_only_with_a_socket_left() {
    const PORT: u16 = 5462;
    let slow = SocketAddr::from(([127, 0, 0, 229], PORT));
    let _silent = TcpListener::bind(slow).unwrap();
    let _silent = onetdns_core::udp::bind(slow).unwrap();
    let good = spawn_authority("127.0.0.230", PORT, |req| a_answer(req, TARGET));
    let servers = vec![slow, good];
    for (tcp, sockets, beside) in [(true, 1, false), (true, 2, true), (false, 1, true)] {
        let timeout = Duration::from_secs(1);
        let per_server = timeout / servers.len() as u32;
        let recursor = recursor(servers.clone(), timeout);
        if tcp {
            recursor.network.family(false).use_tcp();
        }
        recursor.record_rtt(slow.ip(), Duration::from_millis(1));
        let poller = Poller::new().unwrap();
        let mut reactor = Reactor::new(&poller);
        reactor.set_sockets(sockets);
        let not_yet = Instant::now() + per_server - Duration::from_nanos(1);
        start(&mut reactor, &recursor, "example");
        let given_up = Instant::now() + per_server;
        pass_to(&mut reactor, &recursor, not_yet);
        let within = if beside {
            AMPLE
        } else {
            Duration::from_millis(50)
        };
        let answered = answers_at(&mut reactor, &recursor, not_yet, within);
        assert_eq!(answered, beside, "TCP {tcp}, 소켓 몫 {sockets}");
        if !answered {
            pass_to(&mut reactor, &recursor, given_up);
            assert!(answers_at(&mut reactor, &recursor, given_up, AMPLE));
        }
        assert!(matches!(
            &reactor.done[..],
            [Completion { result: Ok(found), .. }] if answers_target(&found.message)
        ));
    }
}

fn signed_zones(test: &str) -> Arc<SignedZones> {
    let mut records = vec![
        alias("alias.test", "host.test"),
        Record::new(name("host.test"), 300, RData::A(TARGET)),
    ];
    let over_one_exchange = EXCHANGE_HEAP / size_of::<Record>() + 1;
    records.extend((0..over_one_exchange).map(|host| {
        let address = RData::A(Ipv4Addr::new(192, 0, 2, host as u8));
        Record::new(name("wide.test"), 300, address)
    }));
    Arc::new(SignedZones::new(
        test,
        SignAlgorithm::default(),
        &records,
        &[],
    ))
}

fn spawn_signed(root: &str, test: &str, port: u16) -> (SocketAddr, onetdns_dnssec::Ds) {
    let zones = signed_zones(test);
    let (anchor, answers) = (zones.anchor.clone(), zones.clone());
    spawn_authority(test, port, move |req| answers.test_answer(req));
    let root = spawn_authority(root, port, move |req| zones.root_answer(req));
    (root, anchor)
}

#[test]
fn a_validated_answer_is_found_within_any_share_of_sockets() {
    let (root, anchor) = spawn_signed("127.0.0.220", "127.0.0.221", 5457);
    for share in 1..=4 {
        let recursor = recursor(vec![root], AMPLE).with_trust_anchors(vec![anchor.clone()]);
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
    let root = spawn_server("127.0.0.1", 0, |req| {
        let zone = asked(req);
        let at: usize = zone.strip_prefix("zone").unwrap().parse().unwrap();
        glueless(req, &zone, &[format!("ns.zone{}", at + 1)])
    });
    let recursor = recursor(vec![root], AMPLE).with_test_ipv6_route(false);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "victim.zone0");
    let done = drive(&mut reactor, &recursor);
    assert!(matches!(
        done.as_slice(),
        [Completion {
            result: Err(RecurseError::NoReachableNs),
            ..
        }]
    ));
    assert_eq!(reactor.slots.len(), 1 + MAX_NS_DEPTH);
}

#[test]
fn lookups_that_multiply_share_the_queries_of_one_resolution() {
    let count = Arc::new(AtomicUsize::new(0));
    let asks = count.clone();
    let root = spawn_server("127.0.0.1", 0, move |req| {
        let serial = asks.fetch_add(1, Ordering::SeqCst);
        let servers: Vec<_> = (0..8).map(|at| format!("ns{at}.tld{serial}")).collect();
        glueless(req, &asked(req), &servers)
    });
    let recursor = recursor(vec![root], AMPLE);
    assert_eq!(
        recursor
            .resolve(&name("victim.attack"), RecordType::A)
            .err(),
        Some(RecurseError::TooManyQueries)
    );
    assert_eq!(count.load(Ordering::SeqCst), crate::MAX_TOTAL_QUERIES);
}

#[test]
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
fn nested_lookups_end_with_the_query() {
    const TIMEOUT: Duration = Duration::from_millis(900);
    let server = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let root = server.local_addr().unwrap();
    let (reached, deep) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0; 1500];
        let mut serial = 0;
        while let Ok((n, from)) = server.recv_from(&mut buf) {
            let req = Message::parse(&buf[..n]).unwrap();
            let next = match asked(&req) {
                qname if qname.ends_with("deep") => {
                    let _ = reached.send(());
                    continue;
                }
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
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let now = Instant::now();
    reactor.submit(&recursor, name("victim.slow"), RecordType::A, false, 1, now);
    let mut ready = Vec::new();
    wait_until("주소를 거듭 찾지 않았습니다", || {
        reactor.advance(&recursor, &ready, now);
        poller
            .wait(&mut ready, Some(Duration::from_millis(1)))
            .unwrap();
        deep.try_recv().is_ok()
    });
    assert!(reactor.done.is_empty());
    reactor.advance(&recursor, &[], now + TIMEOUT);
    assert!(matches!(
        reactor.done.as_slice(),
        [Completion { result: Err(_), .. }]
    ));
    assert_idle(&reactor);
}

#[test]
fn name_servers_are_looked_up_until_one_has_an_address() {
    let servers: Vec<_> = (0..13).map(|at| format!("ns{at}.other")).collect();
    let root = spawn_server("127.0.0.1", 0, move |req| {
        let qname = asked(req);
        if qname.ends_with("example") {
            return glueless(req, "example", &servers);
        }
        match req.asked().qtype {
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
fn cnames_and_dnames_count_together_up_to_what_an_answer_may_hold() {
    const LAST: usize = MAX_ALIASES + 1;
    let root = spawn_server("127.0.0.1", 0, |req| {
        let qname = asked(req);
        let link = qname.strip_prefix("www.d").and_then(|at| at.parse().ok());
        match link {
            Some(link @ 0..LAST) => {
                let mut m = nodata(req);
                let (at, next) = (format!("d{link}"), format!("d{}", link + 1));
                m.answers.push(if link % 2 == 0 {
                    alias(&qname, &format!("www.{next}"))
                } else {
                    Record::new(name(&at), 60, RData::Dname(name(&next)))
                });
                m
            }
            Some(LAST) => a_answer(req, TARGET),
            _ => nodata(req),
        }
    });
    let resolve = |start: usize| {
        recursor(vec![root], AMPLE).resolve(&name(&format!("www.d{start}")), RecordType::A)
    };
    let found = resolve(LAST - MAX_ALIASES).expect("별칭을 한도까지 따라가지 않습니다");
    assert!(answers_target(&found));
    assert!(
        answers_question(&found, &found.answers),
        "캐시와 검증이 버리는 답을 냅니다"
    );
    assert_eq!(
        resolve(LAST - MAX_ALIASES - 1).err(),
        Some(RecurseError::TooManyAliases)
    );
}

fn waiting_for_keys(reactor: &Reactor) -> usize {
    let slots = reactor.slots.iter().flatten();
    slots
        .filter(|slot| matches!(slot.wait, Some(Wait::Keys(_))))
        .count()
}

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
            if req.asked().qtype == RecordType::DNSKEY {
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
fn a_shortage_met_while_fetching_keys_is_what_the_query_ends_with() {
    let anchor = SignedZones::new("127.0.0.1", SignAlgorithm::default(), &[], &[]).anchor;
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (server, _keys_asked) = serve_holding_keys(any, |req| Some(a_answer(req, TARGET)));
    let root = server.local_addr().unwrap();
    let recursor = recursor(vec![root], AMPLE).with_trust_anchors(vec![anchor]);
    let poller = Poller::new().unwrap();
    for shortage in [RecurseError::Busy, RecurseError::TooManyQueries] {
        let mut reactor = Reactor::new(&poller);
        start(&mut reactor, &recursor, "www");
        drive_until(&mut reactor, &recursor, |reactor| {
            waiting_for_keys(reactor) == 1
        });
        let fetch = reactor.key_fetches[&Name::root().canonical_key()];
        let budget = &reactor.slots[0].as_ref().unwrap().session.budget;
        while shortage == RecurseError::TooManyQueries && budget.take_query() {}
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
        let (req, from) = keys_asked.recv_timeout(AMPLE).unwrap();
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

    let (req, from) = keys_asked.recv_timeout(AMPLE).unwrap();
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

#[test]
fn a_query_that_spends_all_it_may_does_not_fail_those_that_need_the_same_keys() {
    const PORT: u16 = 5486;
    let hosts = ["one.test", "two.test"];
    let records = hosts.map(|host| Record::new(name(host), 300, RData::A(TARGET)));
    let zones = SignedZones::new("127.0.0.241", SignAlgorithm::default(), &records, &[]);
    let zones = Arc::new(zones);
    let of_test = zones.clone();
    spawn_authority("127.0.0.241", PORT, move |req| of_test.test_answer(req));
    let of_root = zones.clone();
    let root = SocketAddr::from(([127, 0, 0, 240], PORT));
    let (server, keys_asked) = serve_holding_keys(root, move |req| Some(of_root.root_answer(req)));

    let recursor = recursor(vec![root], AMPLE).with_trust_anchors(vec![zones.anchor.clone()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    for (token, host) in (0..).zip(hosts) {
        let now = Instant::now();
        reactor.submit(&recursor, name(host), RecordType::A, true, token, now);
    }
    drive_until(&mut reactor, &recursor, |reactor| {
        waiting_for_keys(reactor) == 2
    });
    let fetch = reactor.key_fetches[&Name::root().canonical_key()];
    let budget = &reactor.slots[fetch].as_ref().unwrap().session.budget;
    while budget.take_query() {}
    let now = Instant::now();
    let spent = RecurseError::TooManyQueries;
    reactor.settle(&recursor, fetch, SessionEnd::Failed(spent.clone()), now);
    reactor.settle_all(&recursor, now);
    let done = std::mem::take(&mut reactor.done);
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].result.as_ref().err(), Some(&spent));

    for _ in 0..2 {
        let (req, from) = keys_asked.recv_timeout(AMPLE).unwrap();
        let keys = zones.root_answer(&req).try_encode().unwrap();
        server.send_to(&keys, from).unwrap();
    }
    let done = drive(&mut reactor, &recursor);
    let found = done[0].result.as_ref();
    assert!(found.is_ok_and(|found| found.message.header.authentic_data));
    assert_idle(&reactor);
}

#[test]
fn a_server_asked_only_for_the_ds_is_not_the_one_that_answered() {
    const PORT: u16 = 5489;
    let records = [Record::new(name("test"), 300, RData::A(TARGET))];
    let zones = SignedZones::new("127.0.0.242", SignAlgorithm::default(), &records, &[]);
    let zones = Arc::new(zones);
    let servers = [("127.0.0.242", false), ("127.0.0.243", true)].map(|(ip, for_ds)| {
        let zones = zones.clone();
        spawn_authority(ip, PORT, move |req| match req.asked().qtype {
            RecordType::DNSKEY if req.asked().name.is_root() => zones.root_answer(req),
            qtype if for_ds != (qtype == RecordType::DS) => {
                let mut m = base(req);
                m.header.rcode = ResponseCode::Refused.0;
                m
            }
            RecordType::DS => zones.root_answer(req),
            _ => zones.test_answer(req),
        })
    });
    let recursor = recursor(servers.to_vec(), AMPLE).with_trust_anchors(vec![zones.anchor.clone()]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    reactor.submit(
        &recursor,
        name("test"),
        RecordType::A,
        true,
        0,
        Instant::now(),
    );
    let done = drive(&mut reactor, &recursor);
    let found = done[0].result.as_ref().unwrap();
    assert!(found.message.header.authentic_data, "{:?}", found.message);
    assert_eq!(found.answered_by, Some(servers[0]));
}
