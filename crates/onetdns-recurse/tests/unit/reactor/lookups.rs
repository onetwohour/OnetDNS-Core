use std::sync::OnceLock;

use onetdns_core::test_sockets::udp_server;

use super::*;
use crate::testing::soa;

struct OneNameServer {
    recursor: Recursor,
    open: Arc<OnceLock<()>>,
}

fn one_name_server(port: u16, first: u8) -> OneNameServer {
    let [root, shared, leaf, silent] = [0, 1, 2, 3].map(|n| Ipv4Addr::new(127, 0, 0, first + n));
    udp_server((silent, port), |_: &Message| None::<Message>);
    spawn_server(&leaf.to_string(), port, |req| a_answer(req, TARGET));
    let open = Arc::new(OnceLock::new());
    let gate = open.clone();
    spawn_server(&shared.to_string(), port, move |req| {
        gate.wait();
        a_answer(req, leaf)
    });
    let root = spawn_server(&root.to_string(), port, move |req| {
        match top_level(req).as_str() {
            "shared" => referral(req, "shared", "dns.shared", shared),
            "silent" => {
                let mut m = referral(req, "silent", "ns.silent", silent);
                let other = glueless(req, "silent", &["ns.shared"]);
                m.authorities.extend(other.authorities);
                m
            }
            zone => glueless(req, zone, &["ns.shared"]),
        }
    });
    OneNameServer {
        recursor: recursor(vec![root], AMPLE).with_test_ipv6_route(false),
        open,
    }
}

impl OneNameServer {
    fn submit(&self, reactor: &mut Reactor, token: Token, ago: Duration) {
        self.submit_name(reactor, &format!("www.a{token}"), token, ago);
    }

    fn submit_name(&self, reactor: &mut Reactor, qname: &str, token: Token, ago: Duration) {
        let came = Instant::now().checked_sub(ago).unwrap();
        let qname = name(qname);
        let taken = reactor.submit(&self.recursor, qname, RecordType::A, false, token, came);
        assert!(matches!(taken, SubmitOutcome::Accepted));
    }

    fn drive_until_waiting(&self, reactor: &mut Reactor, waiting: usize) {
        let done = drive_until(reactor, &self.recursor, |reactor| {
            let slots = reactor.slots.iter().flatten();
            let waits = slots.filter(|slot| matches!(slot.wait, Some(Wait::Address(_))));
            waits.count() == waiting
        });
        assert!(done.is_empty());
    }
}

fn slot<'a>(reactor: &'a Reactor, idx: usize) -> &'a Slot {
    reactor.slots[idx]
        .as_deref()
        .expect("끝난 해석을 가리킵니다")
}

fn lookup(reactor: &Reactor) -> usize {
    let is_lookup = |slot: &Option<Box<Slot>>| {
        let kind = slot.as_ref().map(|slot| &slot.kind);
        matches!(kind, Some(SlotKind::NsAddr(_)))
    };
    let lookup = reactor.slots.iter().position(is_lookup);
    lookup.expect("주소 조회가 없습니다")
}

fn in_line(reactor: &Reactor) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut at = slot(reactor, lookup(reactor)).last_waiter;
    let mut behind = None;
    while let Some(idx) = at {
        let slot = slot(reactor, idx);
        let line = slot.line.as_ref().expect("줄을 떠난 질의를 가리킵니다");
        assert_eq!(line.behind, behind);
        let SlotKind::Root(root) = &slot.kind else {
            panic!("질의가 아닌 것이 기다립니다");
        };
        tokens.push(root.leader);
        (at, behind) = (line.ahead, at);
    }
    tokens
}

fn deadline(reactor: &Reactor, token: Token) -> Instant {
    let mut slots = reactor.slots.iter().flatten();
    let slot =
        slots.find(|slot| matches!(&slot.kind, SlotKind::Root(root) if root.leader == token));
    slot.expect("끝난 질의입니다").session.budget.deadline
}

fn spend_all(reactor: &Reactor, token: Token) {
    let mut slots = reactor.slots.iter().flatten();
    let slot =
        slots.find(|slot| matches!(&slot.kind, SlotKind::Root(root) if root.leader == token));
    while slot.unwrap().session.budget.take_query() {}
}

fn found(done: &Completion) -> bool {
    let found = done.result.as_ref();
    found.is_ok_and(|found| answers_target(&found.message))
}

#[test]
fn zones_on_one_name_server_share_its_lookup() {
    const ZONES: usize = 20;
    let server = one_name_server(5471, 240);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    for token in 0..ZONES {
        server.submit(&mut reactor, token as Token, Duration::ZERO);
    }
    server.drive_until_waiting(&mut reactor, ZONES);
    assert_eq!(live(&reactor), ZONES + 1, "같은 주소를 질의마다 찾습니다");
    server.open.set(()).unwrap();
    let done = drive_until(&mut reactor, &server.recursor, |reactor| {
        reactor.done.len() == ZONES
    });
    assert!(done.iter().all(found));
    assert_idle(&reactor);
}

#[test]
fn a_query_that_spends_all_it_may_does_not_fail_those_that_share_its_lookup() {
    let server = one_name_server(5472, 240);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    for token in 0..2 {
        server.submit(&mut reactor, token, Duration::ZERO);
        server.drive_until_waiting(&mut reactor, token as usize + 1);
    }
    let budget = &reactor.slots[0].as_ref().unwrap().session.budget;
    while budget.take_query() {}
    server.open.set(()).unwrap();
    let done = drive_until(&mut reactor, &server.recursor, |reactor| {
        reactor.done.len() == 2
    });
    assert_eq!((done[0].leader, done[1].leader), (0, 1));
    assert_eq!(
        done[0].result.as_ref().err(),
        Some(&RecurseError::TooManyQueries)
    );
    assert!(found(&done[1]));
    assert_idle(&reactor);
}

const LATE_BEFORE_ITS_LOOKUP: Duration = Duration::from_secs(25);

#[test]
fn a_shared_lookup_goes_on_past_the_deadline_of_the_first_query() {
    let server = one_name_server(5473, 240);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    for (token, ago) in [(0, LATE_BEFORE_ITS_LOOKUP), (1, Duration::ZERO)] {
        server.submit(&mut reactor, token, ago);
        server.drive_until_waiting(&mut reactor, token as usize + 1);
    }
    let late = deadline(&reactor, 0);
    reactor.advance(&server.recursor, &[], late);
    let done = std::mem::take(&mut reactor.done);
    assert_eq!((done.len(), done[0].leader), (1, 0));
    assert!(done[0].result.is_err());
    assert_eq!(in_line(&reactor), [1], "남은 질의의 주소 조회를 멈췄습니다");
    server.open.set(()).unwrap();
    let done = drive(&mut reactor, &server.recursor);
    assert!(found(&done[0]));
    assert_idle(&reactor);
}

#[test]
fn a_query_leaves_a_shared_lookup_at_its_own_deadline() {
    let server = one_name_server(5474, 240);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let a_bit = Duration::from_millis(500);
    for (token, ago) in [
        (0, Duration::ZERO),
        (1, LATE_BEFORE_ITS_LOOKUP),
        (2, LATE_BEFORE_ITS_LOOKUP - a_bit),
    ] {
        server.submit(&mut reactor, token, ago);
        server.drive_until_waiting(&mut reactor, token as usize + 1);
    }
    assert_eq!(in_line(&reactor), [2, 1, 0]);
    for (token, left) in [(1, &[2, 0][..]), (2, &[0])] {
        let late = deadline(&reactor, token);
        let before = late.checked_sub(Duration::from_millis(1)).unwrap();
        reactor.advance(&server.recursor, &[], before);
        assert!(reactor.done.is_empty(), "기한이 남았는데 끝냈습니다");
        reactor.advance(&server.recursor, &[], late);
        let done = std::mem::take(&mut reactor.done);
        assert_eq!((done.len(), done[0].leader), (1, token));
        assert!(done[0].result.is_err());
        assert_eq!(in_line(&reactor), left);
    }
    server.open.set(()).unwrap();
    let done = drive(&mut reactor, &server.recursor);
    assert!(found(&done[0]));
    assert_idle(&reactor);
}

#[test]
fn a_query_that_waits_after_its_server_was_silent_still_ends_at_its_deadline() {
    let server = one_name_server(5494, 240);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    let more_than_one_server_gets = AMPLE * 2 / 3;
    let ago = AMPLE - more_than_one_server_gets;
    server.submit_name(&mut reactor, "www.silent", 0, ago);
    let silent = SocketAddr::from(([127, 0, 0, 243], 5494));
    drive_until(&mut reactor, &server.recursor, |reactor| {
        let session = &slot(reactor, 0).session;
        session.walk.servers() == [silent] && session.sockets() == 1
    });
    while slot(&reactor, 0).wait.is_none() {
        let at = reactor.next_wake().unwrap();
        reactor.advance(&server.recursor, &[], at);
    }
    server.submit(&mut reactor, 1, Duration::ZERO);
    server.drive_until_waiting(&mut reactor, 2);
    let late = deadline(&reactor, 0);
    reactor.advance(&server.recursor, &[], late);
    assert_eq!(in_line(&reactor), [1]);
    assert_eq!(reactor.done.len(), 1);
}

#[test]
fn a_shortage_fails_only_the_queries_that_cannot_make_up_for_it() {
    use RecurseError::{Busy, TooManyQueries};
    let server = one_name_server(5491, 240);
    let poller = Poller::new().unwrap();
    for (shortage, spent, failed, left) in [
        (Busy, &[][..], &[2][..], &[1, 0][..]),
        (TooManyQueries, &[0, 2], &[], &[2, 1, 0]),
        (TooManyQueries, &[0, 1, 2], &[0, 1, 2], &[]),
    ] {
        let mut reactor = Reactor::new(&poller);
        for token in 0..3 {
            server.submit(&mut reactor, token, Duration::ZERO);
            server.drive_until_waiting(&mut reactor, token as usize + 1);
        }
        spent.iter().for_each(|&token| spend_all(&reactor, token));
        let now = Instant::now();
        let end = SessionEnd::Failed(shortage.clone());
        reactor.settle(&server.recursor, lookup(&reactor), end, now);
        reactor.settle_all(&server.recursor, now);
        let of_it = |done: &Completion| done.result.as_ref().err() == Some(&shortage);
        assert!(reactor.done.iter().all(of_it));
        let mut ended: Vec<_> = reactor.done.iter().map(|done| done.leader).collect();
        ended.sort_unstable();
        assert_eq!(ended, failed, "{shortage:?}: {spent:?}");
        if left.is_empty() {
            assert_idle(&reactor);
        } else {
            assert_eq!(in_line(&reactor), left, "{shortage:?}: {spent:?}");
        }
    }
}

#[test]
fn a_name_server_in_a_known_zone_below_the_new_one_is_looked_up() {
    const PORT: u16 = 5492;
    let [root, below, leaf] = [244, 245, 246].map(|last| Ipv4Addr::new(127, 0, 0, last));
    spawn_server(&leaf.to_string(), PORT, |req| a_answer(req, TARGET));
    spawn_server(&below.to_string(), PORT, move |req| a_answer(req, leaf));
    let root = spawn_server(&root.to_string(), PORT, |req| {
        glueless(req, "a", &["ns.sub.a"])
    });
    let recursor = recursor(vec![root], AMPLE).with_test_ipv6_route(false);
    recursor.deleg_store(&name("sub.a"), &[SocketAddr::from((below, PORT))], 300);
    let answer = recursor.resolve(&name("www.a"), RecordType::A);
    assert!(answers_target(&answer.unwrap()));
}

fn ask_www_a(
    port: u16,
    last: u8,
    respond: impl Fn(&Message) -> Message + Send + 'static,
) -> (usize, bool) {
    let root = spawn_server(&format!("127.0.0.{last}"), port, respond);
    let recursor = recursor(vec![root], AMPLE).with_test_ipv6_route(false);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "www.a");
    let done = drive(&mut reactor, &recursor);
    assert_idle(&reactor);
    (reactor.slots.len(), found(&done[0]))
}

fn top_level(req: &Message) -> String {
    let qname = asked(req);
    qname.rsplit('.').next().unwrap().to_owned()
}

fn cut_in_the_answer(req: &Message, server: &str) -> Message {
    let mut m = nodata(req);
    m.answers = glueless(req, "a", &[server]).authorities;
    m
}

fn refused(req: &Message) -> Message {
    let mut m = base(req);
    m.header.rcode = ResponseCode::Refused.0;
    m
}

#[test]
fn an_address_only_the_zone_itself_could_tell_is_not_looked_up() {
    let asked = ask_www_a(5475, 248, |req| glueless(req, "a", &["ns.a"]));
    assert_eq!(asked, (1, false));
}

#[test]
fn zones_that_name_each_other_are_given_up_on_the_way_back() {
    let asked = ask_www_a(5476, 248, |req| match top_level(req).as_str() {
        "a" => glueless(req, "a", &["ns.b"]),
        _ => glueless(req, "b", &["ns.a"]),
    });
    assert_eq!(asked, (3, false));
}

#[test]
fn lookups_that_need_each_other_do_not_wait_for_each_other() {
    let root = spawn_server("127.0.0.248", 5487, |req| match top_level(req).as_str() {
        "a" => glueless(req, "a", &["ns.b"]),
        _ => glueless(req, "b", &["ns.a"]),
    });
    let recursor = recursor(vec![root], AMPLE).with_test_ipv6_route(false);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    submit(&mut reactor, &recursor, "www.a", 0);
    submit(&mut reactor, &recursor, "www.b", 1);
    let done = drive_until(&mut reactor, &recursor, |reactor| reactor.done.len() == 2);
    assert!(!done.iter().any(found));
    assert_idle(&reactor);
}

#[test]
fn an_alias_that_needs_its_own_owner_is_given_up() {
    let asked = ask_www_a(5477, 248, |req| match asked(req).as_str() {
        "ns.x" => {
            let mut m = nodata(req);
            m.answers.push(alias("ns.x", "host.b"));
            m
        }
        "x" => nodata(req),
        _ => glueless(req, &top_level(req), &["ns.x"]),
    });
    assert_eq!(asked, (2, false));
}

#[test]
fn a_name_server_outside_the_circle_is_still_found() {
    const PORT: u16 = 5478;
    let leaf = Ipv4Addr::new(127, 0, 0, 249);
    spawn_server(&leaf.to_string(), PORT, |req| a_answer(req, TARGET));
    let (_, answered) = ask_www_a(PORT, 248, move |req| match asked(req).as_str() {
        "ns.good" => a_answer(req, leaf),
        "good" => nodata(req),
        _ if top_level(req) == "a" => glueless(req, "a", &["ns.b", "ns.good"]),
        _ => glueless(req, "b", &["ns.a"]),
    });
    assert!(answered);
}

fn half_glued(req: &Message, zone: &str, glue: Ipv4Addr) -> Message {
    let mut m = referral(req, zone, &format!("ns1.{zone}"), glue);
    let without = glueless(req, zone, &[format!("ns2.{zone}")]);
    m.authorities.extend(without.authorities);
    m
}

#[test]
fn a_server_that_refuses_the_question_may_still_tell_an_address() {
    const PORT: u16 = 5479;
    let [glued, other] = [251, 252].map(|last| Ipv4Addr::new(127, 0, 0, last));
    spawn_server(&other.to_string(), PORT, |req| a_answer(req, TARGET));
    spawn_server(&glued.to_string(), PORT, move |req| {
        match asked(req).as_str() {
            "ns2.a" => a_answer(req, other),
            _ => refused(req),
        }
    });
    let asked = ask_www_a(PORT, 250, move |req| half_glued(req, "a", glued));
    assert_eq!(asked, (2, true));
}

#[test]
fn a_lookup_does_not_ask_the_servers_that_failed_it_for_more_servers() {
    const PORT: u16 = 5480;
    let lame = Ipv4Addr::new(127, 0, 0, 251);
    spawn_server(&lame.to_string(), PORT, refused);
    let asked = ask_www_a(PORT, 250, move |req| match top_level(req).as_str() {
        "a" => glueless(req, "a", &["ns.b"]),
        _ => half_glued(req, "b", lame),
    });
    assert_eq!(asked, (2, false));
}

#[test]
fn a_name_server_known_to_have_no_address_is_not_looked_up_again() {
    for (port, with_soa, expected) in [(5481, true, 1), (5482, false, 2)] {
        let leaf = Ipv4Addr::new(127, 0, 0, 254);
        spawn_server(&leaf.to_string(), port, |req| a_answer(req, TARGET));
        let asks = Arc::new(AtomicUsize::new(0));
        let seen = asks.clone();
        let root = spawn_server("127.0.0.253", port, move |req| match asked(req).as_str() {
            "ns2.other" => a_answer(req, leaf),
            "ns1.other" => {
                seen.fetch_add(1, Ordering::SeqCst);
                let mut m = nodata(req);
                m.authorities.extend(with_soa.then(|| soa("other")));
                m
            }
            "other" => nodata(req),
            _ => glueless(req, &top_level(req), &["ns1.other", "ns2.other"]),
        });
        let recursor = recursor(vec![root], AMPLE).with_test_ipv6_route(false);
        for qname in ["www.a", "www.b"] {
            let answer = recursor.resolve(&name(qname), RecordType::A);
            assert!(answers_target(&answer.unwrap()));
        }
        assert_eq!(asks.load(Ordering::SeqCst), expected, "SOA: {with_soa}");
    }
}

#[test]
fn a_zone_served_with_its_parent_needs_no_glue() {
    let asked = ask_www_a(5483, 248, |req| {
        if req.questions[0].qtype == RecordType::A {
            return a_answer(req, TARGET);
        }
        cut_in_the_answer(req, "ns.a")
    });
    assert_eq!(asked, (1, true));
}

#[test]
fn a_zone_served_with_its_parent_but_named_elsewhere_has_its_server_looked_up() {
    const PORT: u16 = 5498;
    let leaf = Ipv4Addr::new(127, 0, 0, 254);
    spawn_server(&leaf.to_string(), PORT, |req| a_answer(req, TARGET));
    let asked = ask_www_a(PORT, 253, move |req| match asked(req).as_str() {
        "a" => cut_in_the_answer(req, "ns.b"),
        "b" => nodata(req),
        _ => a_answer(req, leaf),
    });
    assert_eq!(asked, (2, true));
}
