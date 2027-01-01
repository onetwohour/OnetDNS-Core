use super::*;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use onetdns_core::places::{Pool, Room};
use onetdns_core::quota::EXCHANGE_BYTES;
use onetdns_core::test_alloc::kept_blocks;
use onetdns_core::test_sockets::udp_server;

fn crowd() -> String {
    ["c".repeat(63), "c".repeat(63), "c".repeat(63)].join(".")
}

fn zone_of_crowd() -> String {
    format!("z.{}", crowd())
}

fn ds(key_tag: u16) -> onetdns_dnssec::Ds {
    onetdns_dnssec::Ds {
        key_tag,
        algorithm: 13,
        digest_type: 2,
        digest: vec![7; 32],
    }
}

fn many_ds(owner: &str) -> impl Iterator<Item = Record> {
    let owner = name(owner);
    (0..500).map(move |key_tag| {
        let rdata = RData::Unknown(RecordType::DS.0, ds(key_tag).rdata_bytes());
        Record::new(owner.clone(), 300, rdata)
    })
}

fn recursor_of_crowd() -> (Recursor, Arc<AtomicUsize>) {
    let servers: Vec<_> = (0..1500).map(|at| format!("n{at}.{}", crowd())).collect();
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = requests.clone();
    let root = udp_server(([127, 0, 0, 1], 0), move |req: &Message| {
        seen.fetch_add(1, Ordering::SeqCst);
        let qname = asked(req);
        if qname == "fine" {
            return Some(a_answer(req, TARGET));
        }
        if qname.starts_with('n') {
            return None;
        }
        let mut reply = glueless(req, &zone_of_crowd(), &servers);
        reply.authorities.extend(many_ds(&zone_of_crowd()));
        Some(reply)
    });
    let recursor = recursor(vec![root], AMPLE).with_test_ipv6_route(false);
    (recursor, requests)
}

#[test]
fn what_a_query_keeps_of_its_replies_is_counted() {
    let recursor = recursor_of_crowd().0.with_trust_anchors(vec![ds(0)]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "fine");
    drive(&mut reactor, &recursor);
    let kept = kept_blocks(|| {
        start(
            &mut reactor,
            &recursor,
            &format!("victim.{}", zone_of_crowd()),
        );
        drive_until(&mut reactor, &recursor, |reactor| {
            let mut slots = reactor.slots.iter().flatten();
            slots.any(|slot| matches!(slot.wait, Some(Wait::Address(_))))
        });
    });
    let counted = reactor.memory.bytes;
    assert!(kept > 50 * EXCHANGE_BYTES, "{kept}바이트만 쥐었습니다");
    assert!(
        counted.abs_diff(kept) < EXCHANGE_BYTES,
        "{kept}바이트를 쥔 질의를 {counted}바이트로 셌습니다"
    );
}

#[test]
fn a_question_and_its_options_are_counted_as_held() {
    let mut request = Message::query(1, name("counted.example"), RecordType::A);
    let options = &mut request.edns.get_or_insert_default().options;
    assert!(options.push(12, &[0; 300]));
    let wire = request.try_encode().unwrap();
    let read = || Message::parse(&wire).unwrap();
    let held = read().footprint() - std::mem::size_of::<Message>();
    assert_eq!(held, kept_blocks(read));
}

#[test]
fn an_answer_kept_until_its_zone_is_entered_is_counted() {
    let asked_ds = Arc::new(AtomicBool::new(false));
    let seen = asked_ds.clone();
    let root = udp_server(([127, 0, 0, 1], 0), move |req: &Message| {
        let qtype = req.asked().qtype;
        seen.fetch_or(qtype == RecordType::DS, Ordering::SeqCst);
        (qtype == RecordType::A).then(|| {
            let mut reply = nodata(req);
            reply.authorities.push(crate::testing::soa("hidden"));
            reply.additionals.extend(many_ds("hidden"));
            reply
        })
    });
    let recursor = recursor(vec![root], AMPLE).with_trust_anchors(vec![ds(0)]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    start(&mut reactor, &recursor, "hidden");
    drive_until(&mut reactor, &recursor, |_| asked_ds.load(Ordering::SeqCst));
    let records = many_ds("hidden").count() * std::mem::size_of::<Record>();
    assert!(reactor.memory.bytes > records);
}

#[test]
fn a_query_that_keeps_more_than_is_left_ends_and_spares_the_others() {
    static POOL: Pool = Pool::new(|| 50);
    let (recursor, requests) = recursor_of_crowd();
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    reactor.memory.room = Room::of(&POOL);
    start(
        &mut reactor,
        &recursor,
        &format!("victim.{}", zone_of_crowd()),
    );
    let done = drive(&mut reactor, &recursor);
    assert_eq!(
        done[0].result.as_ref().err(),
        Some(&RecurseError::Busy),
        "메모리가 없는데 응답을 쥐고 기다립니다"
    );
    let requests = requests.load(Ordering::SeqCst);
    assert_eq!(requests, 1, "기다리지 못할 주소를 물었습니다");
    assert_idle(&reactor);
    start(&mut reactor, &recursor, "fine");
    let done = drive(&mut reactor, &recursor);
    assert!(answers_target(&done[0].result.as_ref().unwrap().message));
    assert_idle(&reactor);
}

#[test]
fn a_query_that_keeps_too_much_does_not_wait_for_a_server() {
    static POOL: Pool = Pool::new(|| 2);
    let root = udp_server(([127, 0, 0, 1], 0), |req: &Message| {
        (asked(req) == "held").then(|| {
            let mut reply = referral(req, "held", "ns.held", Ipv4Addr::LOCALHOST);
            reply.authorities.extend(many_ds("held"));
            reply
        })
    });
    let recursor = recursor(vec![root], AMPLE).with_trust_anchors(vec![ds(0)]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    reactor.memory.room = Room::of(&POOL);
    start(&mut reactor, &recursor, "victim.held");
    let done = drive(&mut reactor, &recursor);
    assert_eq!(done[0].result.as_ref().err(), Some(&RecurseError::Busy));
}

#[test]
fn a_query_with_no_memory_to_wait_for_keys_in_leaves_no_wait_behind() {
    static NOTHING: Pool = Pool::new(|| 0);
    let zones = signed_zones("127.0.0.225");
    let (anchor, answers) = (zones.anchor.clone(), zones.clone());
    let open = Arc::new(AtomicBool::new(false));
    let gate = open.clone();
    udp_server(([127, 0, 0, 225], 5469), move |req: &Message| {
        let for_keys = req.asked().qtype == RecordType::DNSKEY;
        let lost = for_keys && !gate.load(Ordering::SeqCst);
        (!lost).then(|| answers.test_answer(req))
    });
    let root = spawn_authority("127.0.0.224", 5469, move |req| zones.root_answer(req));
    let recursor = recursor(vec![root], AMPLE).with_trust_anchors(vec![anchor]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    reactor.memory.room = Room::of(&NOTHING);
    start(&mut reactor, &recursor, "wide.test");
    let done = drive(&mut reactor, &recursor);
    assert_eq!(done[0].result.as_ref().err(), Some(&RecurseError::Busy));
    assert_eq!(reactor.extra, live(&reactor));
    open.store(true, Ordering::SeqCst);
    drive_until(&mut reactor, &recursor, |reactor| live(reactor) == 0);
    assert_idle(&reactor);
}

#[test]
fn an_answer_from_a_zone_whose_keys_are_known_needs_no_more_than_its_exchange() {
    static NOTHING: Pool = Pool::new(|| 0);
    let (root, anchor) = spawn_signed("127.0.0.222", "127.0.0.223", 5468);
    let recursor = recursor(vec![root], AMPLE).with_trust_anchors(vec![anchor]);
    let poller = Poller::new().unwrap();
    let mut reactor = Reactor::new(&poller);
    for qname in ["host.test", "alias.test", "missing.test"] {
        start(&mut reactor, &recursor, qname);
        let done = drive(&mut reactor, &recursor);
        let found = &done[0].result.as_ref().expect("해석 성공").message;
        assert!(found.header.authentic_data, "{found:?}");
        reactor.memory.room = Room::of(&NOTHING);
    }
    assert_idle(&reactor);
}
