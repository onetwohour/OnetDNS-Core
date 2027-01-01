use super::*;

use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering::Relaxed;

use onetdns_core::places::Pool;
use onetdns_core::poll::Poller;
use onetdns_core::RateDecision;
use onetdns_proto::Name;
use onetdns_runtime::LaneDisposition;

struct Tokens {
    left: AtomicU32,
}

impl onetdns_core::RateLimiter for Tokens {
    fn check(&self, _: &onetdns_core::ClientInfo) -> RateDecision {
        let take = |left: u32| left.checked_sub(1);
        match self.left.fetch_update(Relaxed, Relaxed, take) {
            Ok(_) => RateDecision::Permit,
            Err(_) => RateDecision::Throttle,
        }
    }

    fn refund(&self, _: &onetdns_core::ClientInfo) {
        self.left.fetch_add(1, Relaxed);
    }
}

fn limited(srv: &mut NativeServer, left: u32) -> Arc<Tokens> {
    let left = AtomicU32::new(left);
    let tokens = Arc::new(Tokens { left });
    srv.set_limiters(vec![tokens.clone()]);
    tokens
}

fn adding(name: &str) -> Message {
    let address = RData::A(Ipv4Addr::new(10, 0, 0, 7));
    let name = Name::from_str(name).unwrap();
    ddns_update(vec![Record::new(name, 60, address)])
}

fn opcode(opcode: u8) -> Message {
    let mut request = q("opcode.test");
    request.header.opcode = opcode;
    request
}

#[test]
fn a_lane_answers_others_while_an_update_waits_for_its_zone() {
    let (store, srv, _file) = ddns_fixture();
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&srv, &poller);
    let ledger = srv.zones.ledger.lock().unwrap();
    let update = adding("late.skip.test");
    assert_eq!(lane.submit(&update), LaneDisposition::Submitted);
    assert_eq!(lane.submit(&opcode(2)), LaneDisposition::Respond);
    assert_eq!(lane.submit(&q("other.test")), LaneDisposition::Submitted);
    lane.run_until(|lane| lane.out.sent.len() == 2);
    assert_eq!(ddns_count(&store, "late.skip.test", RecordType::A), 0);
    drop(ledger);
    lane.finish();
    let answered = lane.out.sent.pop().unwrap().header;
    assert_eq!((answered.opcode, answered.rcode), (5, 0));
    assert_eq!(ddns_count(&store, "late.skip.test", RecordType::A), 1);
}

#[test]
fn an_update_that_waited_follows_the_settings_of_the_zone_it_changes() {
    let (store, srv, _file) = ddns_fixture();
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&srv, &poller);
    let ledger = srv.zones.ledger.lock().unwrap();
    let update = adding("late.skip.test");
    assert_eq!(lane.submit(&update), LaneDisposition::Submitted);
    srv.zones.settings.store(Arc::default());
    drop(ledger);
    lane.finish();
    let rcode = lane.out.sent[0].header.rcode;
    assert_eq!(rcode, ResponseCode::Refused.0);
    assert_eq!(ddns_count(&store, "late.skip.test", RecordType::A), 0);
}

#[test]
fn an_update_without_room_is_tried_again_at_no_cost() {
    static TWO: Pool = Pool::new(|| 2);
    let (store, mut srv, _file) = ddns_fixture();
    let tokens = limited(&mut srv, 2);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&srv, &poller);
    lane.net.limit_to(&TWO);
    assert_eq!(lane.submit(&q("first.test")), LaneDisposition::Submitted);
    let update = adding("added.skip.test");
    assert_eq!(lane.submit(&update), LaneDisposition::Full);
    assert_eq!(tokens.left.load(Relaxed), 1, "미룬 갱신이 토큰을 썼습니다");
    assert!(!lane.lane.has_room());
    lane.finish();
    assert!(lane.lane.has_room());
    assert_eq!(lane.submit(&update), LaneDisposition::Submitted);
    lane.finish();
    assert_eq!(ddns_count(&store, "added.skip.test", RecordType::A), 1);
    assert_eq!(tokens.left.load(Relaxed), 0);
}

#[test]
fn a_refused_update_takes_no_thread() {
    let (_store, srv, _file) = ddns_fixture();
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&srv, &poller);
    let _ledger = srv.zones.ledger.lock().unwrap();
    let stranger = RequestCtx {
        src: "192.0.2.9:5555".parse().unwrap(),
        ..ctx()
    };
    let disposition = lane.submit_from(&adding("no.skip.test"), &stranger);
    assert_eq!(disposition, LaneDisposition::Respond);
    let rcode = lane.out.sent[0].header.rcode;
    assert_eq!(rcode, ResponseCode::Refused.0);
}

#[test]
fn every_opcode_costs_a_token() {
    for (code, granted) in [
        (2, Some(ResponseCode::NotImp)),
        (4, None),
        (5, Some(ResponseCode::Refused)),
        (6, Some(ResponseCode::NotImp)),
    ] {
        let mut srv = server("");
        limited(&mut srv, 1);
        let poller = Poller::new().unwrap();
        let mut lane = TestLane::new(&srv, &poller);
        let mut request = opcode(code);
        request.question.as_mut().unwrap().qtype = RecordType::SOA;
        for expected in [granted, Some(ResponseCode::ServFail)] {
            assert_eq!(lane.submit(&request), LaneDisposition::Respond);
            let answered = lane.out.sent.pop().map(|answer| answer.header.rcode);
            assert_eq!(answered, expected.map(|rcode| rcode.0), "opcode {code}");
        }
    }
}

#[test]
fn a_lane_signs_the_answer_to_a_signed_query() {
    use onetdns_dnssec::tsig;

    let named = |name| tsig::TsigKey::new(Name::from_str(name).unwrap(), vec![7; 32]).unwrap();
    let (key, unknown) = (named("query-key"), named("unknown-key"));
    let srv = server("").with_tsig(vec![key.clone()], false);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&srv, &poller);
    let now = onetdns_core::unix_now();
    let mut signed = q("signed.test");
    let mac = tsig::sign_message(&mut signed, &key, now, None).unwrap();
    assert_eq!(lane.submit(&signed), LaneDisposition::Submitted);
    lane.finish();
    let answer = lane.out.sent.pop().unwrap();
    assert_eq!(answer.answers.len(), 1);
    tsig::verify_message(&answer, &key, now, Some(&mac)).expect("답의 서명");

    let mut stranger = q("signed.test");
    tsig::sign_message(&mut stranger, &unknown, now, None).unwrap();
    assert_eq!(lane.submit(&stranger), LaneDisposition::Respond);
    assert_eq!(lane.out.sent.pop().unwrap().header.rcode, 9);
}

#[test]
fn a_signed_answer_is_cut_to_leave_room_for_its_signature() {
    use onetdns_dnssec::tsig;

    let wide = |request: &Message| {
        let name = &request.asked().name;
        let records: u8 = name.to_string().split('.').next().unwrap().parse().unwrap();
        let address = |last| RData::A(Ipv4Addr::new(192, 0, 2, last));
        let record = |last| Record::new(name.clone(), 60, address(last));
        let mut answer = onetdns_core::test_sockets::answer_for(request, address(1));
        answer.answers = (0..records).map(record).collect();
        answer
    };
    let upstream = onetdns_core::test_sockets::udp_server(([127, 0, 0, 1], 0), wide);
    let key = tsig::TsigKey::new(Name::from_str("query-key").unwrap(), vec![7; 32]).unwrap();
    let srv = server_over("", forwarding_to(upstream)).with_tsig(vec![key.clone()], false);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&srv, &poller);
    let now = onetdns_core::unix_now();
    let ask = |lane: &mut TestLane, records: u8| {
        let mut signed = q(&format!("{records}.wide.test"));
        let mac = tsig::sign_message(&mut signed, &key, now, None).unwrap();
        assert_eq!(lane.submit(&signed), LaneDisposition::Submitted);
        lane.finish();
        lane.out.sent.pop().map(|answer| (answer, mac))
    };
    let mut whole = 0;
    for records in 20..35 {
        let (answer, mac) = ask(&mut lane, records).unwrap();
        tsig::verify_message(&answer, &key, now, Some(&mac)).expect("답의 서명");
        let bytes = answer.try_encode().unwrap().len();
        assert!(
            bytes <= 512,
            "레코드 {records}개의 답이 {bytes}바이트입니다"
        );
        if answer.header.truncated {
            assert!(answer.answers.is_empty() && answer.question.is_some());
        } else {
            assert_eq!(answer.answers.len(), usize::from(records));
            whole = bytes;
        }
    }
    let record = 16;
    assert!((512 - record + 1..=512).contains(&whole), "{whole}");

    lane.writer.limit_to(key.signature_bytes() + 11);
    assert!(
        ask(&mut lane, 1).is_none(),
        "서명을 담을 수 없는 답을 보냈습니다"
    );
}
