use super::*;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::places::Pool;
use onetdns_core::poll::Poller;
use onetdns_core::test_sockets::{answer_for, udp_server};
use onetdns_core::test_time::WAIT;
use onetdns_core::workers::{Closures, Pool as WorkerPool};
use onetdns_core::{BlockResponse, RateDecision, RateLimiter, SnapshotCell};
use onetdns_filter::BlockEngine;
use onetdns_proto::wire::HEADER_LEN;
use onetdns_proto::{
    DnsClass, Edns, Name, RData, Record, RecordType, ResponseCode, EDNS_CLIENT_MAC,
    EDNS_CLIENT_SUBNET, EDNS_COOKIE, EDNS_NSID, EDNS_PADDING,
};
use onetdns_resolver::backend::{Base, Recursion};
use onetdns_resolver::cache::testing::{address, keep, new_address, Upstream, OLD};
use onetdns_resolver::cache::{CacheHandle, CacheLayer, StaleRules};
use onetdns_resolver::chain::Chain;
use onetdns_resolver::testing::{local_recursor, local_recursor_within, over, wait};
use onetdns_runtime::{Transport, SERVER_UDP_MAX};
use onetdns_security::{Cookie, CookieKeeper, IpAcl};

use crate::testing::*;
use crate::CookiePolicy;

const SILENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5399);

fn lane_server(authority: SocketAddr, filter: BlockEngine) -> (NativeServer, CacheHandle) {
    let filter = shared_filter(SnapshotCell::from_pointee(filter));
    let (chain, cache) = recursing_from(authority, filter.clone());
    let server = NativeServer::over(filter, chain, 60);
    (server, cache)
}

fn recursing_from(
    authority: SocketAddr,
    filter: Arc<SnapshotCell<BlockEngine>>,
) -> (Chain, CacheHandle) {
    cached(recursion(local_recursor(authority), Some(filter)))
}

fn cached(recursion: Arc<Recursion>) -> (Chain, CacheHandle) {
    let layer = CacheLayer::new(64, 1, 0, 86_400, 0, 86_400);
    let cache = layer.handle().clone();
    (over(Base::Recurse(recursion), layer).into(), cache)
}

fn no_rules() -> BlockEngine {
    BlockEngine::empty(BlockResponse::NxDomain)
}

fn policy_zone(zone: &str) -> BlockEngine {
    let mut parts = onetdns_filter::EngineParts::default();
    onetdns_filter::parse_rpz_text(zone, &mut parts);
    BlockEngine::new(parts, BlockResponse::NxDomain)
}

fn resolutions(server: &NativeServer) -> usize {
    server.features.load().chains.default_chain().resolving()
}

fn with_options(mut request: Message, options: &[(u16, &[u8])]) -> Message {
    let mut edns = Edns::default();
    for (code, data) in options {
        edns.options.push(*code, data);
    }
    request.edns = Some(edns);
    request
}

fn off_wire(name: &str) -> Message {
    let mut request = q(name);
    request.header.recursion_available = true;
    request
}

fn addresses(answer: &Message) -> Vec<IpAddr> {
    let address = |record: &Record| match &record.rdata {
        RData::A(address) => Some(IpAddr::V4(*address)),
        _ => None,
    };
    answer.answers.iter().filter_map(address).collect()
}

fn on_wire(server: &NativeServer, request: &Message) -> bool {
    let packet = request.try_encode().unwrap();
    let mut out = Writer::with_limit(SERVER_UDP_MAX);
    server.handle_wire(&packet, &ctx(), &mut out, Now::read()) == WireDisposition::Respond
}

#[test]
fn a_dropped_client_gets_no_answer_and_starts_no_resolution() {
    let (server, _) = lane_server(SILENT, no_rules());
    let dropped = vec!["127.0.0.1/32".parse().unwrap()];
    server.set_acl(IpAcl::allow_all().with_drop(dropped));
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&q("ok.example")), LaneDisposition::Respond);
    assert!(lane.out.sent.is_empty(), "버린 클라이언트에게 답했습니다");
    assert_eq!(resolutions(&server), 0);
}

#[test]
fn a_dropped_query_is_not_taken_for_one_there_is_no_room_for() {
    let (server, _) = lane_server(SILENT, no_rules());
    let dropped = vec!["192.0.2.9/32".parse().unwrap()];
    server.set_acl(IpAcl::allow_all().with_drop(dropped));
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    static NONE_LEFT: Pool = Pool::new(|| 0);
    lane.net.limit_to(&NONE_LEFT);
    assert_eq!(lane.submit(&q("only.")), LaneDisposition::Submitted);
    assert_eq!(lane.submit(&q("other.")), LaneDisposition::Full);
    let from = RequestCtx {
        src: "192.0.2.9:5353".parse().unwrap(),
        ..ctx()
    };
    assert_eq!(
        lane.submit_from(&q("dropped."), &from),
        LaneDisposition::Respond,
        "버린 질의를 자리가 날 때까지 다시 묻습니다"
    );
    assert!(lane.out.sent.is_empty());
}

#[test]
fn a_query_waits_with_no_more_than_answers_it() {
    let record = || Record::new(Name::root(), 60, RData::A(Ipv4Addr::LOCALHOST));
    let asked = with_options(q("ok."), &[(EDNS_NSID, &[])]);
    let mut request = asked.clone();
    request.answers.push(record());
    request.authorities.push(record());
    request.additionals.insert(0, record());
    let features = NativeFeatures::default();
    assert!(keep_what_answers(&mut request, &[], &features).is_none());
    assert_eq!(request.try_encode(), asked.try_encode());

    let mut transfer = ask("zone.", RecordType(251));
    transfer.answers.push(record());
    transfer.authorities.push(record());
    assert!(keep_what_answers(&mut transfer, &[], &features).is_none());
    assert_eq!((transfer.answers.len(), transfer.authorities.len()), (0, 1));
}

#[test]
fn a_query_kept_whole_is_counted_whole() {
    let (server, _) = lane_server(SILENT, no_rules());
    let notify = edited(|request| request.header.opcode = 4);
    for (mut request, whole) in [(q("ok."), false), (notify, true)] {
        let wire = request.try_encode().unwrap();
        let under = server.conditions();
        let ctx = ctx();
        let query = LaneQuery {
            asker: Asker {
                src: ctx.src,
                transport: ctx.transport,
                tag: Tag::default(),
            },
            limit: 0,
            identity: None,
            received: Instant::now(),
            raw: keep_what_answers(&mut request, &wire, &under.features),
            request,
            under,
            checked: Checked::Nothing,
        };
        let bytes = query.request.footprint() + if whole { wire.len() } else { 0 };
        assert_eq!(query.bytes(), bytes);
    }
}

fn server_with_local_names() -> NativeServer {
    let (server, _) = lane_server(SILENT, no_rules());
    update_features(&server, |features| {
        features.harden_large_queries = true;
        features.wire.lease_names = Some(lan_lease_scope());
        features.wire.ipset_names = Some(video_names());
    });
    server
}

fn ask(name: &str, qtype: RecordType) -> Message {
    Message::query(7, Name::from_str(name).unwrap(), qtype)
}

fn edited(edit: impl FnOnce(&mut Message)) -> Message {
    let mut request = q("edited.example");
    edit(&mut request);
    request
}

#[test]
fn a_lane_leaves_only_a_transfer_over_a_stream() {
    let server = server_with_local_names();
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let tcp = RequestCtx {
        transport: Transport::Do53Tcp,
        ..ctx()
    };
    let [ixfr, axfr] = [251, 252].map(|qtype| ask("zone.example", RecordType(qtype)));
    for transfer in [&ixfr, &axfr] {
        assert_eq!(lane.submit_from(transfer, &tcp), LaneDisposition::Transfer);
    }

    let padding = [0; MAX_LARGE_QUERY_BYTES];
    let padding = [(onetdns_proto::EDNS_PADDING, &padding[..])];
    let long = with_options(q("long.example"), &padding);
    let notify = edited(|query| query.header.opcode = 4);
    let unknown = edited(|query| query.header.opcode = 2);
    let tsig_first = edited(|query| {
        query.additionals.push(Record {
            name: Name::from_str("client-key").unwrap(),
            rtype: RecordType(250),
            class: DnsClass(255),
            ttl: 0,
            rdata: RData::Unknown(250, vec![1, 2, 3]),
        });
        let last = Record::new(Name::root(), 0, RData::A([192, 0, 2, 1].into()));
        query.additionals.push(last);
    });
    let mut twice = q("twice.example").try_encode().unwrap();
    twice.extend_from_within(HEADER_LEN..);
    twice[4..6].copy_from_slice(&2u16.to_be_bytes());
    let mut broken = q("broken.example").try_encode().unwrap();
    broken.truncate(20);
    use ResponseCode as Rcode;
    for (what, packet, rcode) in [
        ("너무 긴 질의", long.try_encode(), None),
        ("UDP 로 온 IXFR", ixfr.try_encode(), Some(Rcode::Refused)),
        ("UDP 로 온 AXFR", axfr.try_encode(), Some(Rcode::Refused)),
        (
            "영역 없는 NOTIFY",
            notify.try_encode(),
            Some(Rcode::FormErr),
        ),
        ("모르는 opcode", unknown.try_encode(), Some(Rcode::NotImp)),
        ("앞선 TSIG", tsig_first.try_encode(), Some(Rcode::FormErr)),
        ("잘린 질의", Ok(broken), Some(Rcode::FormErr)),
        ("질문 두 개", Ok(twice), Some(Rcode::FormErr)),
    ] {
        lane.out.sent.clear();
        let disposition = lane.submit_packet(&packet.unwrap(), &ctx());
        assert_eq!(disposition, LaneDisposition::Respond, "{what}");
        let answered = lane.out.sent.first().map(|answer| answer.header.rcode);
        assert_eq!(answered, rcode.map(|rcode| rcode.0), "{what}");
    }
}

#[test]
fn a_lane_waits_only_for_what_another_host_must_answer() {
    let server = server_with_local_names();
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let mut signed_any = ask("signed.example", RecordType::ANY);
    let edns = Edns {
        dnssec_ok: true,
        ..Edns::default()
    };
    signed_any.edns = Some(edns);
    let chaos = edited(|query| query.question.as_mut().unwrap().qclass = DnsClass(3));
    let unasked = edited(|query| query.question = None);
    for (what, request, taken) in [
        ("보통 이름", q("ordinary.example"), true),
        ("임대 이름", ask("Printer.lan", RecordType::AAAA), true),
        ("ipset 이름", q("cdn.video.example"), true),
        ("DO 를 켠 ANY", signed_any, true),
        ("최소 ANY", ask("any.example", RecordType::ANY), false),
        ("CHAOS", chaos, false),
        ("질문 없음", unasked, false),
    ] {
        let submitted = lane.submit(&request) == LaneDisposition::Submitted;
        assert_eq!(submitted, taken, "{what}");
    }
}

#[test]
fn options_that_end_at_this_server_share_one_resolution() {
    let (server, _) = lane_server(SILENT, no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    for keeper in [None, Some(Arc::new(CookieKeeper::from_secret(&[3; 16])))] {
        update_features(&server, |features| {
            features.cookies = CookiePolicy {
                keeper,
                strict: false,
            };
        });
        for (code, data) in [
            (EDNS_COOKIE, vec![1; 8]),
            (EDNS_NSID, vec![]),
            (EDNS_CLIENT_MAC, vec![0xaa; 6]),
            (EDNS_PADDING, vec![0; 8]),
        ] {
            let request = with_options(q("option.example"), &[(code, &data)]);
            assert_eq!(lane.submit(&request), LaneDisposition::Submitted, "{code}");
        }
    }
    assert_eq!(
        resolutions(&server),
        1,
        "이 서버에서 끝나는 옵션이 같은 질의를 갈라 놓았습니다"
    );
    let subnet = (EDNS_CLIENT_SUBNET, &[0, 1, 24, 0, 192, 0, 2][..]);
    let subnet = with_options(q("option.example"), &[subnet]);
    assert_eq!(lane.submit(&subnet), LaneDisposition::Submitted);
    assert_eq!(resolutions(&server), 2);
}

#[test]
fn a_client_that_validates_for_itself_is_answered_unvalidated() {
    let authority = spawn_parity_authority();
    let anchor = onetdns_dnssec::Ds {
        key_tag: 1,
        algorithm: 13,
        digest_type: 2,
        digest: vec![0; 32],
    };
    let poller = Poller::new().unwrap();
    for (cd, ignore_cd, answered) in [
        (false, false, false),
        (true, false, true),
        (true, true, false),
    ] {
        let recursor = local_recursor(authority)
            .with_trust_anchors(vec![anchor.clone()])
            .with_ignore_cd(ignore_cd);
        let server = server_over("", Base::Recurse(recursion(recursor, None)));
        let mut request = q("ok.");
        request.header.checking_disabled = cd;
        let blocking = server.handle(&request, &ctx()).unwrap();
        let mut lane = TestLane::new(&server, &poller);
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
        lane.finish();
        let expected = if answered {
            ResponseCode::NoError.0
        } else {
            ResponseCode::ServFail.0
        };
        assert_eq!(
            [blocking.header.rcode, lane.out.sent[0].header.rcode],
            [expected; 2],
            "CD {cd}, ignore_cd {ignore_cd}"
        );
    }
}

#[test]
fn a_query_that_joins_a_resolution_gets_its_own_question_back() {
    let (server, _) = lane_server(spawn_parity_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let asked = [(1, "ok."), (2, "OK.")];
    for (id, name) in asked {
        let query = Message::query(id, Name::from_str(name).unwrap(), RecordType::A);
        assert_eq!(lane.submit(&query), LaneDisposition::Submitted);
    }
    assert_eq!(resolutions(&server), 1);
    lane.finish();
    let sent = &mut lane.out.sent;
    sent.sort_by_key(|answer| answer.header.id);
    for (answer, (id, name)) in sent.iter().zip(asked) {
        let question = answer.asked().name.to_string();
        assert_eq!((answer.header.id, question.as_str()), (id, name));
        assert_eq!(addresses(answer).len(), 1);
    }
    assert_eq!(sent.len(), 2);
}

#[test]
fn a_query_with_ra_or_an_rcode_shares_the_answer_of_a_plain_one() {
    let (server, _) = lane_server(spawn_parity_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let mut odd = q("ok.");
    odd.header.recursion_available = true;
    odd.header.rcode = ResponseCode::NXDomain.0;
    assert_eq!(lane.submit(&odd), LaneDisposition::Submitted);
    lane.finish();
    assert_eq!(lane.submit(&q("ok.")), LaneDisposition::Respond);
    assert_eq!(lane.submit(&odd), LaneDisposition::Respond);
    for answer in &lane.out.sent {
        assert_eq!(answer.header.rcode, ResponseCode::NoError.0);
        assert_eq!(addresses(answer).len(), 1);
    }
}

#[test]
fn a_query_costs_one_token_whichever_path_answers_it() {
    let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));
    let (server, _) = lane_server(SILENT, no_rules());
    server.set_limiters(vec![limiter.clone()]);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let spent = || limiter.0.load(Ordering::Relaxed);

    let mut transfer = q("ok.example");
    transfer.question.as_mut().unwrap().qtype = RecordType(252);
    let tcp = RequestCtx {
        transport: Transport::Do53Tcp,
        ..ctx()
    };
    assert_eq!(lane.submit_from(&transfer, &tcp), LaneDisposition::Transfer);
    assert_eq!(spent(), 0, "넘긴 질의가 레인에서 토큰을 썼습니다");

    update_features(&server, |features| features.inflight_max = 1);
    assert_eq!(lane.submit(&q("ok.example")), LaneDisposition::Submitted);
    assert_eq!(spent(), 1);
    assert_eq!(lane.submit(&q("over.example")), LaneDisposition::Respond);
    assert_eq!(lane.out.sent[0].header.rcode, ResponseCode::ServFail.0);
    assert_eq!(
        resolutions(&server),
        1,
        "max_inflight 에 닿은 레인이 질의를 더 해석했습니다"
    );
    assert_eq!(spent(), 2);
}

#[test]
fn a_stale_answer_does_not_go_on_the_wire_as_the_new_one() {
    let cases = [(true, false), (true, true), (false, false), (false, true)];
    for (old, renewed) in cases {
        let rules = StaleRules {
            window_secs: 60,
            reply_ttl: 30,
            failures_restart_window: false,
            patience: Some(Duration::ZERO),
        };
        let layer = CacheLayer::new(64, 1, 0, 86_400, 0, 86_400).with_renewal(None, Some(rules));
        let layer = over(Upstream::new(new_address), layer);
        let cache = layer.handle().clone();
        let request = q("moved.example");
        let age = Duration::from_secs(if old { 11 } else { 1 });
        keep(&layer, &request, address(&request, 10, OLD), age);
        let server = server_over("", layer);

        let under = server.conditions();
        let log = QueryLog::until_sent(None, Instant::now());
        let reply = wait(async |net| {
            let cx = Cx { net, log: &log };
            let checked = Checked::Nothing;
            server.answer(&cx, &under, checked, &request, &ctx()).await
        });
        if renewed {
            let new = new_address(&request).unwrap();
            let new = onetdns_resolver::outcome::ResolveOutcome::Response(new);
            cache.keep(cache.epoch(), &request, new);
        }
        let mut out = Writer::new();
        let (transport, reply) = (Transport::Do53Udp, reply.unwrap());
        server.write_reply(&request, transport, &reply, under.tag(), &mut out);
        assert_eq!(
            addresses(&Message::parse(&out.buf).unwrap()),
            [IpAddr::V4(OLD)]
        );
        let kept = !old && !renewed;
        assert_eq!(on_wire(&server, &request), kept, "{old}, {renewed}");
    }
}

#[test]
fn a_full_lane_keeps_nothing_of_the_query_and_has_room_once_one_ends() {
    let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));
    let (recorder, stats) = querylog_recorder();
    let (server, _) = lane_server(spawn_parity_authority(), no_rules());
    let server = server.with_recorder(Some(recorder));
    server.set_limiters(vec![limiter.clone()]);
    update_features(&server, |features| features.inflight_max = 8);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert!(lane.lane.has_room());
    assert_eq!(lane.submit(&q("first.")), LaneDisposition::Submitted);
    assert!(lane.lane.has_room());

    static ONE_LEFT: Pool = Pool::new(|| 2);
    lane.net.limit_to(&ONE_LEFT);
    for name in ["first.", "second."] {
        assert_eq!(lane.submit(&q(name)), LaneDisposition::Full, "{name}");
    }
    assert!(
        !lane.lane.has_room(),
        "가득 찬 레인이 자리가 있다고 했습니다"
    );
    assert_eq!(limiter.0.load(Ordering::Relaxed), 1);
    assert_eq!(server.inflight.load(Ordering::Relaxed), 1);

    lane.finish();
    assert_eq!(server.inflight.load(Ordering::Relaxed), 0);
    assert!(lane.lane.has_room());
    assert_eq!(lane.submit(&q("second.")), LaneDisposition::Submitted);
    lane.finish();
    assert_eq!(lane.out.sent.len(), 2);
    server.handle(&q("last."), &ctx()).unwrap();
    wait_for_event(&stats, "last.");
    assert_eq!(stats.recent(8).len(), 3, "거절한 질의를 기록했습니다");
}

#[test]
fn a_full_lane_still_answers_what_is_stored() {
    let (server, _) = lane_server(spawn_parity_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let stored = off_wire("ok.");
    assert_eq!(lane.submit(&stored), LaneDisposition::Submitted);
    lane.finish();
    static NONE_LEFT: Pool = Pool::new(|| 0);
    lane.net.limit_to(&NONE_LEFT);
    assert_eq!(lane.submit(&q("only.")), LaneDisposition::Submitted);
    assert_eq!(lane.submit(&q("other.")), LaneDisposition::Full);
    assert_eq!(lane.submit(&stored), LaneDisposition::Respond);
    assert_eq!(addresses(&lane.out.sent[1]).len(), 1);
}

#[test]
fn a_lane_gives_back_the_room_its_queries_took() {
    static POOL: Pool = Pool::new(|| 64);
    let left = || onetdns_core::places::Room::of(&POOL).fits(28);
    let (server, _) = lane_server(spawn_parity_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    lane.net.limit_to(&POOL);
    for i in 0..9 {
        let name = format!("q{i}.");
        assert_eq!(lane.submit(&q(&name)), LaneDisposition::Submitted, "{name}");
    }
    assert!(!left());
    lane.finish();
    assert!(left(), "끝난 질의의 메모리를 돌려주지 않습니다");
}

fn patience(name: &str) -> Duration {
    match name {
        "dead." => Duration::from_millis(500),
        _ => WAIT,
    }
}

fn parity_server(authority: SocketAddr, parity: Parity, timeout: Duration) -> NativeServer {
    let server = parity_server_with(authority, parity, timeout);
    update_features(&server, |features| {
        features.cookies = CookiePolicy {
            keeper: Some(Arc::new(CookieKeeper::from_secret(&[5; 16]))),
            strict: false,
        };
        features.nsid = Some(b"ns1".to_vec());
    });
    server
}

fn lane_answer(server: &NativeServer, request: &Message) -> Message {
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(server, &poller);
    assert_eq!(lane.submit(request), LaneDisposition::Submitted);
    lane.finish();
    assert_eq!(
        lane.out.sent.len(),
        1,
        "레인 응답이 정확히 하나 나와야 한다"
    );
    lane.out.sent.remove(0)
}

fn shown(server: &NativeServer, mut answer: Message) -> String {
    let features = server.features.load();
    let keeper = features.cookies.keeper.as_ref().unwrap();
    let options = &mut answer.edns.as_mut().unwrap().options;
    let cookie = Cookie::parse(options.get(EDNS_COOKIE).unwrap()).unwrap();
    let issued = keeper.issued(&cookie, ctx().src.ip());
    assert!(issued, "응답에 실은 서버 쿠키가 맞지 않습니다");
    let client = *cookie.client;
    options.set(EDNS_COOKIE, &client);
    format!("{answer:#?}")
}

fn blocking_answer(server: &NativeServer, request: &Message) -> Message {
    let answer = server.handle(request, &ctx()).expect("막힌 채 기다린 답");
    Message::parse(&answer.try_encode().unwrap()).unwrap()
}

#[test]
fn a_lane_answers_what_a_blocking_caller_gets() {
    let authority = spawn_parity_authority();
    for parity in [Parity::Recurse, Parity::Forward] {
        for name in [
            "ok.",
            "nodata.",
            "nx.",
            "alias.",
            "alias2.",
            "extra.",
            "forgedad.",
            "dead.",
            "mixedttl.",
            "servfail.",
            "refused.",
        ] {
            let request = with_options(q(name), &[(EDNS_COOKIE, &[1; 8]), (EDNS_NSID, &[])]);
            let [server, other] =
                [(); 2].map(|()| parity_server(authority, parity, patience(name)));
            let blocking = blocking_answer(&server, &request);
            let lane = lane_answer(&other, &request);
            if parity == Parity::Recurse && name == "alias2." {
                assert_eq!(lane.answers.len(), 3, "2홉 추적의 답 누적이 어긋났다");
            }
            if parity == Parity::Forward && matches!(name, "servfail." | "refused.") {
                let reason = lane.edns.clone().unwrap().ede();
                assert_eq!(
                    reason,
                    Some((22, "reason".to_string())),
                    "{name}: 업스트림이 알린 사유가 사라졌습니다"
                );
            }
            assert_eq!(
                shown(&server, lane),
                shown(&server, blocking),
                "{parity:?} {name}"
            );
        }
    }
}

#[test]
fn a_lane_rewrites_names_like_a_blocking_caller() {
    let authority = spawn_parity_authority();
    let mut request = q("www.google.com");
    let synthesized = [
        "www.google.com",
        "hosted.example",
        "aliased.example",
        "nodata.",
    ];
    for (at, name) in synthesized.into_iter().enumerate() {
        let servers = [0, 1].map(|_| {
            let rules = "192.0.2.77 hosted.example\n||aliased.example^$dnsrewrite=alias2.";
            let filter = onetdns_filter::build_from_str(rules, "", BlockResponse::NxDomain);
            let server = parity_server(authority, Parity::Forward, WAIT);
            server.safe_search.store(true, Ordering::Relaxed);
            server.filter.store(Arc::new(filter));
            update_features(&server, |features| {
                features.dns64_prefix =
                    Some([0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            });
            server
        });
        request.question.as_mut().unwrap().name = Name::from_str(name).unwrap();
        request.question.as_mut().unwrap().qtype = [RecordType::A, RecordType::AAAA][at / 3];
        let request = with_options(request.clone(), &[(EDNS_COOKIE, &[1; 8])]);
        let poller = Poller::new().unwrap();
        let mut lane = TestLane::new(&servers[0], &poller);
        lane.submit(&request);
        lane.finish();
        let blocking = blocking_answer(&servers[1], &request);
        let answer = lane.out.sent.remove(0);
        assert_eq!(
            shown(&servers[0], answer),
            shown(&servers[1], blocking),
            "{name}"
        );
    }
}

fn drain_recent(stats: &onetdns_control::Stats) -> Vec<onetdns_control::QueryEvent> {
    let deadline = Instant::now() + WAIT;
    loop {
        let recent = stats.recent(8);
        if !recent.is_empty() || Instant::now() >= deadline {
            return recent;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_lane_records_what_a_blocking_caller_does() {
    let authority = spawn_parity_authority();
    for (parity, qname) in [Parity::Recurse, Parity::Forward]
        .into_iter()
        .flat_map(|parity| ["ok.", "alias.", "dead.", "servfail."].map(|qname| (parity, qname)))
    {
        let request = q(qname);
        let recording = || parity_server_recording(authority, parity, patience(qname));

        let (server, blocking_stats) = recording();
        assert!(server.handle(&request, &ctx()).is_some());
        let blocking_events = drain_recent(&blocking_stats);

        let (server, lane_stats) = recording();
        let poller = Poller::new().unwrap();
        let mut lane = TestLane::new(&server, &poller);
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
        let waited = Duration::from_millis(5);
        std::thread::sleep(waited);
        lane.finish();
        let lane_events = drain_recent(&lane_stats);

        assert_eq!(blocking_events.len(), 1, "질의당 이벤트 하나");
        assert_eq!(
            lane_events.len(),
            1,
            "레인: 질의당 이벤트 하나여야 한다(0이면 대시보드가 비고, 2면 이중 계상)"
        );
        let (b, l) = (&blocking_events[0], &lane_events[0]);
        let what = |event: &onetdns_control::QueryEvent| {
            format!(
                "{} {:?} {} {} [{}] upstream={} reason={} stage={} detail={} size={} flags={:#x}",
                event.action,
                event.name.as_ref().map(Name::to_string),
                event.qtype.as_str(),
                event.rcode.as_str(),
                event.answers,
                event.upstream,
                event.reason.as_str(),
                event.stage.as_str(),
                event.detail.as_str(),
                event.response_size,
                event.flags,
            )
        };
        assert_eq!(what(l), what(b), "{parity:?} {qname}");
        if qname == "ok." {
            assert_eq!(
                b.upstream,
                authority.to_string(),
                "{parity:?}: 답한 서버를 출처로 남겨야 대조가 의미 있다"
            );
        }
        assert!(b.response_size > 0, "보낸 응답 크기를 남기지 않았다");
        assert!(
            l.latency_us >= waited.as_micros() as u64,
            "레인에서 기다린 시간이 처리시간에서 빠졌습니다"
        );

        let (blocking, lane) = (
            blocking_stats.metrics.snapshot(),
            lane_stats.metrics.snapshot(),
        );
        assert!(
            blocking.avg_latency_ms() > Some(0.0),
            "기준선이 지연을 안 남겼다면 대조가 공허하다"
        );
        assert!(
            lane.avg_latency_ms() > Some(0.0),
            "레인이 지연 지표를 남기지 않았다"
        );
        assert_eq!(
            (lane.cache_lookups, lane.cache_hits),
            (blocking.cache_lookups, blocking.cache_hits),
            "캐시 조회와 적중 계상 불일치"
        );
    }
}

#[test]
fn a_lane_filters_an_answer_by_its_addresses_and_name_servers() {
    let cases: [(&str, fn(&mut NativeFeatures)); 5] = [
        ("32.1.2.0.192.rpz-ip CNAME .", |_| {}),
        ("32.1.0.0.127.rpz-nsip CNAME .", |_| {}),
        ("", |features| features.rebind_protection = true),
        ("", |features| {
            features.bogus_nxdomain =
                onetdns_core::NetIndex::new(&["192.0.2.0/24".parse().unwrap()]);
        }),
        ("", |features| {
            features.recurse_deny_answers =
                onetdns_core::NetIndex::new(&["192.0.2.0/24".parse().unwrap()]);
        }),
    ];
    let poller = Poller::new().unwrap();
    for (at, (zone, change)) in cases.into_iter().enumerate() {
        let (server, _) = lane_server(spawn_parity_authority(), policy_zone(zone));
        update_features(&server, change);
        let mut lane = TestLane::new(&server, &poller);
        let request = q("ok.");
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted, "{at}");
        lane.finish();
        assert_eq!(lane.submit(&request), LaneDisposition::Respond, "{at}");
        let rcodes = lane.out.sent.iter().map(|answer| answer.header.rcode);
        let rcodes: Vec<_> = rcodes.collect();
        assert_eq!(rcodes, [ResponseCode::NXDomain.0; 2], "{at}");
        assert!(!on_wire(&server, &request), "{at}");
    }
}

#[test]
fn a_rule_that_gives_another_name_is_followed_on_the_lane() {
    // The name server rule would hold for a target that has to be resolved too.
    for (trigger, garden) in [
        ("32.1.2.0.192.rpz-ip", ""),
        ("32.1.0.0.127.rpz-nsip", "walled.example A 192.0.2.7"),
    ] {
        let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));
        let (recorder, stats) = querylog_recorder();
        let filter = policy_zone(&format!("{trigger} CNAME walled.example.\n{garden}"));
        let (server, _) = lane_server(spawn_parity_authority(), filter);
        let server = server.with_recorder(Some(recorder));
        server.set_limiters(vec![limiter.clone()]);
        update_features(&server, |features| features.inflight_max = 1);
        let request = off_wire("ok.");
        let poller = Poller::new().unwrap();
        let mut lane = TestLane::new(&server, &poller);
        let walled = RData::Cname(Name::from_str("walled.example").unwrap());
        for (asked, submitted) in [LaneDisposition::Submitted, LaneDisposition::Respond]
            .into_iter()
            .enumerate()
        {
            assert_eq!(lane.submit(&request), submitted, "{trigger}");
            lane.finish();
            let answer = &lane.out.sent[asked];
            assert_eq!(answer.answers[0].rdata, walled, "{trigger}");
            assert_eq!(addresses(answer).len(), 1, "{trigger}");
            assert_eq!(limiter.0.load(Ordering::Relaxed), asked + 1, "토큰");
            assert_eq!(server.inflight.load(Ordering::Relaxed), 0, "max_inflight");
        }
        assert!(!on_wire(&server, &q("ok.")), "{trigger}");
        server.handle(&q("last."), &ctx()).unwrap();
        wait_for_event(&stats, "last.");
        assert_eq!(stats.recent(8).len(), 3, "질의 하나를 여러 번 기록했습니다");
    }
}

#[test]
fn a_lane_answer_does_not_land_in_a_cache_cleared_after_submit() {
    let (server, cache) = lane_server(spawn_parity_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let mut resolve = |name: &str, clear_after_submit: bool, join_after_clear: bool| {
        let request = q(name);
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted, "{name}");
        if clear_after_submit {
            cache.clear();
        }
        if join_after_clear {
            assert_eq!(lane.submit(&request), LaneDisposition::Submitted, "{name}");
        }
        lane.finish();
        let answered = std::mem::take(&mut lane.out.sent).len();
        assert_eq!(answered, 1 + usize::from(join_after_clear), "{name}");
        cache.stored_outcome(&request).is_some()
    };
    assert!(
        resolve("okkept.", false, false),
        "비우지 않았으면 레인의 답이 담겨야 합니다"
    );
    assert!(
        !resolve("okdropped.", true, false),
        "맡긴 뒤에 비운 캐시에 레인의 답이 담겼습니다"
    );
    assert!(
        !resolve("okjoined.", true, true),
        "비우기 전에 시작한 조회의 답을 비운 뒤 합류한 질의가 저장했습니다"
    );
}

#[test]
fn a_lane_answer_carries_the_conditions_it_was_submitted_under() {
    let (server, _) = lane_server(spawn_parity_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let mut resolve = |name: &str, reload_after_submit: fn(&NativeServer)| {
        let request = q(name);
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted, "{name}");
        reload_after_submit(&server);
        lane.finish();
        assert_eq!(std::mem::take(&mut lane.out.sent).len(), 1, "{name}");
        on_wire(&server, &request)
    };
    assert!(
        resolve("okfresh.", |_| {}),
        "같은 세대 안에서 끝난 레인의 답은 wire 항목으로 나가야 합니다"
    );
    assert!(
        !resolve("okstale.", |server| update_features(server, |features| {
            features.wire.epoch += 1
        })),
        "맡긴 뒤 세대가 바뀌었는데 레인의 답이 새 세대의 wire 항목으로 나갔습니다"
    );
    assert!(
        !resolve("okrefiltered.", |server| server
            .filter
            .store(Arc::new(no_rules()))),
        "맡긴 뒤 필터가 바뀌었는데 레인의 답이 새 필터의 wire 항목으로 나갔습니다"
    );
}

#[test]
fn a_lane_blocks_a_name_the_wire_path_did_not_check() {
    let poller = Poller::new().unwrap();
    for (rule, request) in [
        ("||ok.example^", off_wire("ok.example")),
        ("||ok.example^$client=127.0.0.1", q("ok.example")),
    ] {
        let filter = onetdns_filter::build_from_str(rule, "", BlockResponse::NxDomain);
        let (server, _) = lane_server(SILENT, filter);
        let mut lane = TestLane::new(&server, &poller);
        assert_eq!(lane.submit(&request), LaneDisposition::Respond, "{rule}");
        assert_eq!(
            lane.out.sent[0].header.rcode,
            ResponseCode::NXDomain.0,
            "{rule}"
        );
        assert_eq!(resolutions(&server), 0, "{rule}");
    }
}

#[test]
fn a_client_over_its_rate_limit_is_refused_what_is_stored_too() {
    let (server, _) = lane_server(spawn_parity_authority(), no_rules());
    lane_answer(&server, &q("ok."));
    server.set_limiters(vec![Arc::new(AlwaysThrottle)]);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&q("ok.")), LaneDisposition::Respond);
    assert_eq!(lane.out.sent[0].header.rcode, ResponseCode::ServFail.0);
}

#[test]
fn a_lane_keeps_an_answer_for_one_client_off_the_wire_path() {
    let filter = onetdns_filter::build_from_str(
        "||ok.example^$client=~127.0.0.1",
        "",
        BlockResponse::NxDomain,
    );
    let (server, _) = lane_server(spawn_parity_authority(), filter);
    let request = q("ok.example");
    assert_eq!(addresses(&lane_answer(&server, &request)).len(), 1);
    assert!(
        !on_wire(&server, &request),
        "남에게는 막힌 이름의 답이 wire 항목이 됐습니다"
    );
}

#[test]
fn a_lane_counts_the_rule_of_each_query_it_answers_once() {
    let filter = onetdns_filter::build_from_str("@@||ok.example^", "", BlockResponse::NxDomain);
    let (server, _) = lane_server(spawn_parity_authority(), filter.with_hit_tracking(true));
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    for answered in 1..=2 {
        lane.submit(&q("ok.example"));
        lane.finish();
        assert_eq!(lane.out.sent.len(), answered);
        let hits = server.filter.load().top_rule_hits(1)[0].hits;
        assert_eq!(hits, answered as u64);
    }
}

#[test]
fn a_resolution_out_of_time_is_remembered() {
    let filter = shared_filter(SnapshotCell::from_pointee(no_rules()));
    let recursor = local_recursor_within(SILENT, Duration::from_millis(500));
    let (chain, cache) = cached(recursion(recursor, None));
    let server = NativeServer::over(filter, chain, 60);
    let request = q("slow.");
    let answer = lane_answer(&server, &request);
    assert_eq!(answer.header.rcode, ResponseCode::ServFail.0);
    assert!(
        cache.remembers_failure(&request),
        "다음 질의가 다시 기다립니다"
    );
}

#[test]
fn a_lane_hit_puts_the_answer_back_on_the_wire_path_after_a_filter_reload() {
    let (server, _) = lane_server(spawn_parity_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let request = q("ok.");
    assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
    lane.finish();
    server.filter.store(Arc::new(no_rules()));
    assert!(
        !on_wire(&server, &request),
        "대조군이 무효입니다: 옛 필터의 wire 항목이 나갔습니다"
    );
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert!(
        on_wire(&server, &request),
        "레인의 적중이 wire 항목을 되살리지 않아 이 이름은 만료될 때까지 느린 경로로 답합니다"
    );
}

#[test]
fn a_replaced_chain_answers_its_queries_and_goes() {
    let (open, opened) = std::sync::mpsc::channel::<()>();
    let late = udp_server(([127, 0, 0, 1], 0), move |request| {
        let _ = opened.recv_timeout(WAIT);
        parity_answer(request)
    });
    let (server, old_cache) = lane_server(late, no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let replace = || {
        let filter = server.filter.clone();
        let (chain, cache) = recursing_from(spawn_parity_authority(), filter);
        update_features(&server, |features| features.chains = Arc::new(chain.into()));
        cache
    };

    let old_chain = Arc::downgrade(&server.features.load().chains);
    let mut secured = q("old.");
    let mut edns = Edns::default();
    edns.dnssec_ok = true;
    secured.edns = Some(edns);
    for request in [q("old."), secured] {
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
    }
    let new_cache = replace();
    assert_eq!(lane.submit(&q("new.")), LaneDisposition::Submitted);
    lane.run_until(|lane| !lane.out.sent.is_empty());
    assert_eq!(lane.net.recursions().len(), 2);
    drop(open);
    lane.finish();
    let mut answered: Vec<String> = lane
        .out
        .sent
        .iter()
        .map(|answer| answer.asked().name.to_ascii_lower())
        .collect();
    answered.sort();
    assert_eq!(answered, ["new", "old", "old"]);
    assert!(old_cache.stored_outcome(&q("old.")).is_some());
    assert!(
        new_cache.stored_outcome(&q("old.")).is_none(),
        "옛 체인의 답이 새 체인의 캐시에 담겼습니다"
    );
    assert_eq!(
        lane.net.recursions().len(),
        1,
        "쓰고 있는 재귀의 연결만 남아 있어야 합니다"
    );
    assert!(old_chain.upgrade().is_none(), "끝난 체인을 쥐고 있습니다");

    replace();
    lane.finish();
    assert_eq!(
        lane.net.recursions().len(),
        0,
        "쉬는 레인이 바뀐 재귀의 캐시와 연결을 쥐고 있습니다"
    );
}

struct PanickingLimiter(AtomicUsize);

impl RateLimiter for PanickingLimiter {
    fn check(&self, _client: &onetdns_core::ClientInfo) -> RateDecision {
        assert_ne!(self.0.fetch_add(1, Ordering::Relaxed), 1);
        RateDecision::Permit
    }

    fn refund(&self, _client: &onetdns_core::ClientInfo) {}
}

#[test]
fn a_panic_ends_its_query_alone() {
    let (server, _) = lane_server(spawn_parity_authority(), no_rules());
    server.set_limiters(vec![Arc::new(PanickingLimiter(AtomicUsize::new(0)))]);
    update_features(&server, |features| features.inflight_max = 8);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let submitted = LaneDisposition::Submitted;
    assert_eq!(lane.submit(&off_wire("okfirst.")), submitted);
    assert_eq!(
        lane.submit(&off_wire("okpanics.")),
        LaneDisposition::Respond
    );
    assert!(lane.out.sent.is_empty());
    assert_eq!(lane.submit(&off_wire("okthird.")), submitted);
    lane.finish();
    let mut answered: Vec<String> = lane
        .out
        .sent
        .iter()
        .map(|answer| answer.asked().name.to_ascii_lower())
        .collect();
    answered.sort();
    assert_eq!(answered, ["okfirst", "okthird"]);
    assert_eq!(server.inflight.load(Ordering::Relaxed), 0, "max_inflight");
}

#[test]
fn a_panic_while_an_answer_is_written_sends_none_of_it() {
    let (poller, blocking) = (Poller::new().unwrap(), WorkerPool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    let work = std::pin::pin!(async {
        net.out.borrow_mut().buf.push(0);
        panic!("crafted answer")
    });
    assert!(run(&net, work));
    assert!(net.out.borrow().buf.is_empty());
}

fn wide_authority() -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), |request| {
        let address = |last| RData::A(Ipv4Addr::new(192, 0, 2, last));
        let name = &request.asked().name;
        let more = if name.to_ascii_lower() == "wide" {
            40
        } else {
            1
        };
        let mut response = answer_for(request, address(1));
        let record = |last| Record::new(name.clone(), 60, address(last));
        response.answers.extend((2..=more).map(record));
        response.header.authoritative = true;
        response
    })
}

#[test]
fn each_answer_is_cut_to_what_its_own_query_takes() {
    let (server, _) = lane_server(wide_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let tcp = RequestCtx {
        transport: Transport::Do53Tcp,
        ..ctx()
    };
    let wide = q("wide.");
    assert_eq!(lane.submit_from(&wide, &tcp), LaneDisposition::Submitted);
    lane.writer.limit_to(512);
    assert_eq!(lane.submit(&q("short.")), LaneDisposition::Submitted);
    lane.finish();
    let sizes = lane.out.sent.iter().map(|sent| sent.answers.len());
    let mut sizes: Vec<_> = sizes.collect();
    sizes.sort_unstable();
    assert_eq!(sizes, [1, 40]);
}

#[test]
fn a_lane_keeps_an_answer_in_full_and_sends_a_datagram_what_fits() {
    let (server, _) = lane_server(wide_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let tcp = RequestCtx {
        transport: Transport::Do53Tcp,
        ..ctx()
    };
    for (name, records, fits) in [("short.", 1, true), ("wide.", 40, false)] {
        let request = q(name);
        assert_eq!(
            lane.submit_from(&request, &tcp),
            LaneDisposition::Submitted,
            "{name}"
        );
        lane.finish();
        assert_eq!(on_wire(&server, &request), fits, "{name}");
        assert_eq!(
            lane.submit_from(&request, &tcp),
            LaneDisposition::Respond,
            "{name}"
        );
        assert_eq!(on_wire(&server, &request), fits, "{name}");
        let answers = std::mem::take(&mut lane.out.sent);
        let shapes: Vec<_> = answers
            .iter()
            .map(|answer| (answer.header.truncated, answer.answers.len()))
            .collect();
        assert_eq!(shapes, [(false, records); 2], "{name}");
    }
    assert_eq!(lane.submit(&q("wide.")), LaneDisposition::Respond);
    assert!(
        lane.out.sent[0].header.truncated,
        "512바이트를 넘는 답을 EDNS 없는 UDP 로 그대로 내보냈습니다"
    );
}

#[test]
fn clients_of_every_udp_size_share_one_answer() {
    let sizes = [512, SERVER_UDP_MAX as u16, 4096];
    let asking = |size| {
        let mut request = q("wide.");
        let edns = Edns {
            udp_payload: size,
            ..Edns::default()
        };
        request.edns = Some(edns);
        request
    };
    let check = |answer: Message, size| {
        let whole = size != 512;
        assert_eq!(answer.header.truncated, !whole, "{size}");
        assert_eq!(answer.answers.len() == 40, whole, "{size}");
    };
    for first in sizes {
        let (server, _) = lane_server(wide_authority(), no_rules());
        let poller = Poller::new().unwrap();
        let mut lane = TestLane::new(&server, &poller);
        assert_eq!(lane.submit(&asking(first)), LaneDisposition::Submitted);
        lane.finish();
        check(lane.out.sent.pop().unwrap(), first);
        for size in sizes {
            assert_eq!(lane.submit(&asking(size)), LaneDisposition::Respond);
            check(lane.out.sent.pop().unwrap(), size);
        }
    }

    let (server, _) = lane_server(SILENT, no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    for size in sizes {
        assert_eq!(lane.submit(&asking(size)), LaneDisposition::Submitted);
    }
    assert_eq!(resolutions(&server), 1);
}

fn spawn_cloaking_authority() -> SocketAddr {
    let tracker = Name::from_str("tracker.evil.example").unwrap();
    udp_server(([127, 0, 0, 1], 0), move |request| {
        let rdata = if request.asked().name.eq_ignore_case(&tracker) {
            RData::A(Ipv4Addr::new(203, 0, 113, 9))
        } else {
            RData::Cname(tracker.clone())
        };
        let mut response = answer_for(request, rdata);
        response.header.authoritative = true;
        response
    })
}

#[test]
fn a_lane_blocks_an_answer_whose_alias_is_blocked() {
    let rules = "||tracker.evil.example^";
    let filter = onetdns_filter::build_from_str(rules, "", BlockResponse::ZeroIp);
    let (server, _) = lane_server(spawn_cloaking_authority(), filter);
    update_features(&server, |features| features.recursion_offered = true);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let request = with_options(q("cdn.publisher.example"), &[]);
    assert_eq!(
        lane.submit(&request),
        LaneDisposition::Submitted,
        "질의 이름 자체는 허용이라 레인이 해석해야 합니다"
    );
    lane.finish();
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert_eq!(lane.out.sent.len(), 2);
    for answer in &lane.out.sent {
        assert_eq!(
            addresses(answer),
            [Ipv4Addr::UNSPECIFIED],
            "클로킹 CNAME 대상이 차단이면 답이 아니라 차단 응답이 나가야 한다"
        );
        assert!(
            answer.edns.is_some() && answer.header.recursion_available,
            "차단 응답이 다른 응답처럼 OPT와 RA를 갖추지 않았습니다"
        );
    }
    assert!(
        !on_wire(&server, &request),
        "차단 응답이 wire 항목이 됐습니다"
    );
}

#[test]
fn a_lane_answers_nothing_when_the_alias_has_noresponse() {
    let rules = "||tracker.evil.example^$dnsrewrite=NORESPONSE";
    let filter = onetdns_filter::build_from_str(rules, "", BlockResponse::NxDomain);
    let (recorder, stats) = querylog_recorder();
    let (server, _) = lane_server(spawn_cloaking_authority(), filter);
    let server = server.with_recorder(Some(recorder));
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let request = q("cdn.publisher.example");
    assert_eq!(
        lane.submit(&request),
        LaneDisposition::Submitted,
        "질의 이름 자체는 허용이라 레인이 해석해야 합니다"
    );
    lane.finish();
    assert_eq!(lane.out.silent, 1, "답이 없다고 알리지 않았습니다");
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert!(
        lane.out.sent.is_empty(),
        "별칭 뒤에 숨은 무응답 이름에 레인이 답했습니다"
    );
    let event = wait_for_event(&stats, "cdn.publisher.example.");
    assert_eq!((event.action, event.rcode.as_str()), ("blocked", "DROPPED"));
}

#[test]
fn what_held_a_burst_of_queries_is_given_back_after_it() {
    const BURST: usize = 64;
    let server = parity_server(SILENT, Parity::Forward, WAIT);
    let poller = Poller::new().unwrap();
    let mut lane = ServerLane {
        server: &server,
        under: None,
        net: Rc::new(LaneNet::new(&poller, &server.blocking)),
        start: |_: LaneQuery| std::future::ready(()),
        tasks: Vec::with_capacity(BURST),
        free: Vec::with_capacity(BURST),
        waiting: 0,
        spare: (0..BURST)
            .map(|_| Box::pin(None::<std::future::Ready<()>>))
            .collect(),
    };
    lane.trim(BURST);
    assert_eq!(
        lane.spare.len(),
        BURST,
        "다음 라운드가 쓸 것을 돌려줬습니다"
    );
    let kept = |lane: &ServerLane<_, _>| lane.tasks.capacity().min(lane.free.capacity());
    assert_eq!(kept(&lane), BURST);
    lane.trim(1);
    assert!(lane.tasks.capacity().max(lane.free.capacity()) <= 8);
    assert!(
        lane.spare.len() <= 4,
        "{}개를 쥐고 있습니다",
        lane.spare.len()
    );
}
