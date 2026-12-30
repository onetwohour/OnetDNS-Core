use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use onetdns_core::test_sockets::udp_server;
use onetdns_core::upstream::Pool;
use onetdns_core::{BlockResponse, SnapshotCell};
use onetdns_filter::SharedFilter;
use onetdns_proto::{Name as ApName, RData as ApRData, Record as ApRecord, ResponseCode};
use onetdns_recurse::Recursor;
use onetdns_runtime::{process_datagram, Handler, Transport, SERVER_UDP_MAX};
use onetdns_security::{CookieKeeper, IpAcl};

use crate::cache::wire::WireEntryFactory;
use crate::cache::CacheHandle;
use crate::native::testing::*;
use crate::native::{CookiePolicy, Resolver, OPT_COOKIE, OPT_NSID};
use crate::testing::answer_for;

/// Nothing answers there.
const SILENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5399);

/// A server whose lane recurses from `authority`, and the cache behind it. The synchronous path
/// answers 1.2.3.4 to every name.
fn lane_server(authority: SocketAddr, filter: BlockEngine) -> (NativeServer, CacheHandle) {
    let (backend, cache) = fixed_answer_cache();
    let filter = shared_filter(SnapshotCell::from_pointee(filter));
    let server = NativeServer::new(
        filter.clone(),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_wire_fast_path(Some((WireEntryFactory::new(0, 86_400), cache.clone())))
    .with_reactor_lane_runtime(Some(recursing_from(authority, filter)), cache.clone());
    (server, cache)
}

fn recursing_from(authority: SocketAddr, filter: Arc<SharedFilter>) -> NativeBackend {
    let recursor = Recursor::new(vec![authority], Duration::from_millis(500))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    NativeBackend::Recurse(recursion(recursor, Some(filter)))
}

fn no_rules() -> BlockEngine {
    BlockEngine::empty(BlockResponse::NxDomain)
}

fn policy_zone(zone: &str) -> BlockEngine {
    let mut parts = onetdns_filter::EngineParts::default();
    onetdns_filter::parse_rpz_text(zone, &mut parts);
    BlockEngine::new(parts, BlockResponse::NxDomain)
}

/// How many of the queries in flight started a resolution. The others joined one.
fn resolutions(lane: &TestLane) -> usize {
    let generations = lane.lane.generations.iter();
    generations
        .flat_map(|generation| generation.clients.values())
        .filter(|client| client.query.epoch.is_some())
        .count()
}

fn with_options(mut request: Message, options: &[(u16, &[u8])]) -> Message {
    let mut edns = Edns::default();
    for (code, data) in options {
        edns.options.push((*code, data.to_vec()));
    }
    request.additionals.push(edns.try_to_record().unwrap());
    request
}

fn addresses(answer: &Message) -> Vec<IpAddr> {
    let address = |record: &ApRecord| match &record.rdata {
        ApRData::A(address) => Some(IpAddr::V4(*address)),
        _ => None,
    };
    answer.answers.iter().filter_map(address).collect()
}

/// Whether the wire path answers `request` without the lane.
fn on_wire(server: &NativeServer, request: &Message) -> bool {
    let packet = request.try_encode().unwrap();
    let mut out = Writer::with_limit(SERVER_UDP_MAX);
    server.handle_wire_local(&packet, &ctx(), &mut out, Now::read()) == WireDisposition::Respond
}

#[test]
/// The lane keeps on one thread only exchanges it can drive: recursion, and forwarding straight to
/// upstreams in plain DNS, over TLS or over QUIC. Split resolution picks its resolver by name,
/// which the lane does not.
fn the_lane_takes_a_resolver_only_where_it_can_drive_it() {
    use onetdns_config::BackendKind;
    use onetdns_forward::Upstream;

    let local = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let plain = Arc::new(Forwarder::new(vec![local(5399)], Duration::from_secs(1)));
    let quic = Arc::new(Forwarder::with_upstreams(
        vec![
            Upstream::doq(local(853), "dns.test"),
            Upstream::doh3(local(443), "dns.test", "/dns-query"),
        ],
        Duration::from_secs(1),
    ));
    let over_tcp = Arc::new(Forwarder::with_upstreams(
        vec![
            Upstream::udp(local(5399)),
            Upstream::dot(local(853), "dns.test"),
            Upstream::doh(local(443), "dns.test", "/dns-query"),
        ],
        Duration::from_secs(1),
    ));
    let dnscrypt = Arc::new(Forwarder::with_upstreams(
        vec![
            Upstream::udp(local(5399)),
            Upstream::dnscrypt(local(5443), "2.dnscrypt-cert.dns.test", [0; 32], None),
        ],
        Duration::from_secs(1),
    ));
    let recursor = Recursor::new(vec![local(5399)], Duration::from_secs(1));
    let recursion = recursion(recursor, None);
    let of = |backend, forwarder: &Arc<Forwarder>| {
        NativeBackend::for_lane(backend, Some(recursion.clone()), Some(forwarder.clone()))
    };
    for forwarder in [&plain, &quic, &over_tcp] {
        assert!(matches!(
            of(BackendKind::Forward, forwarder),
            Some(NativeBackend::Forward(taken)) if Arc::ptr_eq(&taken, forwarder)
        ));
    }
    assert!(
        of(BackendKind::Forward, &dnscrypt).is_none(),
        "DNSCrypt 업스트림이 섞인 포워더는 레인이 몰 수 없다"
    );
    assert!(matches!(
        of(BackendKind::Recurse, &dnscrypt),
        Some(NativeBackend::Recurse(taken)) if Arc::ptr_eq(&taken, &recursion)
    ));
    assert!(of(BackendKind::Split, &plain).is_none());
}

#[test]
fn a_lane_leaves_dropped_clients_to_the_sync_path() {
    let (mut server, _) = lane_server(SILENT, no_rules());
    let dropped = vec!["127.0.0.1/32".parse().unwrap()];
    server.acl = Arc::new(IpAcl::allow_all().with_drop(dropped));
    let poller = Poller::new().unwrap();
    assert_eq!(
        TestLane::new(&server, &poller).submit(&q("ok.example")),
        LaneDisposition::Fallback,
        "버린 클라이언트의 질의를 레인이 맡았습니다"
    );
}

#[test]
/// Otherwise answers would go out as if the feature did not exist. Which settings close the gate is
/// checked by the config key table tests.
fn a_lane_leaves_every_query_under_a_closed_gate_or_safe_search() {
    let poller = Poller::new().unwrap();
    let submit = |server| TestLane::new(server, &poller).submit(&q("ok.example"));
    let (server, _) = lane_server(SILENT, no_rules());
    assert_eq!(
        submit(&server),
        LaneDisposition::Submitted,
        "대조군이 무효입니다: 닫지 않으면 레인이 맡아야 합니다"
    );
    server.safe_search.store(true, Ordering::Relaxed);
    assert_eq!(submit(&server), LaneDisposition::Fallback);
    server.safe_search.store(false, Ordering::Relaxed);
    update_features(&server, |features| features.lanes.reactor = false);
    assert_eq!(submit(&server), LaneDisposition::Fallback);
}

#[test]
fn a_lane_leaves_what_a_layer_above_the_cache_answers() {
    let (server, _) = lane_server(SILENT, no_rules());
    update_features(&server, |features| {
        features.ddr_enabled = true;
        features.harden_large_queries = true;
        features.lease_names = Some(lan_lease_scope());
        features.ipset_names = Some(video_names());
    });
    let ask = |name: &str, qtype| Message::query(7, ApName::from_str(name).unwrap(), qtype);
    let edit = |edit: fn(&mut Message)| {
        let mut request = q("edited.example");
        edit(&mut request);
        request
    };
    let padding = [0; MAX_LARGE_QUERY_BYTES];
    let long = with_options(
        q("long.example"),
        &[(onetdns_proto::EDNS_PADDING, &padding)],
    );
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    for (what, request) in [
        ("너무 긴 질의", long),
        ("임대 이름", ask("Printer.lan", RecordType::AAAA)),
        (
            "임대 주소의 역방향 이름",
            ask("9.1.168.192.in-addr.arpa", RecordType::PTR),
        ),
        ("ipset 이름", ask("cdn.video.example", RecordType::A)),
        ("DDR 이름", ask("_DNS.Resolver.ARPA", RecordType::A)),
        ("최소 ANY", ask("any.example", RecordType::ANY)),
        ("IXFR", ask("zone.example", RecordType(251))),
        ("AXFR", ask("zone.example", RecordType(252))),
        (
            "CHAOS",
            edit(|query| query.questions[0].qclass = DnsClass(3)),
        ),
        ("NOTIFY", edit(|query| query.header.opcode = 4)),
        (
            "질문 두 개",
            edit(|query| query.questions.push(query.questions[0].clone())),
        ),
        (
            "마지막이 아닌 TSIG",
            edit(|query| {
                query.additionals.push(ApRecord {
                    name: ApName::from_str("client-key").unwrap(),
                    rtype: RecordType(250),
                    class: DnsClass(255),
                    ttl: 0,
                    rdata: ApRData::Unknown(250, vec![1, 2, 3]),
                });
                let opt = Edns::default().try_to_record().unwrap();
                query.additionals.push(opt);
            }),
        ),
        (
            "모르는 EDNS 버전",
            edit(|query| {
                let edns = Edns {
                    version: 1,
                    ..Edns::default()
                };
                query.additionals.push(edns.try_to_record().unwrap());
            }),
        ),
    ] {
        assert_eq!(
            lane.submit(&request),
            LaneDisposition::Fallback,
            "레인이 맡았습니다: {what}"
        );
    }

    let mut signed_any = ask("signed.example", RecordType::ANY);
    let edns = Edns {
        dnssec_ok: true,
        ..Edns::default()
    };
    signed_any.additionals.push(edns.try_to_record().unwrap());
    for (what, request) in [
        ("보통 이름", q("ordinary.example")),
        ("DO 를 켠 ANY", signed_any),
    ] {
        assert_eq!(
            lane.submit(&request),
            LaneDisposition::Submitted,
            "레인이 맡지 않았습니다: {what}"
        );
    }
}

#[test]
/// The server answers these options itself. Any other changes what upstreams answer.
fn a_lane_takes_a_query_whose_options_end_at_this_server() {
    let (server, _) = lane_server(SILENT, no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    for keeper in [None, Some(Arc::new(CookieKeeper::from_secret(&[3; 16])))] {
        let cookies = keeper.is_some();
        update_features(&server, |features| {
            features.cookies = CookiePolicy {
                keeper,
                strict: false,
            };
        });
        for (code, data, taken) in [
            (OPT_COOKIE, vec![1; 8], true),
            (OPT_COOKIE, vec![1; 9], !cookies),
            (OPT_NSID, vec![], true),
            (onetdns_proto::EDNS_CLIENT_MAC, vec![0xaa; 6], true),
            (onetdns_proto::EDNS_PADDING, vec![0; 8], true),
            (8, vec![0, 1, 24, 0, 192, 0, 2], false),
            (65_002, vec![], false),
        ] {
            let request = with_options(q("option.example"), &[(code, &data)]);
            let expected = if taken {
                LaneDisposition::Submitted
            } else {
                LaneDisposition::Fallback
            };
            assert_eq!(
                lane.submit(&request),
                expected,
                "옵션 {code}, 길이 {}, 쿠키 {cookies}",
                data.len()
            );
        }
    }
    assert_eq!(
        resolutions(&lane),
        1,
        "이 서버에서 끝나는 옵션이 같은 질의를 갈라 놓았습니다"
    );
}

#[test]
/// The root has no keys to match the anchor, so nothing it answers validates.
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
        let recursor = Recursor::new(vec![authority], Duration::from_secs(2))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()])
            .with_trust_anchors(vec![anchor.clone()])
            .with_ignore_cd(ignore_cd);
        let backend = NativeBackend::Recurse(recursion(recursor, None));
        let mut request = q("ok.");
        request.header.checking_disabled = cd;
        let Ok((sync, _)) = backend.resolve_outcome(&request).into_answer() else {
            panic!("CD {cd}: 동기 경로가 답하지 못했습니다");
        };
        let (server, cache) = lane_server(SILENT, no_rules());
        let server = server.with_reactor_lane_runtime(Some(backend), cache);
        let mut lane = TestLane::new(&server, &poller);
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
        lane.finish();
        let expected = if answered {
            ResponseCode::NoError.0
        } else {
            ResponseCode::ServFail.0
        };
        assert_eq!(
            [sync.header.rcode, lane.out.sent[0].header.rcode],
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
        let query = Message::query(id, ApName::from_str(name).unwrap(), RecordType::A);
        assert_eq!(lane.submit(&query), LaneDisposition::Submitted);
    }
    assert_eq!(resolutions(&lane), 1);
    lane.finish();
    let sent = &mut lane.out.sent;
    sent.sort_by_key(|answer| answer.header.id);
    for (answer, (id, name)) in sent.iter().zip(asked) {
        let question = answer.questions[0].name.to_string();
        assert_eq!((answer.header.id, question.as_str()), (id, name));
        assert_eq!(addresses(answer).len(), 1);
    }
    assert_eq!(sent.len(), 2);
}

#[test]
/// Neither means anything in a query, and split by them the cache would ask upstream again.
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
    let (mut server, cache) = lane_server(SILENT, no_rules());
    server.rate_limiters = vec![limiter.clone()];
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let held = || limiter.0.load(Ordering::Relaxed);

    server.safe_search.store(true, Ordering::Relaxed);
    assert_eq!(lane.submit(&q("ok.example")), LaneDisposition::Fallback);
    assert_eq!(
        held(),
        0,
        "동기 경로로 넘기는 질의가 레인에서 토큰을 썼습니다"
    );
    server.safe_search.store(false, Ordering::Relaxed);

    update_features(&server, |features| features.inflight_max = 1);
    assert_eq!(lane.submit(&q("ok.example")), LaneDisposition::Submitted);
    assert_eq!(held(), 1);
    assert_eq!(
        lane.submit(&q("over.example")),
        LaneDisposition::Fallback,
        "max_inflight 에 닿은 레인이 질의를 더 맡았습니다"
    );
    assert_eq!(held(), 1);

    // Without an upstream the engine turns the query away, after the lane has charged for it.
    let nowhere = Forwarder::new(vec![], Duration::from_secs(1));
    let runtime = LaneRuntime {
        factory: None,
        cache,
        resolver: Some(NativeBackend::forward(nowhere)),
    };
    update_features(&server, |features| {
        features.inflight_max = 0;
        features.lane_runtime = Some(Arc::new(runtime));
    });
    assert_eq!(lane.submit(&q("ok.example")), LaneDisposition::Fallback);
    assert_eq!(held(), 1, "엔진이 거절한 질의의 토큰을 돌려주지 않았습니다");
}

#[test]
fn a_full_lane_keeps_nothing_of_the_query_and_has_room_once_one_ends() {
    let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));
    let (mut server, _) = lane_server(spawn_parity_authority(), no_rules());
    server.rate_limiters = vec![limiter.clone()];
    update_features(&server, |features| features.inflight_max = 8);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert!(lane.lane.has_room());
    assert_eq!(lane.submit(&q("first.")), LaneDisposition::Submitted);
    assert!(lane.lane.has_room());

    static ONE_LEFT: Pool = Pool::new(|| 2);
    lane.lane.generations[0].room = Room::of(&ONE_LEFT);
    assert!(
        !lane.lane.has_room(),
        "가득 찬 레인이 자리가 있다고 했습니다"
    );
    for name in ["first.", "second."] {
        assert_eq!(lane.submit(&q(name)), LaneDisposition::Full, "{name}");
    }
    assert_eq!(limiter.0.load(Ordering::Relaxed), 1);
    assert_eq!(server.inflight.load(Ordering::Relaxed), 1);

    lane.finish();
    assert_eq!(server.inflight.load(Ordering::Relaxed), 0);
    assert!(lane.lane.has_room());
    assert_eq!(lane.submit(&q("second.")), LaneDisposition::Submitted);
    lane.finish();
    assert_eq!(lane.out.sent.len(), 2);
}

#[test]
fn a_lane_gives_back_the_room_its_queries_took() {
    static POOL: Pool = Pool::new(|| 64);
    // Out of reach while the lane keeps the room nine queries took.
    let left = || Room::of(&POOL).fits(28);
    let (server, _) = lane_server(spawn_parity_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&q("first.")), LaneDisposition::Submitted);
    lane.finish();
    lane.lane.generations[0].room = Room::of(&POOL);
    for i in 0..9 {
        let name = format!("q{i}.");
        assert_eq!(lane.submit(&q(&name)), LaneDisposition::Submitted, "{name}");
    }
    assert!(!left());
    lane.finish();
    assert!(left(), "끝난 질의의 메모리를 돌려주지 않습니다");
}

fn parity_server(authority: SocketAddr, parity: Parity, with_lane: bool) -> NativeServer {
    let server = parity_server_with(authority, parity, with_lane, None);
    update_features(&server, |features| {
        features.cookies = CookiePolicy {
            keeper: Some(Arc::new(CookieKeeper::from_secret(&[5; 16]))),
            strict: false,
        };
        features.nsid = Some(b"ns1".to_vec());
    });
    server
}

/// What the client gets for `request`, which the lane must take.
fn lane_answer(server: &NativeServer, request: &Message) -> Message {
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(server, &poller);
    assert_eq!(
        lane.submit(request),
        LaneDisposition::Submitted,
        "레인이 받아야 대조가 의미 있다. Fallback이면 게이트가 막은 것"
    );
    lane.finish();
    assert_eq!(
        lane.out.sent.len(),
        1,
        "레인 응답이 정확히 하나 나와야 한다"
    );
    lane.out.sent.remove(0)
}

/// `answer` in full, but for its server cookie, which holds the time it was made.
fn shown(server: &NativeServer, mut answer: Message) -> String {
    let features = server.features.load();
    let keeper = features.cookies.keeper.as_ref().unwrap();
    let mut opts = answer.additionals.iter_mut();
    let opt = opts
        .find(|record| record.rtype == RecordType::OPT)
        .expect("응답에 OPT 가 없습니다");
    let mut edns = Edns::from_record(opt).unwrap();
    let mut options = edns.options.iter_mut();
    let (_, cookie) = options
        .find(|(code, _)| *code == OPT_COOKIE)
        .expect("응답에 COOKIE 가 없습니다");
    let check = keeper.parse_and_validate(cookie, ctx().src.ip()).unwrap();
    assert!(check.valid, "응답에 실은 서버 쿠키가 맞지 않습니다");
    cookie.truncate(8);
    *opt = edns.try_to_record().unwrap();
    format!("{answer:#?}")
}

#[test]
/// Otherwise answers would depend on which path took the query.
fn lane_answers_match_the_sync_path() {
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
            let request = with_options(q(name), &[(OPT_COOKIE, &[1; 8]), (OPT_NSID, &[])]);
            let server = parity_server(authority, parity, false);
            let sync = server.handle(&request, &ctx()).expect("동기 응답");
            let sync = Message::parse(&sync.try_encode().unwrap()).unwrap();
            let lane = lane_answer(&parity_server(authority, parity, true), &request);
            if parity == Parity::Recurse && name == "alias2." {
                assert_eq!(lane.answers.len(), 3, "2홉 추적의 답 누적이 어긋났다");
            }
            if parity == Parity::Forward && matches!(name, "servfail." | "refused.") {
                let reason = lane.opt().and_then(Edns::from_record).unwrap().ede();
                assert_eq!(
                    reason,
                    Some((22, "reason".to_string())),
                    "{name}: 업스트림이 알린 사유가 사라졌습니다"
                );
            }
            assert_eq!(
                shown(&server, lane),
                shown(&server, sync),
                "{parity:?} {name}"
            );
        }
    }
}

fn drain_recent(stats: &onetdns_control::Stats) -> Vec<onetdns_control::QueryEvent> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let recent = stats.recent(8);
        if !recent.is_empty() || Instant::now() >= deadline {
            return recent;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_lane_records_query_events_like_the_sync_path() {
    let authority = spawn_parity_authority();
    for (parity, qname) in [Parity::Recurse, Parity::Forward]
        .into_iter()
        .flat_map(|parity| ["ok.", "alias.", "dead.", "servfail."].map(|qname| (parity, qname)))
    {
        let request = q(qname);

        let (sync_server, sync_stats) = parity_server_recording(authority, parity, false);
        let mut w = Writer::new();
        let responded = sync_server.respond(
            &request,
            &ctx(),
            Instant::now(),
            &mut onetdns_runtime::Datagram::new(&request, &mut w),
        );
        assert!(responded, "동기 응답");
        let sync_events = drain_recent(&sync_stats);

        let (lane_server, lane_stats) = parity_server_recording(authority, parity, true);
        let poller = Poller::new().unwrap();
        let mut lane = TestLane::new(&lane_server, &poller);
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
        let waited = Duration::from_millis(5);
        std::thread::sleep(waited);
        lane.finish();
        let lane_events = drain_recent(&lane_stats);

        assert_eq!(sync_events.len(), 1, "동기: 질의당 이벤트 하나");
        assert_eq!(
            lane_events.len(),
            1,
            "레인: 질의당 이벤트 하나여야 한다(0이면 대시보드가 비고, 2면 이중 계상)"
        );
        let (s, l) = (&sync_events[0], &lane_events[0]);
        let what = |event: &onetdns_control::QueryEvent| {
            format!(
                "{} {:?} {} {} [{}] upstream={} reason={} stage={} detail={} size={} flags={:#x}",
                event.action,
                event.name.as_ref().map(ApName::to_string),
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
        assert_eq!(
            what(l),
            what(s),
            "{parity:?} {qname}: 레인 이벤트가 동기 경로와 다르다"
        );
        if qname == "ok." {
            assert_eq!(
                s.upstream,
                authority.to_string(),
                "{parity:?}: 답한 서버를 출처로 남겨야 대조가 의미 있다"
            );
        }
        assert!(
            s.response_size > 0,
            "동기 경로가 보낸 응답 크기를 남기지 않았다"
        );
        assert!(
            l.latency_us >= waited.as_micros() as u64,
            "레인에서 기다린 시간이 처리시간에서 빠졌습니다"
        );

        let (sync, lane) = (sync_stats.metrics.snapshot(), lane_stats.metrics.snapshot());
        assert!(
            sync.avg_latency_ms() > Some(0.0),
            "동기 기준선이 지연을 안 남겼다면 대조가 공허하다"
        );
        assert!(
            lane.avg_latency_ms() > Some(0.0),
            "레인이 지연 지표를 남기지 않았다"
        );
        assert_eq!(
            (lane.cache_lookups, lane.cache_hits),
            (sync.cache_lookups, sync.cache_hits),
            "캐시 조회와 적중 계상 불일치"
        );
    }
}

#[test]
/// The authority is at 127.0.0.1, and the addresses it gives are private ones of 192.0.2.0/24.
fn a_lane_filters_an_answer_by_its_addresses_and_name_servers() {
    let cases: [(&str, fn(&mut NativeFeatures)); 5] = [
        ("32.1.2.0.192.rpz-ip CNAME .", |_| {}),
        ("32.1.0.0.127.rpz-nsip CNAME .", |_| {}),
        ("", |features| features.rebind_protection = true),
        ("", |features| {
            features.bogus_nxdomain = vec!["192.0.2.0/24".parse().unwrap()];
        }),
        ("", |features| {
            features.recurse_deny_answers = vec!["192.0.2.0/24".parse().unwrap()];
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
        // The answer is kept as it was resolved, and filtered again on its way out.
        assert_eq!(lane.submit(&request), LaneDisposition::Respond, "{at}");
        let rcodes = lane.out.sent.iter().map(|answer| answer.header.rcode);
        let rcodes: Vec<_> = rcodes.collect();
        assert_eq!(rcodes, [ResponseCode::NXDomain.0; 2], "{at}");
        assert!(!on_wire(&server, &request), "{at}");
    }
}

#[test]
/// Only the synchronous path can resolve that name. It checks, counts and records the query as any
/// other and finds the answer kept: the one it would resolve itself, 1.2.3.4, meets no rule.
fn a_query_a_rule_gives_another_name_is_handed_over_as_it_came() {
    for trigger in ["32.1.2.0.192.rpz-ip", "32.1.0.0.127.rpz-nsip"] {
        let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));
        let (recorder, stats) = querylog_recorder();
        let filter = policy_zone(&format!("{trigger} CNAME walled.example."));
        let (server, _) = lane_server(spawn_parity_authority(), filter);
        let mut server = server.with_recorder(Some(recorder));
        server.rate_limiters = vec![limiter.clone()];
        update_features(&server, |features| features.inflight_max = 1);
        let request = with_options(q("ok."), &[(OPT_NSID, &[])]);
        let poller = Poller::new().unwrap();
        let mut lane = TestLane::new(&server, &poller);
        let before = Instant::now();
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
        let after = Instant::now();
        lane.finish();
        assert!(
            lane.out.sent.is_empty(),
            "레인이 끝내지 못한 질의에 답했습니다"
        );
        let [(asker, packet, received)] = lane.out.held.as_slice() else {
            panic!("질의 하나를 한 번 넘겨야 합니다: {}", lane.out.held.len());
        };
        assert_eq!((asker.src, asker.transport), (ctx().src, ctx().transport));
        assert_eq!(packet[..], request.try_encode().unwrap()[..]);
        assert!(
            (before..=after).contains(received),
            "받은 시각을 넘기지 않으면 기록된 지연이 짧아집니다"
        );
        assert_eq!(limiter.0.load(Ordering::Relaxed), 0, "토큰");
        assert_eq!(server.inflight.load(Ordering::Relaxed), 0, "max_inflight");
        assert_eq!(stats.metrics.snapshot().cache_lookups, 0, "캐시 조회");

        let mut writer = Writer::with_limit(SERVER_UDP_MAX);
        assert!(process_datagram(
            &server,
            packet,
            asker.src,
            Now::read(),
            &mut writer
        ));
        let answer = Message::parse(&writer.buf).unwrap();
        let walled = ApRData::Cname(ApName::from_str("walled.example").unwrap());
        assert_eq!(answer.answers[0].rdata, walled, "{trigger}");
        assert_eq!(addresses(&answer), [Ipv4Addr::new(1, 2, 3, 4)]);
        assert_eq!(
            lane.submit(&request),
            LaneDisposition::Fallback,
            "캐시에 있는 답도 그 이름은 동기 경로만 찾습니다"
        );
        // Events arrive in order, so with this one here the ones before it are too.
        server.handle(&q("last."), &ctx()).unwrap();
        wait_for_event(&stats, "last.");
        assert_eq!(stats.recent(8).len(), 2, "넘긴 질의를 두 번 기록했습니다");
    }
}

#[test]
/// The lane builds the answer under the config at submit and stores it separately afterward;
/// storing into a cache cleared in between would bring back an answer from the old config, and so
/// would a query that joins the resolution after the clear.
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
        cache.lane_answer(&request).is_some()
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
/// Tagged with the conditions at completion, an answer chosen under the old ones would go out as a
/// hit under the new.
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
            features.wire_epoch += 1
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
fn a_lane_leaves_a_query_scanned_under_conditions_since_replaced() {
    let (server, _) = lane_server(SILENT, no_rules());
    let bytes = q("ok.example").try_encode().unwrap();
    let packet = WirePacket::new(&bytes, &server.features);
    let taken = || server.lane_query(&packet, &ctx(), Tag::default(), Instant::now());
    assert!(taken().is_some());
    update_features(&server, |features| features.wire_epoch += 1);
    assert!(
        taken().is_none(),
        "옛 조건으로 고른 답이 새 조건의 캐시 세대에 담깁니다"
    );
}

#[test]
/// The wire path asks the filter only for a query it can scan, and only about every client.
fn a_lane_leaves_a_blocked_name_the_wire_path_did_not_check() {
    let poller = Poller::new().unwrap();
    for (rule, options) in [
        ("||ok.example^", &[(OPT_NSID, &[][..])][..]),
        ("||ok.example^$client=127.0.0.1", &[]),
    ] {
        let filter = onetdns_filter::build_from_str(rule, "", BlockResponse::NxDomain);
        let (server, _) = lane_server(SILENT, filter);
        assert_eq!(
            TestLane::new(&server, &poller).submit(&with_options(q("ok.example"), options)),
            LaneDisposition::Fallback,
            "{rule}"
        );
    }
}

#[test]
fn a_lane_leaves_a_hit_over_the_rate_limit_to_the_sync_path() {
    let (mut server, _) = lane_server(spawn_parity_authority(), no_rules());
    lane_answer(&server, &q("ok."));
    server.rate_limiters = vec![Arc::new(AlwaysThrottle)];
    let poller = Poller::new().unwrap();
    assert_eq!(
        TestLane::new(&server, &poller).submit(&q("ok.")),
        LaneDisposition::Fallback
    );
}

#[test]
/// The rule blocks the name for everyone but the client that asks.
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
    let (server, cache) = lane_server(SILENT, no_rules());
    let request = q("slow.");
    let answer = lane_answer(&server, &request);
    assert_eq!(answer.header.rcode, ResponseCode::ServFail.0);
    assert!(
        cache.remembers_failure(&request),
        "다음 질의가 다시 기다립니다"
    );
}

#[test]
/// A filter reload keeps the answers but not their wire entries, which passed the old filter.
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
fn a_replaced_generation_answers_its_clients_and_goes() {
    let (server, old_cache) = lane_server(spawn_parity_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let (_, new_cache) = fixed_answer_cache();
    let replace = || {
        let runtime = LaneRuntime {
            factory: None,
            cache: new_cache.clone(),
            resolver: Some(recursing_from(
                spawn_parity_authority(),
                server.filter.clone(),
            )),
        };
        update_features(&server, |features| {
            features.lane_runtime = Some(Arc::new(runtime));
        });
    };

    assert_eq!(lane.submit(&q("old.")), LaneDisposition::Submitted);
    replace();
    assert_eq!(lane.submit(&q("new.")), LaneDisposition::Submitted);
    assert_eq!(lane.lane.generations.len(), 2);
    lane.finish();
    let mut answered: Vec<String> = lane
        .out
        .sent
        .iter()
        .map(|answer| answer.questions[0].name.to_ascii_lower())
        .collect();
    answered.sort();
    assert_eq!(answered, ["new", "old"]);
    assert!(old_cache.lane_answer(&q("old.")).is_some());
    assert!(
        new_cache.lane_answer(&q("old.")).is_none(),
        "옛 세대의 답이 새 세대의 캐시에 담겼습니다"
    );
    let features = server.features.load();
    let runtime = features.lane_runtime.as_ref().unwrap();
    let [kept] = lane.lane.generations.as_slice() else {
        panic!("일을 마친 옛 세대만 사라져야 합니다");
    };
    assert!(
        kept.serves(runtime),
        "쉬는 세대의 연결은 남아 있어야 합니다"
    );
    drop(features);

    replace();
    lane.finish();
    assert!(
        lane.lane.generations.is_empty(),
        "쉬는 레인이 바뀐 세대의 캐시와 연결을 쥐고 있습니다"
    );
}

#[test]
/// The engine may have lost track of the exchanges it was driving, and their timers with them.
fn a_panic_in_the_engine_hands_its_clients_to_the_sync_path() {
    let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));
    let (mut server, _) = lane_server(spawn_parity_authority(), no_rules());
    server.rate_limiters = vec![limiter.clone()];
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let request = q("ok.");
    assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
    let engine = &mut lane.lane.generations[0].engine;
    let panicked = catch_request(|| {
        drive(engine, |_| panic!("시험이 일으킨 패닉"));
    });
    assert!(panicked.is_err());
    assert!(lane.lane.busy(), "기다리는 클라이언트를 잊었습니다");
    let wake = lane.lane.next_wake();
    assert!(
        wake.is_some_and(|at| at <= Instant::now()),
        "기다리는 클라이언트를 넘길 차례가 오지 않습니다: {wake:?}"
    );
    lane.finish();
    assert!(lane.out.sent.is_empty());
    assert_eq!(lane.out.held.len(), 1);
    assert_eq!(limiter.0.load(Ordering::Relaxed), 0);

    assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
    lane.finish();
    assert_eq!(
        lane.out.sent.len(),
        1,
        "패닉 뒤에 레인이 다시 답해야 합니다"
    );
}

#[test]
fn a_panic_while_answering_ends_that_query_alone() {
    let (server, _) = lane_server(spawn_parity_authority(), no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    for name in ["okfirst.", "oksecond."] {
        assert_eq!(lane.submit(&q(name)), LaneDisposition::Submitted, "{name}");
    }
    let Generation {
        clients, runtime, ..
    } = &mut lane.lane.generations[0];
    let first = *clients.keys().min().unwrap();
    let mut waiting = Waiting {
        clients,
        cache: &runtime.cache,
        server: &server,
        out: &mut Writer::new(),
        sink: &mut lane.out,
    };
    waiting.end(first, |_| panic!("시험이 일으킨 패닉"));
    assert_eq!((lane.out.silent, lane.out.sent.len()), (1, 0));
    lane.finish();
    assert_eq!((lane.out.silent, lane.out.held.len()), (1, 0));
    let [answer] = lane.out.sent.as_slice() else {
        panic!("다른 질의가 답을 받지 못했습니다");
    };
    assert_eq!(answer.questions[0].name.to_ascii_lower(), "oksecond");
    assert_eq!(server.inflight.load(Ordering::Relaxed), 0, "max_inflight");
}

#[test]
fn a_lane_answers_a_connection_in_full_and_keeps_only_what_fits_a_datagram() {
    let authority = udp_server(([127, 0, 0, 1], 0), |request| {
        let address = |last| ApRData::A(Ipv4Addr::new(192, 0, 2, last));
        let name = &request.questions[0].name;
        let more = if name.to_ascii_lower() == "wide" {
            40
        } else {
            1
        };
        let mut response = answer_for(request, address(1));
        let record = |last| ApRecord::new(name.clone(), 60, address(last));
        response.answers.extend((2..=more).map(record));
        response.header.authoritative = true;
        response
    });
    let (server, _) = lane_server(authority, no_rules());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let tcp = RequestCtx {
        transport: Transport::Do53Tcp,
        ..ctx()
    };
    for (name, records, kept) in [("short.", 1, true), ("wide.", 40, false)] {
        let request = q(name);
        assert_eq!(
            lane.submit_from(&request, &tcp),
            LaneDisposition::Submitted,
            "{name}"
        );
        lane.finish();
        assert_eq!(on_wire(&server, &request), kept, "{name}");
        assert_eq!(
            lane.submit_from(&request, &tcp),
            LaneDisposition::Respond,
            "{name}"
        );
        assert_eq!(on_wire(&server, &request), kept, "{name}");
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

/// Every name but the tracker's is an alias of it.
fn spawn_cloaking_authority() -> SocketAddr {
    let tracker = ApName::from_str("tracker.evil.example").unwrap();
    udp_server(([127, 0, 0, 1], 0), move |request| {
        let rdata = if request.questions[0].name.eq_ignore_case(&tracker) {
            ApRData::A(Ipv4Addr::new(203, 0, 113, 9))
        } else {
            ApRData::Cname(tracker.clone())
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
        "질의 이름 자체는 허용이라 레인이 맡아야 합니다"
    );
    lane.finish();
    // The blocked answer is cached, so the second one is a hit.
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert_eq!(lane.out.sent.len(), 2);
    for answer in &lane.out.sent {
        assert_eq!(
            addresses(answer),
            [Ipv4Addr::UNSPECIFIED],
            "클로킹 CNAME 대상이 차단이면 답이 아니라 차단 응답이 나가야 한다"
        );
        assert!(
            answer.opt().is_some() && answer.header.recursion_available,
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
        "질의 이름 자체는 허용이라 레인이 맡아야 합니다"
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
