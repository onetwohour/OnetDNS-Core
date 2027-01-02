use super::*;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::poll::Poller;
use onetdns_core::test_time::wait_until;
use onetdns_core::{unix_now, BlockResponse, RateLimiter};
use onetdns_proto::{
    Message, Name, RData, Record, EDNS_CLIENT_MAC, EDNS_CLIENT_SUBNET, EDNS_COOKIE, EDNS_NSID,
    EDNS_PADDING, EDNS_TCP_KEEPALIVE,
};
use onetdns_resolver::answer::base_response;
use onetdns_resolver::cache::{CacheHandle, CacheLayer};
use onetdns_resolver::net::LaneNet;
use onetdns_resolver::testing::{over, zone_layer, Resolver};
use onetdns_runtime::{Lane, Transport, SERVER_UDP_MAX};
use onetdns_security::CookieKeeper;

use crate::testing::*;

fn asking(name: &str, qtype: RecordType) -> Message {
    Message::query(7, Name::from_str(name).unwrap(), qtype)
}

#[test]
fn a_round_is_answered_under_the_conditions_it_began_with() {
    let rules = |text| onetdns_filter::build_from_str(text, "", BlockResponse::NxDomain);
    let server = server("");
    let poller = Poller::new().unwrap();
    let net = std::rc::Rc::new(LaneNet::new(&poller, &server.blocking));
    let mut lane = crate::lane::open(&server, net);
    let packet = asking("late.test", RecordType::A).try_encode().unwrap();
    let ctx = ctx();
    let blocked = |lane: &mut dyn Lane| {
        let (mut out, now) = (Writer::with_limit(1232), Now::read());
        lane.submit(
            &packet,
            &ctx,
            Default::default(),
            now.instant,
            now,
            &mut out,
        );
        !out.buf.is_empty() && out.buf[3] & 15 == 3
    };

    server.filter.store(Arc::new(rules("||late.test^")));
    let first = Arc::downgrade(&server.filter.load_full());
    lane.begin_round();
    assert_eq!(lane.stream_idle_timeout(), None);
    server.filter.store(Arc::new(rules("")));
    assert!(blocked(&mut lane), "라운드 도중에 규칙이 바뀌었습니다");
    lane.end_round();
    assert_eq!(
        first.strong_count(),
        0,
        "쉬는 레인이 옛 규칙을 쥐고 있습니다"
    );
    lane.begin_round();
    assert!(!blocked(&mut lane), "새 라운드가 옛 규칙으로 답했습니다");
    lane.end_round();

    update_features(&server, |features| features.tcp_keepalive_100ms = Some(50));
    assert_eq!(
        lane.stream_idle_timeout(),
        Some(std::time::Duration::from_secs(5))
    );
}

const WIDE: u8 = 40;

struct Addresses;

impl Resolver for Addresses {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let mut answer = base_response(request);
        let name = &request.asked().name;
        let wide = name.to_string().starts_with("wide");
        let address = |last| {
            let address = RData::A([192, 0, 2, last].into());
            Record::new(name.clone(), 300, address)
        };
        let count = if wide { WIDE } else { 1 };
        answer.answers = (0..count).map(address).collect();
        let edns = answer.edns.get_or_insert_default();
        assert!(edns.push_ede(5, "indeterminate"));
        Some(answer)
    }
}

fn keeper() -> CookieKeeper {
    CookieKeeper::from_secret(&[5; 16])
}

fn server_of_every_option() -> (NativeServer, CacheHandle) {
    let mut zone = String::from("$TTL 300\n@ SOA ns host 1 300 60 3600 60\n@ NS ns.elsewhere.\n");
    zone.push_str("one A 192.0.2.0\n");
    for last in 0..WIDE {
        zone.push_str(&format!("wide A 192.0.2.{last}\n"));
    }
    let zone = onetdns_authority::parse_zone(&zone, "test").unwrap();
    let layer = CacheLayer::new(64, 1, 0, 86_400, 0, 86_400);
    let cache = layer.handle().clone();
    let chain = over(over(Arc::new(Addresses), layer), zone_layer([zone]));
    let server = server_over("||blocked.example^", chain);
    update_features(&server, |features| {
        features.nsid = Some(b"ns1".to_vec());
        features.cookies.keeper = Some(Arc::new(keeper()));
        features.tcp_keepalive_100ms = Some(300);
        features.ecs_in_use = true;
    });
    (server, cache)
}

fn with_options(name: &str, options: &[(u16, &[u8])]) -> Message {
    let mut request = asking(name, RecordType::A);
    let held = &mut request.edns.get_or_insert_default().options;
    for (code, data) in options {
        assert!(held.push(*code, data));
    }
    request
}

fn pads(answer: &Message) -> bool {
    answer.edns.as_ref().is_some_and(|edns| edns.pad_to > 0)
}

fn by_each_path(
    (server, cache): &(NativeServer, CacheHandle),
    request: &Message,
    transport: Transport,
    room: usize,
) -> [Vec<u8>; 3] {
    let packet = request.try_encode().unwrap();
    let ctx = RequestCtx { transport, ..ctx() };
    let under = server.conditions();
    let mut sent = Default::default();
    wait_until("세 답을 같은 초에 받지 못했습니다", || {
        let (began, second) = (Instant::now(), unix_now());
        cache.clear();
        sent = [0, 1, 2].map(|path| {
            let (mut out, now) = (Writer::with_limit(room), Now::read());
            if path < 2 {
                server.answer_parsed(&under, Checked::Nothing, &packet, &ctx, &mut out, now);
            } else if server
                .answer_wire(&under, &packet, &ctx, now, &mut out)
                .is_err()
            {
                assert!(out.buf.is_empty(), "물러설 때 쓰던 답을 남겼습니다");
            }
            out.buf
        });
        began.elapsed() < Duration::from_secs(1) && unix_now() == second
    });
    sent
}

#[test]
fn both_paths_answer_every_option_alike_to_the_byte() {
    let serving = server_of_every_option();
    let own = keeper().server_cookie(&[1; 8], ctx().src.ip());
    let own = [&[1; 8][..], &own].concat();
    let foreign = [&own[..16], &[0; 8]].concat();
    let subnet = [0, 1, 24, 9, 192, 0, 2];
    let options: [(u16, &[u8]); 11] = [
        (EDNS_COOKIE, &own),
        (EDNS_COOKIE, &own[..8]),
        (EDNS_COOKIE, &own[..9]),
        (EDNS_COOKIE, &foreign),
        (EDNS_NSID, &[]),
        (EDNS_TCP_KEEPALIVE, &[]),
        (EDNS_PADDING, &[0; 9]),
        (EDNS_CLIENT_SUBNET, &subnet),
        (EDNS_CLIENT_SUBNET, &subnet[..6]),
        (EDNS_CLIENT_MAC, &[0xaa; 6]),
        (4242, &[1]),
    ];
    let mut rcodes = BTreeSet::new();
    for (strict, throttled) in [(false, false), (true, false), (false, true), (true, true)] {
        update_features(&serving.0, |features| {
            features.cookies.strict = strict;
            let limiter: Arc<dyn RateLimiter> = Arc::new(AlwaysThrottle);
            features.admission.limiters = throttled.then_some(limiter).into_iter().collect();
        });
        for name in ["one.example", "one.test", "blocked.example"] {
            let mut asked = vec![
                asking(name, RecordType::A),
                with_options(name, &[]),
                with_options(name, &options),
            ];
            asked.extend(options.map(|option| with_options(name, &[option])));
            for transport in [
                Transport::Do53Udp,
                Transport::Do53Tcp,
                Transport::DoT,
                Transport::DoH,
                Transport::DnsCryptUdp,
            ] {
                for request in &asked {
                    let [resolved, stored, wire] =
                        by_each_path(&serving, request, transport, SERVER_UDP_MAX);
                    let options = request.options().collect::<Vec<_>>();
                    let what = format!("{name} {transport:?} {options:?} {strict} {throttled}");
                    assert_eq!(wire, stored, "{what}");
                    assert_eq!(resolved, stored, "{what}");
                    let answer = Message::parse(&wire).unwrap();
                    let asks = request.option(EDNS_PADDING).is_some();
                    assert_eq!(pads(&answer), asks && transport.is_encrypted(), "{what}");
                    let whole_blocks = wire.len() % 468 == 0;
                    assert!(whole_blocks || !pads(&answer), "{what} {}", wire.len());
                    rcodes.insert(answer.header.rcode);
                }
            }
        }
    }
    let answered = [
        ResponseCode::NoError,
        ResponseCode::FormErr,
        ResponseCode::ServFail,
        ResponseCode::NXDomain,
        ResponseCode::BadCookie,
    ];
    assert_eq!(rcodes, answered.map(|rcode| rcode.0).into());
}

#[test]
fn an_answer_goes_on_the_wire_exactly_when_the_client_takes_it_whole() {
    let serving = server_of_every_option();
    let options = [(EDNS_COOKIE, &[1; 8][..]), (EDNS_PADDING, &[])];
    for name in ["wide.example", "wide.test"] {
        let mut request = with_options(name, &options);
        let answered = |request: &Message, transport, room| {
            let [_, stored, wire] = by_each_path(&serving, request, transport, room);
            assert!(stored.len() <= room, "{name} {transport:?} {room}");
            let answer = Message::parse(&stored).unwrap();
            if answer.header.truncated {
                assert!(wire.is_empty(), "{name} {transport:?} {room}");
            } else {
                assert_eq!(wire, stored, "{name} {transport:?} {room}");
            }
            (answer, stored.len())
        };
        let (_, whole) = answered(&request, Transport::Do53Tcp, usize::from(u16::MAX));
        for room in [512, whole - 1, whole, whole + 4, SERVER_UDP_MAX] {
            request.edns.as_mut().unwrap().udp_payload = room as u16;
            for (transport, longest) in [
                (Transport::Do53Udp, SERVER_UDP_MAX),
                (Transport::DnsCryptUdp, room),
            ] {
                let (answer, _) = answered(&request, transport, longest);
                assert_eq!(answer.header.truncated, room < whole, "{name} {room}");
                let padded = transport == Transport::DnsCryptUdp && room != whole;
                assert_eq!(pads(&answer), padded, "{name} {transport:?} {room}");
            }
        }
    }
}

#[test]
fn a_refusal_gives_a_forged_address_little_more_than_was_sent() {
    let serving = server_of_every_option();
    serving.0.set_limiters(vec![Arc::new(AlwaysThrottle)]);
    let cookie = keeper().server_cookie(&[1; 8], ctx().src.ip()).len();
    let reason = 4 + 2 + crate::edns::OVER_RATE.1.len();
    for (strict, sends, rcode, more) in [
        (true, None, ResponseCode::NoError, 0),
        (true, Some(8), ResponseCode::BadCookie, cookie),
        (false, Some(9), ResponseCode::FormErr, 0),
        (false, None, ResponseCode::ServFail, reason),
    ] {
        update_features(&serving.0, |features| {
            features.cookies.strict = strict;
            features.nsid = Some(vec![b'n'; 255]);
        });
        let subnet = (EDNS_CLIENT_SUBNET, &[0, 1, 24, 0, 192, 0, 2][..]);
        let mut options = vec![(EDNS_NSID, &[][..]), (EDNS_PADDING, &[]), subnet];
        options.extend(sends.map(|len| (EDNS_COOKIE, &[1; 9][..len])));
        let request = with_options("one.example", &options);
        let [_, stored, wire] =
            by_each_path(&serving, &request, Transport::Do53Udp, SERVER_UDP_MAX);
        assert_eq!(wire, stored, "{rcode:?}");
        assert_eq!(Message::parse(&wire).unwrap().header.rcode, rcode.0);
        let sent = request.try_encode().unwrap().len();
        assert!(wire.len() <= sent + more, "{rcode:?} {sent} {}", wire.len());
    }
}

#[test]
fn a_refusal_too_long_for_the_client_is_counted_once() {
    let (server, _) = server_of_every_option();
    let limiter = Arc::new(CountingLimiter::default());
    server.set_limiters(vec![limiter.clone()]);
    let rules = onetdns_filter::build_from_str("||blocked.example^", "", BlockResponse::NxDomain);
    server.filter.store(Arc::new(rules.with_hit_tracking(true)));
    let packet = with_options("blocked.example", &[]).try_encode().unwrap();
    let counted = |strict| {
        update_features(&server, |features| features.cookies.strict = strict);
        let mut out = Writer::with_limit(packet.len() - 1);
        let fell_back = server.handle_wire(&packet, &ctx(), &mut out, Now::read());
        assert_eq!(fell_back, WireDisposition::Fallback);
        limiter.0.store(0, Ordering::Relaxed);
        server.answer_packet(&packet, &ctx(), &mut out, Now::read());
        assert!(Message::parse(&out.buf).unwrap().header.truncated);
        let hits = server.filter.load().top_rule_hits(1);
        let hits = hits.first().map_or(0, |rule| rule.hits);
        (limiter.0.load(Ordering::Relaxed), hits)
    };
    assert_eq!(counted(true), (0, 0));
    assert_eq!(counted(false), (1, 1));
}

#[test]
fn a_miss_is_filtered_again_only_to_count_its_rule() {
    let server = server("");
    let filter =
        onetdns_filter::build_from_str("@@||counted.example^", "", BlockResponse::NxDomain);
    server
        .filter
        .store(Arc::new(filter.with_hit_tracking(true)));
    let under = server.conditions();
    for (name, passed) in [
        ("plain.example", Checked::Filter),
        ("counted.example", Checked::Admission),
    ] {
        let packet = asking(name, RecordType::A).try_encode().unwrap();
        let mut out = Writer::new();
        let left = server.answer_wire(&under, &packet, &ctx(), Now::read(), &mut out);
        assert_eq!(left, Err(passed), "{name}");
    }
}

#[test]
fn what_the_wire_path_admitted_is_not_judged_again() {
    let (server, _) = server_of_every_option();
    let limiter = Arc::new(CountingLimiter::default());
    server.set_limiters(vec![limiter.clone()]);
    update_features(&server, |features| features.cookies.strict = true);
    let packet = with_options("one.example", &[]).try_encode().unwrap();
    let under = server.conditions();
    for (passed, answers) in [
        (Checked::Nothing, 0),
        (Checked::Admission, 1),
        (Checked::Filter, 1),
    ] {
        let mut out = Writer::new();
        server.answer_parsed(&under, passed, &packet, &ctx(), &mut out, Now::read());
        let answer = Message::parse(&out.buf).unwrap();
        assert_eq!(answer.answers.len(), answers, "{passed:?}");
    }
    let mut out = Writer::new();
    let refused = server.handle_wire(&packet, &ctx(), &mut out, Now::read());
    assert_eq!(refused, WireDisposition::Respond);
    assert!(Message::parse(&out.buf).unwrap().header.truncated);
    assert_eq!(limiter.0.load(Ordering::Relaxed), 0, "토큰");
}
