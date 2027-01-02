use super::*;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::sync::Mutex;
use std::time::Instant;

use onetdns_core::log::{set_level, set_sink, Level};
use onetdns_core::test_sockets::udp_server;
use onetdns_core::test_time::WAIT;
use onetdns_proto::{Name, RData, Record, ResponseCode};

use crate::deadline::INITIAL_RTO;
use crate::stats::Waited;
use crate::testing::reactor::gate;
use crate::testing::{answer_for, mock_udp, query, spawn_udp_tcp_upstream};
use crate::upstream::{HttpServer, HttpVersion};

impl Forwarder {
    pub(crate) fn record_upstream_result(&self, index: usize, elapsed: Duration, success: bool) {
        self.stats[index].record(elapsed, Waited::Alone, success);
    }

    fn fail(&self, walk: &mut Walk, upstream: usize, error: ForwardError) {
        let failed = account(self, upstream, Duration::ZERO, Waited::Alone, Err(error));
        assert!(walk.choose(upstream, failed).is_none());
    }

    pub(crate) fn with_sealer(mut self, upstream: usize, sealer: Arc<dyn Sealer>) -> Self {
        self.sealers[upstream] = Some(sealer);
        self
    }
}

#[test]
fn the_longest_query_without_options_fits_the_room_that_stays() {
    let label = "a".repeat(63);
    let name = [&label[..], &label, &label, &"a".repeat(61)].join(".");
    let mut longest = query(&name);
    longest.edns = Some(onetdns_proto::Edns::default());
    let written = UpstreamQuery::of(&longest, Vec::new()).unwrap();
    let (len, room) = (written.wire.len(), written.into_room());
    assert_eq!((room.len(), room.capacity()), (0, len));
    let held = room.as_ptr();
    let again = UpstreamQuery::of(&longest, room).unwrap().into_room();
    assert_eq!((again.as_ptr(), again.capacity()), (held, len));

    longest
        .edns
        .as_mut()
        .unwrap()
        .options
        .push(65_001, &[0; 99]);
    let long = UpstreamQuery::of(&longest, again).unwrap();
    assert_eq!(long.into_room().capacity(), len);
}

#[test]
fn malformed_in_memory_query_is_never_sent_as_servfail_wire() {
    let server = SocketAddr::from(([127, 0, 0, 1], 9));
    let mut request = query("malformed.example");
    request.header.rcode = 0x1000;

    let forwarder = Forwarder::new(vec![server], Duration::from_millis(50)).on_a_lane();
    assert!(matches!(
        forwarder.resolve(&request),
        Err(ForwardError::NoUpstream)
    ));
    assert!(matches!(
        crate::ConnectionExchange::tcp(server, &request, Duration::from_secs(1), Instant::now()),
        Err(ForwardError::BadResponse)
    ));
}

#[test]
fn a_lost_query_goes_out_again_by_what_the_upstream_took_before() {
    let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let address = upstream.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0; 512];
        for lost in [false, true, false] {
            let (n, from) = upstream.recv_from(&mut buffer).unwrap();
            if !lost {
                let request = Message::parse(&buffer[..n]).unwrap();
                let reply = answer_for(&request, Ipv4Addr::new(10, 0, 0, 2));
                upstream
                    .send_to(&reply.try_encode().unwrap(), from)
                    .unwrap();
            }
        }
    });
    let forwarder = Forwarder::new(vec![address], Duration::from_secs(5)).on_a_lane();
    forwarder.resolve(&query("answered.test")).unwrap();
    let patience = forwarder.stat(0).patience();
    assert!(patience < INITIAL_RTO);
    forwarder
        .resolve_by(&query("lost.test"), |reactor| reactor.pass(patience))
        .unwrap();
    server.join().unwrap();
}

#[test]
fn why_an_upstream_failed_is_logged_at_powers_of_two() {
    const SERVER: &str = "192.0.2.77:53";
    let logged = Arc::new(Mutex::new(Vec::new()));
    let log = logged.clone();
    set_level(Level::Info);
    set_sink(Some(Box::new(move |record| {
        if record.fields.contains(SERVER) {
            let line = format!("{} {}", record.event, record.fields);
            log.lock().unwrap().push(line);
        }
    })));
    let forwarder = Forwarder::new(vec![SERVER.parse().unwrap()], WAIT);
    let empty = answer_for(&query("a.example"), Ipv4Addr::UNSPECIFIED);
    let [mut servfail, mut refers] = [(); 2].map(|()| empty.clone());
    servfail.header.rcode = ResponseCode::ServFail.0;
    refers.answers.clear();
    let failures = [
        Ok(servfail),
        Ok(refers),
        Err(ForwardError::Io("status 429".into())),
        Err(ForwardError::Busy),
    ];
    for result in std::iter::repeat_n(failures, 5).flatten() {
        let _ = account(&forwarder, 0, Duration::ZERO, Waited::Alone, result);
    }
    set_sink(None);
    let logged = logged.lock().unwrap();
    for (event, reason) in [
        ("forward.upstream_response_anomaly", "Retryable"),
        ("forward.upstream_response_anomaly", "Incomplete"),
        ("forward.upstream_query_failed", "status 429"),
    ] {
        let of = |line: &&String| line.starts_with(event) && line.contains(reason);
        let lines: Vec<_> = logged.iter().filter(of).collect();
        assert_eq!(lines.len(), 3, "{reason}: {logged:?}");
        for (line, count) in lines.iter().zip([1, 2, 4]) {
            assert!(line.contains(&format!("count={count}")), "{line}");
        }
    }
    assert_eq!(logged.len(), 9, "{logged:?}");
    let asked = |line: &&String| line.contains("qname=a.example qtype=A ");
    assert_eq!(logged.iter().filter(asked).count(), 6, "{logged:?}");
}

#[test]
fn a_failure_does_not_show_how_long_an_answer_takes() {
    let refusing = onetdns_core::test_sockets::refusing_port();
    let forwarder =
        Forwarder::with_upstreams(vec![Upstream::tcp(refusing.addr)], Duration::from_secs(5))
            .on_a_lane();
    assert!(forwarder.resolve(&query("refused.test")).is_err());
    assert_eq!(forwarder.stat(0).patience(), INITIAL_RTO);
}

#[test]
fn a_query_holds_a_socket_for_each_plain_upstream_it_asks_at_once() {
    let at = SocketAddr::from(([192, 0, 2, 1], 53));
    let plain = vec![Upstream::udp(at), Upstream::tcp(at)];
    let encrypted = vec![
        Upstream::dot(at, "dns.test"),
        Upstream::doh(at, "dns.test", "/dns-query"),
        Upstream::doq(at, "dns.test"),
        Upstream::doh3(at, "dns.test", "/dns-query"),
    ];
    let mixed = [plain.clone(), encrypted.clone()].concat();
    let sockets = |upstreams: &[Upstream], at_once| {
        Forwarder::with_upstreams(upstreams.to_vec(), Duration::from_secs(1))
            .with_strategy(Strategy::Parallel)
            .with_parallel_limit(at_once)
            .sockets()
    };
    assert_eq!(sockets(&plain, 0), 2);
    assert_eq!(sockets(&plain, 1), 1);
    assert_eq!(sockets(&mixed, 0), 2);
    assert_eq!(sockets(&encrypted, 0), 0);
}

#[test]
fn failover_strategies_share_one_overall_deadline() {
    let silent = [(); 3].map(|()| silent());
    let upstreams = silent.each_ref().map(|(_, address)| *address);
    let timeout = Duration::from_secs(1);
    for strategy in [
        Strategy::Sequential,
        Strategy::RoundRobin,
        Strategy::QueryStatistics,
        Strategy::Parallel,
    ] {
        let forwarder = Forwarder::new(upstreams.to_vec(), timeout)
            .with_strategy(strategy)
            .with_parallel_limit(1)
            .on_a_lane();
        let result = forwarder.resolve_by(&query("overall-deadline.example"), |reactor| {
            reactor.pass(timeout)
        });
        assert!(matches!(result, Err(ForwardError::Timeout)), "{strategy:?}");
    }
}

fn silent() -> (UdpSocket, SocketAddr) {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

fn mock_udp_empty(rcode: u16) -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), move |req| {
        let mut response = answer_for(req, Ipv4Addr::UNSPECIFIED);
        response.answers.clear();
        response.header.rcode = rcode;
        response
    })
}

fn mock_udp_cname_only() -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), |req| {
        let mut response = answer_for(req, Ipv4Addr::UNSPECIFIED);
        let target = RData::Cname(Name::from_str("target.example").unwrap());
        response.answers = vec![Record::new(req.asked().name.clone(), 60, target)];
        response
    })
}

#[test]
fn forwards_udp() {
    let up = mock_udp(Ipv4Addr::new(5, 6, 7, 8));
    let fwd = Arc::new(Forwarder::new(vec![up], WAIT));
    let resp = fwd.resolve(&query("a.example.com")).unwrap();
    assert_eq!(resp.header.id, 0xBEEF);
    assert!(resp.header.response);
    assert_eq!(resp.answers.len(), 1);
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(5, 6, 7, 8)),
        other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
    }
}

#[test]
fn a_timeout_past_what_the_clock_holds_still_waits_for_the_answer() {
    let up = mock_udp(Ipv4Addr::new(5, 6, 7, 8));
    let fwd = Forwarder::new(vec![up], Duration::MAX).on_a_lane();
    let resp = fwd
        .resolve(&query("a.example.com"))
        .expect("시계가 담지 못하는 시간 제한으로는 답을 받지 못했습니다");
    assert!(matches!(resp.answers[0].rdata, RData::A(ip) if ip == Ipv4Addr::new(5, 6, 7, 8)));
}

fn resolve_through_tcp_fallback(addr: SocketAddr) {
    let fwd = Forwarder::new(vec![addr], Duration::from_secs(20)).on_a_lane();
    let resp = fwd.resolve(&query("trunc.example.com")).unwrap();
    assert_eq!(resp.answers.len(), 1, "TCP 폴백으로 전체 응답");
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(9, 9, 9, 9)),
        _ => panic!("A 기대"),
    }
}

#[test]
fn tcp_fallback_on_truncation() {
    let addr = spawn_udp_tcp_upstream(|req| {
        let mut tc = Message::default();
        tc.header.id = req.header.id;
        tc.header.response = true;
        tc.header.truncated = true;
        tc.question = req.question.clone();
        tc.try_encode().unwrap()
    });
    resolve_through_tcp_fallback(addr);
}

#[test]
fn tcp_fallback_on_reply_cut_without_tc() {
    let addr = spawn_udp_tcp_upstream(|req| {
        let full = answer_for(req, Ipv4Addr::new(9, 9, 9, 9))
            .try_encode()
            .unwrap();
        full[..full.len() - 3].to_vec()
    });
    resolve_through_tcp_fallback(addr);
}

#[test]
fn the_upstream_is_told_our_udp_size_and_not_the_clients() {
    let (sizes, seen) = channel();
    let addr = udp_server(([127, 0, 0, 1], 0), move |req| {
        let _ = sizes.send(req.udp_size());
        answer_for(req, Ipv4Addr::new(1, 2, 3, 4))
    });
    let fwd = Forwarder::new(vec![addr], Duration::from_secs(2)).on_a_lane();
    for client in [4096, 1232, 512] {
        let mut request = query("size.example.com");
        let edns = onetdns_proto::Edns {
            udp_payload: client,
            ..Default::default()
        };
        request.edns = Some(edns);
        fwd.resolve(&request).unwrap();
        let sent = seen.recv_timeout(WAIT).unwrap();
        assert_eq!(sent, Some(1232), "client {client}");
    }
}

#[test]
fn fails_over_to_second_upstream() {
    let (_held, dead) = silent();
    let alive = mock_udp(Ipv4Addr::new(1, 1, 1, 1));

    let timeout = Duration::from_millis(300);
    let fwd = Forwarder::new(vec![dead, alive], timeout).on_a_lane();
    let (resp, _) = fwd
        .resolve_by(&query("failover.example.com"), |reactor| {
            reactor.pass(timeout / 2)
        })
        .unwrap();
    assert_eq!(resp.answers.len(), 1);
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(1, 1, 1, 1)),
        _ => panic!("A 기대"),
    }
}

#[test]
fn fails_over_on_servfail_rcode() {
    let failing = mock_udp_empty(ResponseCode::ServFail.0);
    let healthy = mock_udp(Ipv4Addr::new(4, 3, 2, 1));
    let fwd = Forwarder::new(vec![failing, healthy], Duration::from_secs(2)).on_a_lane();

    let response = fwd.resolve(&query("rcode-failover.example.com")).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    match response.answers.first().map(|r| &r.rdata) {
        Some(RData::A(ip)) => assert_eq!(*ip, Ipv4Addr::new(4, 3, 2, 1)),
        other => panic!("두 번째 업스트림의 A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
    }
}

#[test]
fn query_statistics_penalizes_parseable_servfail() {
    let failing = mock_udp_empty(ResponseCode::ServFail.0);
    let healthy = mock_udp(Ipv4Addr::new(203, 0, 113, 8));
    let forwarder = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
        .with_strategy(Strategy::QueryStatistics)
        .on_a_lane();

    let response = forwarder
        .resolve(&query("statistics-failover.example.com"))
        .unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    let (failing_stat, healthy_stat) = (&forwarder.stats[0], &forwarder.stats[1]);
    assert_eq!(
        failing_stat.failures.load(Ordering::Relaxed),
        1,
        "SERVFAIL은 성공으로 집계하면 안 됨"
    );
    assert_eq!(healthy_stat.failures.load(Ordering::Relaxed), 0);
    assert!(!healthy_stat.unmeasured());

    let rebuilt = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
        .with_strategy(Strategy::Parallel)
        .succeeding(&forwarder);
    assert_eq!(
        rebuilt.stats[0].failures.load(Ordering::Relaxed),
        1,
        "다시 만든 포워더가 최근 실패를 잊었습니다"
    );
    forwarder
        .resolve(&query("statistics-after-reload.example.com"))
        .unwrap();
    assert_eq!(
        rebuilt.stats()[1].ok,
        2,
        "교체된 포워더에서 끝난 질의가 빠졌습니다"
    );
    let other = Forwarder::new(vec![healthy, failing], Duration::from_secs(2))
        .succeeding(&Forwarder::new(vec![healthy], Duration::from_secs(2)));
    assert!(
        other.stats[1].unmeasured(),
        "다른 상위 서버의 통계를 가져왔습니다"
    );
}

#[test]
fn targets_behind_one_proxy_keep_their_own_records() {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
    let to = |target| {
        let proxy = HttpServer::new(HttpVersion::Two, "proxy.test", "/proxy");
        Upstream::odoh(addr, proxy, target, addr)
    };
    let upstreams = || ["a.test", "b.test"].map(to).to_vec();
    let forwarder = Forwarder::with_upstreams(upstreams(), Duration::from_secs(2));
    let rebuilt =
        Forwarder::with_upstreams(upstreams(), Duration::from_secs(2)).succeeding(&forwarder);
    for (kept, made) in forwarder.stats.iter().zip(&rebuilt.stats) {
        assert!(Arc::ptr_eq(kept, made));
    }
}

#[test]
fn an_upstream_not_asked_for_want_of_a_socket_keeps_its_record() {
    let forwarder = Forwarder::new(
        vec!["192.0.2.1:53".parse().unwrap()],
        Duration::from_secs(2),
    );
    let mut walk = Walk::start(&forwarder, Instant::now());
    forwarder.fail(&mut walk, 0, ForwardError::Busy);
    let stat = &forwarder.stats[0];
    assert!(
        stat.unmeasured(),
        "묻지 못한 상위 서버의 기록이 바뀌었습니다"
    );
    assert_eq!(stat.failures.load(Ordering::Relaxed), 0);
    assert!(matches!(walk.finish(), Err(ForwardError::Busy)));
}

#[test]
fn a_walk_with_an_upstream_unasked_fails_as_busy_whatever_the_others_did() {
    let forwarder = Forwarder::new(
        vec![
            "192.0.2.1:53".parse().unwrap(),
            "192.0.2.2:53".parse().unwrap(),
        ],
        Duration::from_secs(2),
    );
    for (first, second) in [
        (ForwardError::Busy, ForwardError::Timeout),
        (ForwardError::Timeout, ForwardError::Busy),
    ] {
        let mut walk = Walk::start(&forwarder, Instant::now());
        for (upstream, error) in [first, second].into_iter().enumerate() {
            forwarder.fail(&mut walk, upstream, error);
        }
        assert!(
            matches!(walk.finish(), Err(ForwardError::Busy)),
            "묻지 못한 상위 서버가 있는데 다른 실패로 끝냈습니다"
        );
    }
}

#[test]
fn a_ranked_walk_asks_the_fastest_first_and_the_rest_by_rank() {
    let upstreams = (1..=4)
        .map(|port| SocketAddr::from(([192, 0, 2, 1], port)))
        .collect();
    let forwarder =
        Forwarder::new(upstreams, Duration::from_secs(2)).with_strategy(Strategy::QueryStatistics);
    for (index, ms) in [(0, 40), (1, 10), (2, 30), (3, 20)] {
        forwarder.record_upstream_result(index, Duration::from_millis(ms), true);
    }
    let mut walk = Walk::start(&forwarder, Instant::now());
    let order: Vec<_> = (0..4)
        .map(|position| walk.upstream(&forwarder, position))
        .collect();
    assert_eq!(order, [1, 3, 2, 0], "빠른 상위 서버부터 묻지 않았습니다");
}

#[test]
fn a_limited_parallel_batch_asks_the_fastest_and_leaves_out_a_failing_one() {
    let upstreams = (1..=4)
        .map(|port| SocketAddr::from(([192, 0, 2, 1], port)))
        .collect();
    let forwarder = Forwarder::new(upstreams, Duration::from_secs(2))
        .with_strategy(Strategy::Parallel)
        .with_parallel_limit(2);
    for (index, ms, success) in [(0, 5, false), (1, 40, true), (2, 10, true), (3, 20, true)] {
        forwarder.record_upstream_result(index, Duration::from_millis(ms), success);
    }
    for _ in 0..4 {
        let mut walk = Walk::start(&forwarder, Instant::now());
        let batch = [0, 1].map(|position| walk.upstream(&forwarder, position));
        assert_eq!(
            batch,
            [2, 3],
            "동시에 묻는 수를 줄이면 빠른 상위 서버를 골라야 합니다"
        );
    }
}

#[test]
fn fails_over_on_empty_noerror() {
    let lame = mock_udp_empty(ResponseCode::NoError.0);
    let healthy = mock_udp(Ipv4Addr::new(6, 5, 4, 3));
    let fwd = Forwarder::new(vec![lame, healthy], Duration::from_secs(2)).on_a_lane();

    let response = fwd.resolve(&query("lame-failover.example.com")).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    match response.answers.first().map(|r| &r.rdata) {
        Some(RData::A(ip)) => assert_eq!(*ip, Ipv4Addr::new(6, 5, 4, 3)),
        other => panic!("두 번째 업스트림의 A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
    }
}

#[test]
fn fails_over_on_cname_only() {
    let partial = mock_udp_cname_only();
    let healthy = mock_udp(Ipv4Addr::new(9, 8, 7, 6));
    let fwd = Forwarder::new(vec![partial, healthy], Duration::from_secs(2)).on_a_lane();

    let response = fwd.resolve(&query("alias.example.com")).unwrap();
    assert!(response
        .answers
        .iter()
        .any(|record| record.rdata == RData::A(Ipv4Addr::new(9, 8, 7, 6))));
}

#[test]
fn all_upstreams_servfail_returns_servfail() {
    let a = mock_udp_empty(ResponseCode::ServFail.0);
    let b = mock_udp_empty(ResponseCode::ServFail.0);
    let fwd = Forwarder::new(vec![a, b], Duration::from_secs(2)).on_a_lane();

    let response = fwd.resolve(&query("allfail.example.com")).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::ServFail.0);
}

#[test]
fn unproven_nxdomain_fails_over() {
    let nx = mock_udp_empty(ResponseCode::NXDomain.0);
    let healthy = mock_udp(Ipv4Addr::new(1, 2, 3, 4));
    let fwd = Forwarder::new(vec![nx, healthy], Duration::from_secs(2)).on_a_lane();

    let response = fwd.resolve(&query("nope.example.com")).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    assert!(response
        .answers
        .iter()
        .any(|record| record.rdata == RData::A(Ipv4Addr::new(1, 2, 3, 4))));
}

#[test]
fn no_upstream_errors() {
    let fwd = Arc::new(Forwarder::new(vec![], Duration::from_secs(1)));
    assert!(matches!(
        fwd.resolve(&query("x.com")),
        Err(ForwardError::NoUpstream)
    ));
}

#[test]
fn every_strategy_names_the_upstream_that_answered() {
    let failing = mock_udp_empty(ResponseCode::ServFail.0);
    let healthy = mock_udp(Ipv4Addr::new(4, 4, 4, 4));
    for strategy in [
        Strategy::Sequential,
        Strategy::RoundRobin,
        Strategy::QueryStatistics,
        Strategy::Parallel,
    ] {
        let fwd = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
            .with_strategy(strategy)
            .on_a_lane();
        let (_, upstream) = fwd.resolve_from(&query("source.example.com")).unwrap();
        assert_eq!(fwd.label(upstream), healthy.to_string(), "{strategy:?}");
    }
}

#[test]
fn round_robin_begins_each_query_with_the_next_upstream() {
    let upstreams = [1, 2, 3].map(|last| mock_udp(Ipv4Addr::new(10, 0, 1, last)));
    let fwd = Forwarder::new(upstreams.to_vec(), Duration::from_secs(2))
        .with_strategy(Strategy::RoundRobin)
        .on_a_lane();
    let asked = [(); 4].map(|()| fwd.resolve_from(&query("turn.example.com")).unwrap().1);
    assert_eq!(asked, [0, 1, 2, 0]);
}

#[test]
fn every_strategy_names_the_upstream_of_the_best_answer() {
    let empty = || mock_udp_empty(ResponseCode::NoError.0);
    let failing = mock_udp_empty(ResponseCode::ServFail.0);
    let upstreams = vec![empty(), failing, empty()];
    for strategy in [
        Strategy::Sequential,
        Strategy::RoundRobin,
        Strategy::QueryStatistics,
        Strategy::Parallel,
    ] {
        let fwd = Forwarder::new(upstreams.clone(), Duration::from_secs(2))
            .with_strategy(strategy)
            .on_a_lane();
        let (answer, upstream) = fwd.resolve_from(&query("best.example.com")).unwrap();
        assert_eq!(
            answer.header.rcode,
            ResponseCode::ServFail.0,
            "{strategy:?}"
        );
        assert_eq!(fwd.label(upstream), failing.to_string(), "{strategy:?}");
    }
}

#[test]
fn parallel_picks_fastest() {
    let (_held, slow) = silent();
    let fast = mock_udp(Ipv4Addr::new(1, 1, 1, 1));
    let fwd = Forwarder::new(vec![slow, fast], Duration::from_secs(3))
        .with_strategy(Strategy::Parallel)
        .on_a_lane();

    let resp = fwd.resolve(&query("race.example.com")).unwrap();
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(1, 1, 1, 1), "빠른 업스트림 응답"),
        _ => panic!("A 기대"),
    }
}

#[test]
fn parallel_prefers_final_over_fast_servfail() {
    let failing = mock_udp_empty(ResponseCode::ServFail.0);
    let (gate, gated) = gate();
    let healthy = udp_server(([127, 0, 0, 1], 0), move |req| {
        gated.wait();
        answer_for(req, Ipv4Addr::new(3, 3, 3, 3))
    });
    let fwd = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
        .with_strategy(Strategy::Parallel)
        .on_a_lane();

    let (response, _) = fwd
        .resolve_by(&query("parallel-rcode.example.com"), |reactor| {
            reactor.wait_for(|_| fwd.stats()[0].fail == 1);
            gate.open();
            0
        })
        .unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    match response.answers.first().map(|r| &r.rdata) {
        Some(RData::A(ip)) => assert_eq!(*ip, Ipv4Addr::new(3, 3, 3, 3)),
        other => panic!("정상 A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
    }
}

#[test]
fn parallel_limit_is_concurrency_not_upstream_selection() {
    let failing = mock_udp_empty(ResponseCode::ServFail.0);
    let healthy = mock_udp(Ipv4Addr::new(8, 8, 4, 4));
    let forwarder = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
        .with_strategy(Strategy::Parallel)
        .with_parallel_limit(1)
        .on_a_lane();

    let response = forwarder
        .resolve(&query("parallel-limit.example.com"))
        .unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    match response.answers.first().map(|record| &record.rdata) {
        Some(RData::A(ip)) => assert_eq!(*ip, Ipv4Addr::new(8, 8, 4, 4)),
        other => {
            panic!("두 번째 업스트림의 정상 A 레코드를 예상했지만 실제 값은 {other:?}입니다")
        }
    }
}

#[test]
fn parallel_survives_dead_upstream() {
    let (_held, dead) = silent();
    let alive = mock_udp(Ipv4Addr::new(7, 7, 7, 7));

    let fwd = Forwarder::new(vec![dead, alive], Duration::from_secs(5))
        .with_strategy(Strategy::Parallel)
        .on_a_lane();
    let resp = fwd.resolve(&query("survive.example.com")).unwrap();
    assert_eq!(resp.answers.len(), 1);
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(7, 7, 7, 7)),
        _ => panic!("A 기대"),
    }
}

#[test]
fn a_parallel_limit_above_the_upstream_count_asks_each_upstream_once() {
    let upstreams = (9..12)
        .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
        .collect();
    let forwarder = Forwarder::new(upstreams, Duration::from_millis(50))
        .with_strategy(Strategy::Parallel)
        .with_parallel_limit(usize::MAX);
    assert_eq!(
        forwarder.batch(),
        3,
        "한 번에 묻는 수가 업스트림 수를 넘었습니다"
    );
}
