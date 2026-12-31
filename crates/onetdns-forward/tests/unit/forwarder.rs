use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;

use onetdns_core::test_sockets::udp_server;
use onetdns_proto::{Name, RData, Record, ResponseCode};

use crate::deadline::INITIAL_RTO;
use crate::source::{clear_response_source, take_response_source, ResponseSource};
use crate::stats::Waited;
use crate::testing::{answer_for, mock_udp, query, spawn_udp_tcp_upstream, wait_until};

impl Forwarder {
    pub(crate) fn record_upstream_result(&self, index: usize, elapsed: Duration, success: bool) {
        self.stats[index].record(elapsed, Waited::Alone, success);
    }
}

#[test]
fn malformed_in_memory_query_is_never_sent_as_servfail_wire() {
    let server = SocketAddr::from(([127, 0, 0, 1], 9));
    let mut request = query("malformed.example");
    request.header.rcode = 0x1000;

    let forwarder = Forwarder::new(vec![server], Duration::from_millis(50));
    assert!(matches!(
        forwarder.resolve(&request),
        Err(ForwardError::BadResponse)
    ));
    assert!(matches!(
        crate::ConnectionExchange::tcp(server, &request, Duration::from_secs(1)),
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
    let forwarder = Forwarder::new(vec![address], Duration::from_secs(5));
    forwarder.resolve(&query("answered.test")).unwrap();
    assert!(forwarder.stat(0).patience() < INITIAL_RTO);
    let started = Instant::now();
    forwarder.resolve(&query("lost.test")).unwrap();
    assert!(
        started.elapsed() < INITIAL_RTO,
        "{:?}",
        forwarder.stat(0).patience()
    );
    server.join().unwrap();
}

#[test]
fn a_failure_does_not_show_how_long_an_answer_takes() {
    let refusing = onetdns_core::test_sockets::free_addr();
    let forwarder =
        Forwarder::with_upstreams(vec![Upstream::tcp(refusing)], Duration::from_secs(5));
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
    fn blackholes(count: usize) -> Vec<SocketAddr> {
        (0..count)
            .map(|_| {
                let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
                let address = socket.local_addr().unwrap();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 512];
                    while socket.recv_from(&mut buf).is_ok() {}
                });
                address
            })
            .collect()
    }

    let assert_ends_in_time = |strategy: Strategy| {
        let mut forwarder =
            Forwarder::new(blackholes(3), Duration::from_secs(1)).with_strategy(strategy);
        if strategy == Strategy::Parallel {
            forwarder = forwarder.with_parallel_limit(1);
        }
        let started = Instant::now();
        let result = forwarder.resolve(&query("overall-deadline.example"));
        let waited = started.elapsed();
        assert!(matches!(result, Err(ForwardError::Timeout)));
        assert!(
            waited < Duration::from_secs(2),
            "{strategy:?} exceeded overall deadline: {waited:?}"
        );
    };
    std::thread::scope(|scope| {
        for strategy in [
            Strategy::Sequential,
            Strategy::RoundRobin,
            Strategy::QueryStatistics,
            Strategy::Parallel,
        ] {
            scope.spawn(move || assert_ends_in_time(strategy));
        }
    });
}

fn mock_udp_empty(rcode: u16, delay: Duration) -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), move |req| {
        std::thread::sleep(delay);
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
        response.answers = vec![Record::new(req.questions[0].name.clone(), 60, target)];
        response
    })
}

#[test]
fn forwards_udp() {
    let up = mock_udp(Ipv4Addr::new(5, 6, 7, 8));
    let fwd = Forwarder::new(vec![up], Duration::from_secs(2));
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
    let fwd = Forwarder::new(vec![up], Duration::MAX);
    let resp = fwd
        .resolve(&query("a.example.com"))
        .expect("시계가 담지 못하는 시간 제한으로는 답을 받지 못했습니다");
    assert!(matches!(resp.answers[0].rdata, RData::A(ip) if ip == Ipv4Addr::new(5, 6, 7, 8)));
}

fn resolve_through_tcp_fallback(addr: SocketAddr) -> Duration {
    let fwd = Forwarder::new(vec![addr], Duration::from_secs(20));
    let started = Instant::now();
    let resp = fwd.resolve(&query("trunc.example.com")).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(resp.answers.len(), 1, "TCP 폴백으로 전체 응답");
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(9, 9, 9, 9)),
        _ => panic!("A 기대"),
    }
    elapsed
}

#[test]
fn tcp_fallback_on_truncation() {
    let addr = spawn_udp_tcp_upstream(|req| {
        let mut tc = Message::default();
        tc.header.id = req.header.id;
        tc.header.response = true;
        tc.header.truncated = true;
        tc.questions = req.questions.clone();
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
    let elapsed = resolve_through_tcp_fallback(addr);
    assert!(
        elapsed < Duration::from_secs(5),
        "잘린 응답을 버리고 제한 시간까지 기다렸다: {elapsed:?}"
    );
}

#[test]
fn a_larger_client_udp_size_is_not_passed_upstream() {
    let (sizes, seen) = std::sync::mpsc::channel();
    let addr = udp_server(([127, 0, 0, 1], 0), move |req| {
        let _ = sizes.send(req.opt().map(|opt| opt.class.0));
        answer_for(req, Ipv4Addr::new(1, 2, 3, 4))
    });
    let fwd = Forwarder::new(vec![addr], Duration::from_secs(2));
    for (client, upstream) in [(4096, 1232), (1232, 1232), (512, 512)] {
        let mut request = query("size.example.com");
        let edns = onetdns_proto::Edns {
            udp_payload: client,
            ..Default::default()
        };
        request.additionals.push(edns.try_to_record().unwrap());
        fwd.resolve(&request).unwrap();
        let sent = seen.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(sent, Some(upstream), "client {client}");
    }
}

#[test]
fn fails_over_to_second_upstream() {
    let blackhole = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let dead = blackhole.local_addr().unwrap();

    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while blackhole.recv_from(&mut buf).is_ok() {}
    });
    let alive = mock_udp(Ipv4Addr::new(1, 1, 1, 1));

    let fwd = Forwarder::new(vec![dead, alive], Duration::from_millis(300));
    let resp = fwd.resolve(&query("failover.example.com")).unwrap();
    assert_eq!(resp.answers.len(), 1);
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(1, 1, 1, 1)),
        _ => panic!("A 기대"),
    }
}

#[test]
fn fails_over_on_servfail_rcode() {
    let failing = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
    let healthy = mock_udp(Ipv4Addr::new(4, 3, 2, 1));
    let fwd = Forwarder::new(vec![failing, healthy], Duration::from_secs(2));

    let response = fwd.resolve(&query("rcode-failover.example.com")).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    match response.answers.first().map(|r| &r.rdata) {
        Some(RData::A(ip)) => assert_eq!(*ip, Ipv4Addr::new(4, 3, 2, 1)),
        other => panic!("두 번째 업스트림의 A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
    }
}

#[test]
fn query_statistics_penalizes_parseable_servfail() {
    let failing = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
    let healthy = mock_udp(Ipv4Addr::new(203, 0, 113, 8));
    let forwarder = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
        .with_strategy(Strategy::QueryStatistics);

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
        .with_stats_of(&forwarder.stats_handle());
    assert_eq!(
        rebuilt.stats[0].failures.load(Ordering::Relaxed),
        1,
        "다시 만든 포워더가 최근 실패를 잊었습니다"
    );
    forwarder
        .resolve(&query("statistics-after-reload.example.com"))
        .unwrap();
    assert_eq!(
        rebuilt.stats_handle().snapshot()[1].ok,
        2,
        "교체된 포워더에서 끝난 질의가 빠졌습니다"
    );
    let other = Forwarder::new(vec![healthy, failing], Duration::from_secs(2))
        .with_stats_of(&Forwarder::new(vec![healthy], Duration::from_secs(2)).stats_handle());
    assert!(
        other.stats[1].unmeasured(),
        "다른 상위 서버의 통계를 가져왔습니다"
    );
}

#[test]
fn an_upstream_not_asked_for_want_of_a_socket_keeps_its_record() {
    let forwarder = Forwarder::new(
        vec!["192.0.2.1:53".parse().unwrap()],
        Duration::from_secs(2),
    );
    let request = query("busy.example.com");
    let mut walk = Walk::start(&forwarder);
    let settled = walk.settle(
        &forwarder,
        0,
        Duration::ZERO,
        Waited::Alone,
        Err(ForwardError::Busy),
        &request,
    );
    assert!(settled.is_none());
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
    let request = query("busy.example.com");
    for (first, second) in [
        (ForwardError::Busy, ForwardError::Timeout),
        (ForwardError::Timeout, ForwardError::Busy),
    ] {
        let mut walk = Walk::start(&forwarder);
        for (upstream, error) in [first, second].into_iter().enumerate() {
            let result = Err(error);
            walk.settle(
                &forwarder,
                upstream,
                Duration::ZERO,
                Waited::Alone,
                result,
                &request,
            );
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
    let mut walk = Walk::start(&forwarder);
    let order: Vec<_> = (0..4)
        .map(|position| walk.upstream(&forwarder, position))
        .collect();
    assert_eq!(order, [1, 3, 2, 0], "빠른 상위 서버부터 묻지 않았습니다");
}

#[test]
fn fails_over_on_empty_noerror() {
    let lame = mock_udp_empty(ResponseCode::NoError.0, Duration::ZERO);
    let healthy = mock_udp(Ipv4Addr::new(6, 5, 4, 3));
    let fwd = Forwarder::new(vec![lame, healthy], Duration::from_secs(2));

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
    let fwd = Forwarder::new(vec![partial, healthy], Duration::from_secs(2));

    let response = fwd.resolve(&query("alias.example.com")).unwrap();
    assert!(response
        .answers
        .iter()
        .any(|record| record.rdata == RData::A(Ipv4Addr::new(9, 8, 7, 6))));
}

#[test]
fn all_upstreams_servfail_returns_servfail() {
    let a = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
    let b = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
    let fwd = Forwarder::new(vec![a, b], Duration::from_secs(2));

    let response = fwd.resolve(&query("allfail.example.com")).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::ServFail.0);
}

#[test]
fn unproven_nxdomain_fails_over() {
    let nx = mock_udp_empty(ResponseCode::NXDomain.0, Duration::ZERO);
    let healthy = mock_udp(Ipv4Addr::new(1, 2, 3, 4));
    let fwd = Forwarder::new(vec![nx, healthy], Duration::from_secs(2));

    let response = fwd.resolve(&query("nope.example.com")).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    assert!(response
        .answers
        .iter()
        .any(|record| record.rdata == RData::A(Ipv4Addr::new(1, 2, 3, 4))));
}

#[test]
fn no_upstream_errors() {
    let fwd = Forwarder::new(vec![], Duration::from_secs(1));
    assert!(matches!(
        fwd.resolve(&query("x.com")),
        Err(ForwardError::NoUpstream)
    ));
}

fn mock_udp_slow(ip: Ipv4Addr, delay: Duration) -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), move |req| {
        std::thread::sleep(delay);
        answer_for(req, ip)
    })
}

#[test]
fn every_strategy_notes_the_upstream_that_answered() {
    let failing = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
    let healthy = mock_udp(Ipv4Addr::new(4, 4, 4, 4));
    for strategy in [
        Strategy::Sequential,
        Strategy::RoundRobin,
        Strategy::QueryStatistics,
        Strategy::Parallel,
    ] {
        let fwd =
            Forwarder::new(vec![failing, healthy], Duration::from_secs(2)).with_strategy(strategy);
        clear_response_source();
        fwd.resolve(&query("source.example.com")).unwrap();
        match take_response_source() {
            Some(ResponseSource::Label(label)) => {
                assert_eq!(&*label, healthy.to_string(), "{strategy:?}")
            }
            _ => panic!("{strategy:?}: 응답한 업스트림이 기록되지 않았다"),
        }
    }
}

#[test]
fn every_strategy_notes_the_upstream_of_the_best_answer() {
    let empty = || mock_udp_empty(ResponseCode::NoError.0, Duration::ZERO);
    let failing = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
    let upstreams = vec![empty(), failing, empty()];
    for strategy in [
        Strategy::Sequential,
        Strategy::RoundRobin,
        Strategy::QueryStatistics,
        Strategy::Parallel,
    ] {
        let fwd = Forwarder::new(upstreams.clone(), Duration::from_secs(2)).with_strategy(strategy);
        clear_response_source();
        let answer = fwd.resolve(&query("best.example.com")).unwrap();
        assert_eq!(
            answer.header.rcode,
            ResponseCode::ServFail.0,
            "{strategy:?}"
        );
        match take_response_source() {
            Some(ResponseSource::Label(label)) => {
                assert_eq!(&*label, failing.to_string(), "{strategy:?}")
            }
            _ => panic!("{strategy:?}: 가장 나은 답을 준 업스트림이 기록되지 않았다"),
        }
    }
}

#[test]
fn parallel_picks_fastest() {
    let slow = mock_udp_slow(Ipv4Addr::new(2, 2, 2, 2), Duration::from_millis(600));
    let fast = mock_udp(Ipv4Addr::new(1, 1, 1, 1));
    let fwd =
        Forwarder::new(vec![slow, fast], Duration::from_secs(3)).with_strategy(Strategy::Parallel);

    let t0 = std::time::Instant::now();
    let resp = fwd.resolve(&query("race.example.com")).unwrap();
    let elapsed = t0.elapsed();
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(1, 1, 1, 1), "빠른 업스트림 응답"),
        _ => panic!("A 기대"),
    }

    assert!(
        elapsed < Duration::from_millis(400),
        "느린 업스트림 대기 안 함: {elapsed:?}"
    );
}

#[test]
fn a_dropped_forwarder_closes_its_parallel_threads() {
    let fwd = Forwarder::new(
        vec![mock_udp(Ipv4Addr::new(1, 1, 1, 1))],
        Duration::from_secs(3),
    )
    .with_strategy(Strategy::Parallel);
    let parallel = Arc::clone(&fwd.parallel);
    drop(fwd);
    assert!(
        matches!(
            parallel.submit(Box::new(|| {})),
            Err(onetdns_core::workers::Refused::Full(_))
        ),
        "버린 forwarder 의 풀이 닫히지 않았습니다"
    );
}

#[test]
fn parallel_prefers_final_over_fast_servfail() {
    let failing = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
    let healthy = mock_udp_slow(Ipv4Addr::new(3, 3, 3, 3), Duration::from_millis(80));
    let fwd = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
        .with_strategy(Strategy::Parallel);

    let response = fwd.resolve(&query("parallel-rcode.example.com")).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    match response.answers.first().map(|r| &r.rdata) {
        Some(RData::A(ip)) => assert_eq!(*ip, Ipv4Addr::new(3, 3, 3, 3)),
        other => panic!("정상 A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
    }
}

#[test]
fn parallel_counts_every_exchange_that_ended() {
    let fast = mock_udp(Ipv4Addr::new(1, 1, 1, 1));
    let slow = mock_udp_slow(Ipv4Addr::new(2, 2, 2, 2), Duration::from_millis(50));
    let forwarder =
        Forwarder::new(vec![fast, slow], Duration::from_secs(2)).with_strategy(Strategy::Parallel);
    let stats = forwarder.stats_handle();
    forwarder
        .resolve(&query("parallel-count.example.com"))
        .unwrap();
    let counted = || {
        stats
            .snapshot()
            .iter()
            .all(|report| (report.queries, report.ok) == (1, 1))
    };
    assert!(
        wait_until(Duration::from_secs(2), counted),
        "먼저 온 답 뒤에 끝난 교환이 통계에 남지 않았습니다: {:?}",
        stats.snapshot()
    );
}

#[test]
fn parallel_limit_is_concurrency_not_upstream_selection() {
    let failing = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
    let healthy = mock_udp(Ipv4Addr::new(8, 8, 4, 4));
    let forwarder = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
        .with_strategy(Strategy::Parallel)
        .with_parallel_limit(1);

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
    let blackhole = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let dead = blackhole.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while blackhole.recv_from(&mut buf).is_ok() {}
    });
    let alive = mock_udp(Ipv4Addr::new(7, 7, 7, 7));

    let fwd =
        Forwarder::new(vec![dead, alive], Duration::from_secs(5)).with_strategy(Strategy::Parallel);
    let t0 = std::time::Instant::now();
    let resp = fwd.resolve(&query("survive.example.com")).unwrap();
    assert_eq!(resp.answers.len(), 1);
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(7, 7, 7, 7)),
        _ => panic!("A 기대"),
    }

    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "죽은 업스트림 대기 안 함"
    );
}

#[test]
fn e2e_runtime_plus_forwarder() {
    use onetdns_runtime::{Handler, RequestCtx, UdpConfig, UdpServer};

    let up = mock_udp(Ipv4Addr::new(2, 2, 2, 2));

    struct FwdHandler {
        fwd: Forwarder,
    }
    impl Handler for FwdHandler {
        fn handle(&self, request: &Message, _ctx: &RequestCtx) -> Option<Message> {
            self.fwd.resolve(request).ok()
        }
    }

    let handler = Arc::new(FwdHandler {
        fwd: Forwarder::new(vec![up], Duration::from_secs(2)),
    });
    let cfg = UdpConfig {
        pin_cores: false,
        ..Default::default()
    };
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = UdpServer::serve(vec![socket], &handler, &cfg).unwrap();
    let addr = server.addr();

    let client = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client
        .send_to(&query("e2e.example.com").try_encode().unwrap(), addr)
        .unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = client.recv_from(&mut buf).unwrap();
    let resp = Message::parse(&buf[..n]).unwrap();

    assert_eq!(resp.header.id, 0xBEEF);
    assert_eq!(resp.answers.len(), 1);
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(2, 2, 2, 2)),
        _ => panic!("A 기대"),
    }
}

#[test]
fn an_answer_sent_before_the_deadline_passed_is_taken() {
    let blackholes = vec![SocketAddr::from(([192, 0, 2, 1], 53)); 2];
    let forwarder = Forwarder::new(blackholes, Duration::from_secs(1));
    let request = query("waiting.example");
    let (tx, rx) = mpsc::channel();
    tx.send((
        1,
        Ok((answer_for(&request, Ipv4Addr::LOCALHOST), RespClass::Final)),
    ))
    .unwrap();
    let passed = Instant::now();
    let mut walk = Walk::start(&forwarder);
    let found = first_final(&rx, 1, passed, &mut walk);
    assert_eq!(
        found.map(|(_, index)| index),
        Some(1),
        "기다리던 답을 버렸습니다"
    );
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
