use super::*;
use std::net::Ipv4Addr;

use onetdns_proto::RecordType;

use crate::exchange::make_query;
use crate::testing::{a_answer, spawn_server};
use crate::RecurseError;

impl InfraKey {
    pub(crate) fn new(ip: IpAddr, zone: &Name) -> Self {
        Self(Self::write(ip, zone, &mut [0; INFRA_KEY_MAX]).into())
    }
}

#[test]
fn infra_orders_fast_first_failed_last() {
    let r = Recursor::new(vec![], Duration::from_millis(100));
    let fast: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let slow: SocketAddr = "9.9.9.9:53".parse().unwrap();
    let dead: SocketAddr = "1.0.0.1:53".parse().unwrap();
    let zone = Name::from_str("example").unwrap();
    r.infra_success(fast.ip(), &zone, Duration::from_millis(5));
    r.infra_success(slow.ip(), &zone, Duration::from_millis(200));
    r.infra_fail(dead.ip(), &zone);

    assert_eq!(
        r.order_by_infra(&[dead, slow, fast], &zone),
        vec![fast, slow, dead]
    );
}

#[test]
fn infra_success_clears_fail_cooldown() {
    let r = Recursor::new(vec![], Duration::from_millis(100));
    let ip: IpAddr = "8.8.4.4".parse().unwrap();
    let zone = Name::from_str("example").unwrap();
    let key = InfraKey::new(ip, &zone);
    let score =
        |r: &Recursor| infra_score(r.infra.lock(&key).peek(&key), r.srtt(ip), Instant::now());
    r.infra_fail(ip, &zone);
    assert!(score(&r) >= INFRA_FAIL_PENALTY_MS, "실패는 큰 점수");

    r.infra_success(ip, &zone, Duration::from_millis(10));
    assert!(score(&r) < 100, "성공 후 작은 점수");
}

#[test]
/// Pushed back but still listed, since the query must ask it when the first server does not
/// answer.
fn failed_servers_are_asked_last_until_cooldown_expires() {
    let r = Recursor::new(vec![], Duration::from_millis(100));
    let failed: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let healthy: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let zone = Name::from_str("example").unwrap();
    let key = InfraKey::new(failed.ip(), &zone);
    r.infra_fail(failed.ip(), &zone);
    assert_eq!(
        r.order_by_infra(&[failed, healthy], &zone),
        vec![healthy, failed]
    );

    {
        let mut infra = r.infra.lock(&key);
        infra.get_mut(&key).unwrap().last_fail =
            Instant::now().checked_sub(INFRA_FAIL_COOLDOWN + Duration::from_secs(1));
    }
    let ordered = r.order_by_infra(&[failed, healthy], &zone);
    assert!(ordered.contains(&failed) && ordered.contains(&healthy));
}

#[test]
/// Dropping a once-failed server from the list would fail the query when the remaining server
/// is silent, even though the dropped one has recovered.
fn a_recently_failed_server_is_still_asked_when_the_preferred_one_is_silent() {
    const PORT: u16 = 5425;
    let recovered = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 94)), PORT);
    let silent_sock = onetdns_core::udp::bind(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 95)),
        PORT,
    ))
    .unwrap();
    let silent = silent_sock.local_addr().unwrap();
    spawn_server("127.0.0.94", PORT, |req| {
        a_answer(req, Ipv4Addr::new(192, 0, 2, 94))
    });

    let recursor = Recursor::new(vec![], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback();
    let zone = Name::from_str("recover.test").unwrap();
    recursor.infra_success(silent.ip(), &zone, Duration::from_millis(5));
    recursor.infra_fail(recovered.ip(), &zone);
    assert_eq!(
        recursor.order_by_infra(&[recovered, silent], &zone),
        vec![silent, recovered]
    );

    let query = make_query(
        &Name::from_str("a.recover.test").unwrap(),
        RecordType::A,
        false,
    );
    let answer = recursor
        .query_any(
            &[recovered, silent],
            &query,
            &zone,
            recursor.query_deadline(),
        )
        .expect("답하지 않는 서버 다음에 되살아난 서버에 묻지 않았습니다");
    assert_eq!(answer.answers.len(), 1);
    drop(silent_sock);
}

#[test]
/// A server that failed once may have lost one packet and is still asked. Asking servers that
/// failed repeatedly would spend the full timeout on each query, and ending in `NoReachableNs`
/// would keep the bin from moving to the fallback.
fn a_zone_whose_servers_all_failed_repeatedly_fails_fast() {
    let blackhole = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = blackhole.local_addr().unwrap();
    let recursor = Recursor::new(vec![], Duration::from_secs(2))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let zone = Name::from_str("down.test").unwrap();
    let query = make_query(
        &Name::from_str("a.down.test").unwrap(),
        RecordType::A,
        false,
    );

    for _ in 1..SERVER_DOWN_AFTER_FAILURES {
        recursor.infra_fail(server.ip(), &zone);
    }
    assert_eq!(
        recursor.order_by_infra(&[server], &zone),
        vec![server],
        "몇 번 실패했을 뿐인 서버는 여전히 물어야 합니다"
    );

    recursor.infra_fail(server.ip(), &zone);
    let started = Instant::now();
    assert!(matches!(
        recursor.query_any(&[server], &query, &zone, recursor.query_deadline()),
        Err(RecurseError::NoResponse)
    ));
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "내려간 서버에 다시 물었습니다: {:?}",
        started.elapsed()
    );
}

#[test]
fn the_probe_result_decides_whether_other_queries_ask_again() {
    let r = Recursor::new(vec![], Duration::from_secs(1));
    let ip: IpAddr = "192.0.2.54".parse().unwrap();
    let server = SocketAddr::new(ip, 53);
    let zone = Name::from_str("example").unwrap();
    let key = InfraKey::new(ip, &zone);
    let end_back_off = |r: &Recursor| {
        r.infra.lock(&key).get_mut(&key).unwrap().last_fail =
            Instant::now().checked_sub(SERVER_DOWN_BASE * 4);
    };
    for _ in 0..SERVER_DOWN_AFTER_FAILURES {
        r.infra_fail(ip, &zone);
    }
    end_back_off(&r);
    assert_eq!(r.order_by_infra(&[server], &zone), vec![server]);
    assert!(
        r.order_by_infra(&[server], &zone).is_empty(),
        "probe 가 끝나기 전에 다른 질의도 물었습니다"
    );

    r.infra.lock(&key).get_mut(&key).unwrap().probing_until =
        Instant::now().checked_sub(Duration::from_millis(1));
    assert_eq!(
        r.order_by_infra(&[server], &zone),
        vec![server],
        "결과가 오지 않은 probe 가 다음 probe 를 계속 막았습니다"
    );

    r.infra_fail(ip, &zone);
    assert!(r.order_by_infra(&[server], &zone).is_empty());
    end_back_off(&r);
    assert_eq!(
        r.order_by_infra(&[server], &zone),
        vec![server],
        "실패한 probe 가 backoff 뒤의 probe 를 막았습니다"
    );

    r.infra_protocol_error(ip, &zone);
    for _ in 0..2 {
        assert_eq!(
            r.order_by_infra(&[server], &zone),
            vec![server],
            "답한 서버를 계속 probe 로만 물었습니다"
        );
    }
}

#[test]
fn a_server_whose_back_off_ended_is_probed_by_one_query() {
    const QUERIES: usize = 16;
    let blackhole = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    blackhole
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let server = blackhole.local_addr().unwrap();
    let recursor = Recursor::new(vec![], Duration::from_millis(600))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let zone = Name::from_str("probe.test").unwrap();
    for _ in 0..SERVER_DOWN_AFTER_FAILURES {
        recursor.infra_fail(server.ip(), &zone);
    }
    let key = InfraKey::new(server.ip(), &zone);
    recursor.infra.lock(&key).get_mut(&key).unwrap().last_fail =
        Instant::now().checked_sub(SERVER_DOWN_BASE + Duration::from_secs(1));

    let barrier = std::sync::Barrier::new(QUERIES);
    let waited: Vec<Duration> = std::thread::scope(|scope| {
        let queries: Vec<_> = (0..QUERIES)
            .map(|i| {
                let query = make_query(
                    &Name::from_str(&format!("q{i}.probe.test")).unwrap(),
                    RecordType::A,
                    false,
                );
                let (recursor, barrier, zone) = (&recursor, &barrier, &zone);
                scope.spawn(move || {
                    barrier.wait();
                    let started = Instant::now();
                    let _ = recursor.query_any(&[server], &query, zone, recursor.query_deadline());
                    started.elapsed()
                })
            })
            .collect();
        queries.into_iter().map(|q| q.join().unwrap()).collect()
    });
    let mut sent = 0;
    let mut buf = [0u8; 512];
    while blackhole.recv(&mut buf).is_ok() {
        sent += 1;
    }
    let waiting = waited
        .iter()
        .filter(|waited| **waited >= Duration::from_millis(300))
        .count();
    assert_eq!(
        (sent, waiting),
        (1, 1),
        "backoff 가 끝난 서버에 (보낸 질의, 제한 시간을 다 쓴 질의)가 하나씩이어야 합니다"
    );
}

#[test]
/// Failures while the server is down are not counted, so queries sent just before it went down
/// do not push the back-off straight to the maximum.
fn a_down_server_backs_off_exponentially() {
    let r = Recursor::new(vec![], Duration::from_millis(100));
    let ip: IpAddr = "192.0.2.53".parse().unwrap();
    let server = SocketAddr::new(ip, 53);
    let zone = Name::from_str("example").unwrap();
    let key = InfraKey::new(ip, &zone);
    let failed_ago = |r: &Recursor, ago: Duration| {
        r.infra.lock(&key).get_mut(&key).unwrap().last_fail = Instant::now().checked_sub(ago);
    };

    for _ in 0..SERVER_DOWN_AFTER_FAILURES + 3 {
        r.infra_fail(ip, &zone);
    }
    assert_eq!(
        r.infra.lock(&key).peek(&key).unwrap().consecutive_failures,
        SERVER_DOWN_AFTER_FAILURES,
        "내려가 있는 동안의 실패를 셌습니다"
    );
    assert!(r.order_by_infra(&[server], &zone).is_empty());

    let half = SERVER_DOWN_BASE / 2;
    failed_ago(&r, SERVER_DOWN_BASE + half);
    assert_eq!(r.order_by_infra(&[server], &zone), vec![server]);

    r.infra_fail(ip, &zone);
    failed_ago(&r, SERVER_DOWN_BASE + half);
    assert!(
        r.order_by_infra(&[server], &zone).is_empty(),
        "다시 실패했는데 묻지 않는 기간이 늘지 않았습니다"
    );
    failed_ago(&r, SERVER_DOWN_BASE * 2 + half);
    assert_eq!(r.order_by_infra(&[server], &zone), vec![server]);

    // Moves the check time forward rather than the failure time back: Instant counts from
    // around boot, so on a host up for less than the maximum the failure time cannot move that
    // far back.
    let mut infra = r.infra.lock(&key);
    let state = infra.get_mut(&key).unwrap();
    state.consecutive_failures = u8::MAX;
    let failed_at = state.last_fail.expect("마지막 실패 시각");
    assert!(state.down(failed_at + SERVER_DOWN_MAX - Duration::from_secs(1)));
    assert!(
        !state.down(failed_at + SERVER_DOWN_MAX + Duration::from_secs(1)),
        "묻지 않는 기간이 상한을 넘었습니다"
    );
}

#[test]
fn dns_protocol_error_does_not_open_transport_cooldown() {
    let recursor = Recursor::new(vec![], Duration::from_millis(100));
    let server: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let zone = Name::from_str("example").unwrap();

    recursor.infra_protocol_error(server.ip(), &zone);
    assert_eq!(
        recursor.order_by_infra(&[server], &zone),
        vec![server],
        "SERVFAIL/REFUSED/lame response must remain a DNS response, not transport outage"
    );
}

#[test]
/// Parent and child zones often share servers; treating a server measured slow in the child as
/// new in the parent would ask it first for the parent's DNSKEY.
fn round_trip_time_is_shared_across_zones() {
    let recursor = Recursor::new(vec![], Duration::from_millis(100));
    let slow: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let fresh: SocketAddr = "9.9.9.9:53".parse().unwrap();
    let child = Name::from_str("ris.example").unwrap();
    let parent = Name::from_str("example").unwrap();

    recursor.infra_success(slow.ip(), &child, Duration::from_millis(800));
    assert_eq!(
        recursor.order_by_infra(&[slow, fresh], &parent),
        vec![fresh, slow]
    );
}

#[test]
/// A client could spend the query's time on a slow server of its own, then lead the query to any
/// other server.
fn a_server_asked_too_late_to_answer_is_not_at_fault() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = silent.local_addr().unwrap();
    let zone = Name::root();
    let query = make_query(&Name::from_str("example").unwrap(), RecordType::A, false);
    for (given, blamed) in [(50, false), (500, true)] {
        let recursor = Recursor::new(vec![], Duration::from_millis(500)).with_test_loopback();
        for _ in 0..3 {
            let deadline = Instant::now() + Duration::from_millis(given);
            assert_eq!(
                recursor.query_any(&[server], &query, &zone, deadline).err(),
                Some(RecurseError::NoResponse)
            );
        }
        assert_eq!(
            recursor.order_by_infra(&[server], &zone).is_empty(),
            blamed,
            "서버에 준 시간 {given} ms"
        );
    }
}

#[test]
fn infra_failure_is_scoped_to_zone() {
    let recursor = Recursor::new(vec![], Duration::from_millis(100));
    let server: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let failed_zone = Name::from_str("example").unwrap();
    let other_zone = Name::from_str("net").unwrap();

    let healthy: SocketAddr = "1.1.1.1:53".parse().unwrap();
    recursor.infra_fail(server.ip(), &failed_zone);

    assert_eq!(
        recursor.order_by_infra(&[server, healthy], &failed_zone),
        vec![healthy, server]
    );

    let other = recursor.order_by_infra(&[server, healthy], &other_zone);
    assert!(other.contains(&server) && other.contains(&healthy));
}
