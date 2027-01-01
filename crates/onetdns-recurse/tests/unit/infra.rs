use super::*;
use std::net::{Ipv4Addr, SocketAddr};

use onetdns_proto::RecordType;

use crate::testing::{a_answer, asking_order, asking_order_at, spawn_server, AMPLE};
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
    r.infra_fail(dead.ip(), &zone, Instant::now());

    assert_eq!(
        asking_order(&r, &[dead, slow, fast], &zone),
        vec![fast, slow, dead]
    );
}

#[test]
fn infra_success_clears_fail_cooldown() {
    let r = Recursor::new(vec![], Duration::from_millis(100));
    let ip: IpAddr = "8.8.4.4".parse().unwrap();
    let zone = Name::from_str("example").unwrap();
    let now = Instant::now();
    r.infra_fail(ip, &zone, now);
    assert_eq!(r.health(ip, &zone, now), Some(Health::Silent));
    r.infra_success(ip, &zone, Duration::from_millis(10));
    assert_eq!(r.health(ip, &zone, now), Some(Health::Good));
}

#[test]
fn failed_servers_are_asked_last_until_cooldown_expires() {
    let r = Recursor::new(vec![], Duration::from_millis(100));
    let silent: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let lame: SocketAddr = "9.9.9.9:53".parse().unwrap();
    let healthy: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let zone = Name::from_str("example").unwrap();
    let now = Instant::now();
    r.infra_protocol_error(silent.ip(), &zone, now);
    r.infra_fail(silent.ip(), &zone, now);
    r.infra_protocol_error(lame.ip(), &zone, now);
    r.record_rtt(healthy.ip(), AMPLE);
    let order = |at| asking_order_at(&r, &[silent, lame, healthy], &zone, at);
    let expires = now + INFRA_FAIL_COOLDOWN;
    for at in [now, expires - Duration::from_nanos(1)] {
        assert_eq!(order(at), [healthy, lame, silent]);
    }
    assert_eq!(order(expires), [silent, lame, healthy]);
}

#[test]
fn a_preferred_family_comes_first_among_servers_as_good() {
    let ip4: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let ip6: SocketAddr = "[2606:4700::1111]:53".parse().unwrap();
    let zone = Name::root();
    let now = Instant::now();
    for (preferred, other) in [(ip4, ip6), (ip6, ip4)] {
        let r = Recursor::new(vec![], AMPLE).with_ip_family(true, true, Some(preferred.is_ipv6()));
        r.record_rtt(preferred.ip(), Duration::from_secs(1));
        let order = || asking_order_at(&r, &[other, preferred], &zone, now);
        assert_eq!(order(), [preferred, other]);
        r.infra_protocol_error(preferred.ip(), &zone, now);
        assert_eq!(
            order(),
            [other, preferred],
            "쓸모없는 답을 한 서버를 먼저 묻습니다"
        );
        r.infra_protocol_error(other.ip(), &zone, now);
        assert_eq!(order(), [preferred, other]);
    }
}

#[test]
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

    let recursor = Recursor::new(vec![recovered, silent], AMPLE).with_test_loopback();
    let zone = Name::root();
    recursor.infra_success(silent.ip(), &zone, Duration::from_millis(5));
    recursor.infra_fail(recovered.ip(), &zone, Instant::now());
    assert_eq!(
        asking_order(&recursor, &[recovered, silent], &zone),
        vec![silent, recovered]
    );

    let answer = recursor
        .resolve(&Name::from_str("recover").unwrap(), RecordType::A)
        .expect("답하지 않는 서버 다음에 되살아난 서버에 묻지 않았습니다");
    assert_eq!(answer.answers.len(), 1);
    drop(silent_sock);
}

#[test]
fn a_zone_whose_servers_all_failed_repeatedly_fails_fast() {
    let blackhole = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = blackhole.local_addr().unwrap();
    let recursor = Recursor::new(vec![server], AMPLE).with_test_loopback();
    let zone = Name::root();

    let started = Instant::now();
    let still_failing_at = started + AMPLE;
    for _ in 1..FAILURES_BEFORE_BACKOFF {
        recursor.infra_fail(server.ip(), &zone, still_failing_at);
    }
    assert_eq!(
        asking_order(&recursor, &[server], &zone),
        vec![server],
        "몇 번 실패했을 뿐인 서버는 여전히 물어야 합니다"
    );

    recursor.infra_fail(server.ip(), &zone, still_failing_at);
    assert_eq!(
        recursor
            .resolve(&Name::from_str("down").unwrap(), RecordType::A)
            .err(),
        Some(RecurseError::NoResponse)
    );
    assert!(
        started.elapsed() < AMPLE / 2,
        "내려간 서버에 다시 물었습니다: {:?}",
        started.elapsed()
    );
}

#[test]
fn the_probe_result_decides_whether_other_queries_ask_again() {
    let r = Recursor::new(vec![], AMPLE);
    let ip: IpAddr = "8.8.8.8".parse().unwrap();
    let server = SocketAddr::new(ip, 53);
    let zone = Name::from_str("example").unwrap();
    let order = |at| asking_order_at(&r, &[server], &zone, at);
    let failed_at = Instant::now();
    for _ in 0..FAILURES_BEFORE_BACKOFF {
        r.infra_fail(ip, &zone, failed_at);
    }
    let probed_at = failed_at + BACKOFF_BASE;
    assert_eq!(order(probed_at), [server]);
    let given_up = probed_at + r.timeout;
    assert!(
        order(given_up - Duration::from_nanos(1)).is_empty(),
        "probe 가 끝나기 전에 다른 질의도 물었습니다"
    );
    assert_eq!(
        order(given_up),
        [server],
        "결과가 오지 않은 probe 가 다음 probe 를 계속 막았습니다"
    );

    r.infra_fail(ip, &zone, given_up);
    assert!(order(given_up).is_empty());
    let retried_at = given_up + BACKOFF_BASE * 2;
    assert_eq!(
        order(retried_at),
        [server],
        "실패한 probe 가 backoff 뒤의 probe 를 막았습니다"
    );

    r.infra_protocol_error(ip, &zone, retried_at);
    for _ in 0..2 {
        assert_eq!(
            order(retried_at),
            [server],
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
    let recursor = Recursor::new(vec![server], Duration::from_millis(600)).with_test_loopback();
    let zone = Name::root();
    for _ in 0..FAILURES_BEFORE_BACKOFF {
        recursor.infra_fail(server.ip(), &zone, Instant::now());
    }
    std::thread::sleep(BACKOFF_BASE);

    let barrier = std::sync::Barrier::new(QUERIES);
    let waited: Vec<Duration> = std::thread::scope(|scope| {
        let queries: Vec<_> = (0..QUERIES)
            .map(|i| {
                let qname = Name::from_str(&format!("q{i}")).unwrap();
                let (recursor, barrier) = (&recursor, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    let started = Instant::now();
                    let _ = recursor.resolve(&qname, RecordType::A);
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
fn a_back_off_doubles_up_to_its_longest() {
    let secs = |failures| backoff(failures).map(|period| period.as_secs());
    assert_eq!([0, 2].map(secs), [None; 2]);
    let periods = [3, 4, 5, 11, 12, u8::MAX].map(secs);
    assert_eq!(periods, [1, 2, 4, 256, 300, 300].map(Some));
}

#[test]
fn a_down_server_backs_off_exponentially() {
    let r = Recursor::new(vec![], Duration::from_millis(100));
    let server: SocketAddr = "8.8.4.4:53".parse().unwrap();
    let zone = Name::from_str("example").unwrap();
    let fail = |at| r.infra_fail(server.ip(), &zone, at);
    let order = |at| asking_order_at(&r, &[server], &zone, at);
    let mut now = Instant::now();
    for _ in 0..FAILURES_BEFORE_BACKOFF {
        assert_eq!(order(now), [server]);
        fail(now);
    }
    for secs in (0..9).map(|doublings| 1 << doublings).chain([300; 256]) {
        let period = Duration::from_secs(secs);
        let of_an_earlier_query = now + period / 2;
        fail(of_an_earlier_query);
        let ends = of_an_earlier_query + period;
        assert!(
            order(ends - Duration::from_nanos(1)).is_empty(),
            "{period:?} 가 지나기 전에 물었습니다"
        );
        assert_eq!(order(ends), [server], "{period:?} 가 지났습니다");
        fail(ends);
        now = ends;
    }
}

#[test]
fn dns_protocol_error_does_not_open_transport_cooldown() {
    let recursor = Recursor::new(vec![], Duration::from_millis(100));
    let server: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let zone = Name::from_str("example").unwrap();

    recursor.infra_protocol_error(server.ip(), &zone, Instant::now());
    assert_eq!(
        asking_order(&recursor, &[server], &zone),
        vec![server],
        "SERVFAIL/REFUSED/lame response must remain a DNS response, not transport outage"
    );
}

#[test]
fn round_trip_time_is_shared_across_zones() {
    let recursor = Recursor::new(vec![], Duration::from_millis(100));
    let slow: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let fresh: SocketAddr = "9.9.9.9:53".parse().unwrap();
    let child = Name::from_str("ris.example").unwrap();
    let parent = Name::from_str("example").unwrap();

    recursor.infra_success(slow.ip(), &child, Duration::from_millis(800));
    assert_eq!(
        asking_order(&recursor, &[slow, fresh], &parent),
        vec![fresh, slow]
    );
}

#[test]
fn a_server_asked_too_late_to_answer_is_not_at_fault() {
    let server: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let zone = Name::root();
    let per_server = Duration::from_secs(1);
    for (waited, measured, blamed) in [(20, false, false), (200, true, false), (400, false, true)] {
        let recursor = Recursor::new(vec![], per_server);
        let now = Instant::now();
        for _ in 0..FAILURES_BEFORE_BACKOFF {
            let waited = Duration::from_millis(waited);
            recursor.infra_timeout(server.ip(), &zone, waited, per_server, now);
        }
        assert_eq!(
            recursor.srtt(server.ip()).is_some(),
            measured,
            "기다린 {waited} ms 를 왕복 시간으로 셌는지"
        );
        assert_eq!(
            asking_order_at(&recursor, &[server], &zone, now).is_empty(),
            blamed,
            "서버에 준 시간 {waited} ms"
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
    recursor.infra_fail(server.ip(), &failed_zone, Instant::now());

    assert_eq!(
        asking_order(&recursor, &[server, healthy], &failed_zone),
        vec![healthy, server]
    );

    let other = asking_order(&recursor, &[server, healthy], &other_zone);
    assert!(other.contains(&server) && other.contains(&healthy));
}
