use super::*;
use std::net::{Ipv4Addr, SocketAddr};

use crate::forwarder::{Forwarder, Strategy};
use crate::testing::{mock_udp, query};

#[test]
fn stats_recorded_for_all_strategies() {
    let good = mock_udp(Ipv4Addr::new(9, 9, 9, 9));
    for strategy in [
        Strategy::Sequential,
        Strategy::RoundRobin,
        Strategy::Parallel,
        Strategy::QueryStatistics,
    ] {
        let fwd = Forwarder::new(vec![good], Duration::from_secs(3)).with_strategy(strategy);
        let stats = fwd.stats_handle();
        fwd.resolve(&query("stat.test")).unwrap();
        fwd.resolve(&query("stat2.test")).unwrap();
        let snap = stats.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].queries, 2, "{strategy:?} 질의 수 기록");
        assert_eq!(snap[0].ok, 2, "{strategy:?} 성공 기록");
        assert_eq!(snap[0].fail, 0);
        assert!(snap[0].ewma_ms >= 0.0);
        assert_eq!(snap[0].label, good.to_string());
    }
}

#[test]
/// A label names a TLS server, which several addresses can serve.
fn upstreams_sharing_a_label_keep_their_own_stats() {
    let upstreams = || {
        ["127.0.0.1:853", "127.0.0.2:853"]
            .map(|address| crate::Upstream::dot(address.parse().unwrap(), "dns.example"))
            .to_vec()
    };
    let old = Forwarder::with_upstreams(upstreams(), Duration::from_secs(3));
    old.record_upstream_result(0, Duration::from_millis(10), true);
    let saved = old.stats_handle().snapshot();
    assert_eq!(saved[0].label, saved[1].label);

    let fresh = Forwarder::with_upstreams(upstreams(), Duration::from_secs(3));
    fresh.stats_handle().seed(&saved);
    fresh.stats_handle().add(&saved);
    let snap = fresh.stats_handle().snapshot();
    let queries: Vec<u64> = snap.iter().map(|r| r.queries).collect();
    assert_eq!(queries, [2, 0], "다른 주소의 통계가 섞였습니다");
}

#[test]
/// The file is older than what the process taken over from timed since saving it.
fn a_handed_over_latency_replaces_a_saved_one() {
    let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
    let report = |ewma_ms| UpstreamStatReport {
        label: good.to_string(),
        key: good.to_string(),
        queries: 1,
        ok: 1,
        fail: 0,
        ewma_ms,
    };
    let forwarder = Forwarder::new(vec![good], Duration::from_secs(3));
    forwarder.stats_handle().seed(&[report(500.0)]);
    forwarder.stats_handle().add(&[report(20.0)]);
    let snap = forwarder.stats_handle().snapshot();
    assert_eq!(
        snap[0].ewma_ms, 20.0,
        "파일의 지연이 인계받은 지연을 가렸습니다"
    );
}

#[test]
fn stats_seed_carries_over_by_key_without_clobbering_live() {
    let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
    let old = Forwarder::new(vec![good], Duration::from_secs(3));
    old.record_upstream_result(0, Duration::from_millis(10), true);
    let prev = old.stats_handle().snapshot();
    assert_eq!(prev[0].queries, 1);

    let fresh = Forwarder::new(vec![good], Duration::from_secs(3));
    fresh.stats_handle().seed(&prev);
    let snap = fresh.stats_handle().snapshot();
    assert_eq!(snap[0].queries, 1, "이전 통계 승계");
    assert_eq!(snap[0].ok, 1);

    let other: SocketAddr = "127.0.0.1:53002".parse().unwrap();
    let unrelated = Forwarder::new(vec![other], Duration::from_secs(3));
    unrelated.stats_handle().seed(&prev);
    assert_eq!(unrelated.stats_handle().snapshot()[0].queries, 0);

    let live = Forwarder::new(vec![good], Duration::from_secs(3));
    live.record_upstream_result(0, Duration::from_millis(20), true);
    live.record_upstream_result(0, Duration::from_millis(30), true);
    live.stats_handle().seed(&prev);
    assert_eq!(live.stats_handle().snapshot()[0].queries, 2, "라이브 우선");
}

#[test]
fn added_counts_sum_and_the_latency_average_stays_with_own_samples() {
    let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
    let elsewhere = Forwarder::new(vec![good], Duration::from_secs(3));
    elsewhere.record_upstream_result(0, Duration::from_millis(100), true);
    elsewhere.record_upstream_result(0, Duration::from_millis(100), false);
    let observed = elsewhere.stats_handle().snapshot();

    let idle = Forwarder::new(vec![good], Duration::from_secs(3));
    idle.stats_handle().add(&observed);
    let snap = idle.stats_handle().snapshot();
    assert_eq!((snap[0].queries, snap[0].ok, snap[0].fail), (2, 1, 1));
    assert_eq!(snap[0].ewma_ms, observed[0].ewma_ms);

    let live = Forwarder::new(vec![good], Duration::from_secs(3));
    live.record_upstream_result(0, Duration::from_millis(10), true);
    let own = live.stats_handle().snapshot()[0].ewma_ms;
    live.stats_handle().add(&observed);
    let snap = live.stats_handle().snapshot();
    assert_eq!((snap[0].queries, snap[0].ok, snap[0].fail), (3, 2, 1));
    assert_eq!(snap[0].ewma_ms, own);
}

#[test]
/// Counts read one after another can take in an answer between them.
fn a_snapshot_never_counts_more_answers_than_queries() {
    let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
    let forwarder = Forwarder::new(vec![good], Duration::from_secs(3));
    let stats = forwarder.stats_handle();
    stats.seed(&[UpstreamStatReport {
        label: good.to_string(),
        key: good.to_string(),
        queries: 10,
        ok: 11,
        fail: 0,
        ewma_ms: 5.0,
    }]);
    let snap = stats.snapshot();
    assert_eq!(
        (snap[0].queries, snap[0].ok, snap[0].fail),
        (11, 11, 0),
        "질의 수가 성공과 실패의 합과 다릅니다"
    );
}

#[test]
fn stats_record_failures_on_unreachable_upstream() {
    let blackhole = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = blackhole.local_addr().unwrap();
    let fwd = Forwarder::new(vec![addr], Duration::from_millis(80));
    let stats = fwd.stats_handle();
    assert!(fwd.resolve(&query("dead.test")).is_err());
    let snap = stats.snapshot();
    assert_eq!(snap[0].queries, 1);
    assert_eq!(snap[0].fail, 1);
    assert_eq!(snap[0].ok, 0);
}

#[test]
fn an_unmeasured_upstream_ranks_first_however_many_there_are() {
    let upstreams = 1 << 20;
    let measured = UpstreamStat::default();
    measured.record(Duration::ZERO, true);
    let unmeasured = UpstreamStat::default();
    assert!(
        unmeasured.rank(upstreams - 1, upstreams, 0) < measured.rank(0, upstreams, 0),
        "측정하지 않은 상위 서버가 측정한 서버 뒤로 밀렸습니다"
    );
}
