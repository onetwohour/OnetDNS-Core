use super::*;
use std::net::{Ipv4Addr, SocketAddr};

use crate::forwarder::{Forwarder, Strategy};
use crate::testing::{mock_udp, query};
use crate::ForwardError;

#[test]
fn stats_recorded_for_all_strategies() {
    let good = mock_udp(Ipv4Addr::new(9, 9, 9, 9));
    for strategy in [
        Strategy::Sequential,
        Strategy::RoundRobin,
        Strategy::Parallel,
        Strategy::QueryStatistics,
    ] {
        let fwd = Forwarder::new(vec![good], Duration::from_secs(3))
            .with_strategy(strategy)
            .on_a_lane();
        fwd.resolve(&query("stat.test")).unwrap();
        fwd.resolve(&query("stat2.test")).unwrap();
        let snap = fwd.stats();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].queries, 2, "{strategy:?} 질의 수 기록");
        assert_eq!(snap[0].ok, 2, "{strategy:?} 성공 기록");
        assert_eq!(snap[0].fail, 0);
        assert!(snap[0].ewma_ms >= 0.0);
        assert_eq!(snap[0].label, good.to_string());
    }
}

#[test]
fn upstreams_sharing_a_label_keep_their_own_stats() {
    let upstreams = || {
        ["127.0.0.1:853", "127.0.0.2:853"]
            .map(|address| crate::Upstream::dot(address.parse().unwrap(), "dns.example"))
            .to_vec()
    };
    let old = Forwarder::with_upstreams(upstreams(), Duration::from_secs(3));
    old.record_upstream_result(0, Duration::from_millis(10), true);
    let saved = old.stats();
    assert_eq!(saved[0].label, saved[1].label);

    let fresh = Forwarder::with_upstreams(upstreams(), Duration::from_secs(3));
    fresh.seed_stats(&saved);
    fresh.add_stats(&saved);
    let snap = fresh.stats();
    let queries: Vec<u64> = snap.iter().map(|r| r.queries).collect();
    assert_eq!(queries, [2, 0], "다른 주소의 통계가 섞였습니다");
}

#[test]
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
    forwarder.seed_stats(&[report(500.0)]);
    forwarder.add_stats(&[report(20.0)]);
    let snap = forwarder.stats();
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
    let prev = old.stats();
    assert_eq!(prev[0].queries, 1);

    let fresh = Forwarder::new(vec![good], Duration::from_secs(3));
    fresh.seed_stats(&prev);
    let snap = fresh.stats();
    assert_eq!(snap[0].queries, 1, "이전 통계 승계");
    assert_eq!(snap[0].ok, 1);

    let other: SocketAddr = "127.0.0.1:53002".parse().unwrap();
    let unrelated = Forwarder::new(vec![other], Duration::from_secs(3));
    unrelated.seed_stats(&prev);
    assert_eq!(unrelated.stats()[0].queries, 0);

    let live = Forwarder::new(vec![good], Duration::from_secs(3));
    live.record_upstream_result(0, Duration::from_millis(20), true);
    live.record_upstream_result(0, Duration::from_millis(30), true);
    live.seed_stats(&prev);
    assert_eq!(live.stats()[0].queries, 2, "라이브 우선");
}

#[test]
fn added_counts_sum_and_the_latency_average_stays_with_own_samples() {
    let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
    let elsewhere = Forwarder::new(vec![good], Duration::from_secs(3));
    elsewhere.record_upstream_result(0, Duration::from_millis(100), true);
    elsewhere.record_upstream_result(0, Duration::from_millis(100), false);
    let observed = elsewhere.stats();

    let idle = Forwarder::new(vec![good], Duration::from_secs(3));
    idle.add_stats(&observed);
    let snap = idle.stats();
    assert_eq!((snap[0].queries, snap[0].ok, snap[0].fail), (2, 1, 1));
    assert_eq!(snap[0].ewma_ms, observed[0].ewma_ms);

    let live = Forwarder::new(vec![good], Duration::from_secs(3));
    live.record_upstream_result(0, Duration::from_millis(10), true);
    let own = live.stats()[0].ewma_ms;
    live.add_stats(&observed);
    let snap = live.stats();
    assert_eq!((snap[0].queries, snap[0].ok, snap[0].fail), (3, 2, 1));
    assert_eq!(snap[0].ewma_ms, own);
}

#[test]
fn a_snapshot_never_counts_more_answers_than_queries() {
    let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
    let forwarder = Forwarder::new(vec![good], Duration::from_secs(3));
    forwarder.seed_stats(&[UpstreamStatReport {
        label: good.to_string(),
        key: good.to_string(),
        queries: 10,
        ok: 11,
        fail: 0,
        ewma_ms: 5.0,
    }]);
    let snap = forwarder.stats();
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
    let fwd = Arc::new(Forwarder::new(vec![addr], Duration::from_millis(80)));
    let unanswered = fwd.resolve(&query("dead.test"));
    assert_eq!(unanswered.err(), Some(ForwardError::Timeout));
    let snap = fwd.stats();
    assert_eq!(snap[0].queries, 1);
    assert_eq!(snap[0].fail, 1);
    assert_eq!(snap[0].ok, 0);
}

#[test]
fn an_upstream_that_cannot_be_asked_is_counted_as_failing() {
    let broadcast = (Ipv4Addr::BROADCAST, 53).into();
    let healthy = mock_udp(Ipv4Addr::new(10, 0, 2, 1));
    let fwd = Forwarder::new(vec![broadcast, healthy], Duration::from_secs(2)).on_a_lane();
    assert_eq!(fwd.resolve_from(&query("sent.test")).unwrap().1, 1);
    let counted = fwd.stats();
    assert_eq!((counted[0].ok, counted[0].fail), (0, 1));
}

#[test]
fn an_unmeasured_upstream_ranks_first_however_many_there_are() {
    let upstreams = 1 << 20;
    let measured = UpstreamStat::default();
    measured.record(Duration::ZERO, Waited::Alone, true);
    let unmeasured = UpstreamStat::default();
    assert!(
        unmeasured.rank(upstreams - 1, upstreams, 0) < measured.rank(0, upstreams, 0),
        "측정하지 않은 상위 서버가 측정한 서버 뒤로 밀렸습니다"
    );
}

#[test]
fn patience_is_twice_the_slowest_answer_of_late() {
    let millis = Duration::from_millis;
    let stat = UpstreamStat::default();
    assert_eq!(stat.patience(), INITIAL_RTO);
    stat.record(millis(400), Waited::Behind, true);
    assert_eq!(stat.patience(), INITIAL_RTO, "줄을 선 시간을 세었습니다");
    stat.record(Duration::ZERO, Waited::Alone, true);
    assert_eq!(stat.patience(), MIN_PATIENCE);
    for (elapsed, patience) in [(200, 400), (300, 600), (5, 590)] {
        stat.record(millis(elapsed), Waited::Alone, true);
        let off = stat.patience().abs_diff(millis(patience));
        assert!(
            off < millis(1),
            "{elapsed} ms 답 뒤에 {:?}",
            stat.patience()
        );
    }
    let answers = (0..).take_while(|_| {
        stat.record(millis(5), Waited::Alone, false);
        stat.patience() > MIN_PATIENCE
    });
    assert_eq!(answers.count(), 112);
    stat.record(Duration::MAX, Waited::Alone, true);
    assert_eq!(stat.patience(), INITIAL_RTO);
    stat.record(millis(5), Waited::Alone, true);
    assert!(
        stat.patience() < INITIAL_RTO,
        "늦은 답 하나를 오래 기억합니다"
    );
    assert!(!stat.unmeasured());
}

#[test]
fn a_query_sent_again_only_lengthens_the_wait_for_the_next_answer() {
    let millis = Duration::from_millis;
    let stat = UpstreamStat::default();
    stat.record(millis(1_100), Waited::Resent, true);
    assert_eq!(stat.patience(), INITIAL_RTO);
    stat.record(millis(60), Waited::Alone, true);
    stat.record(millis(180), Waited::Resent, true);
    assert_eq!(stat.patience(), millis(360));
    stat.record(millis(20), Waited::Behind, true);
    assert_eq!(stat.patience(), millis(360), "줄을 선 답으로 정했습니다");
    stat.record(millis(20), Waited::Alone, true);
    let off = stat.patience().abs_diff(millis(120));
    assert!(
        off < millis(3),
        "손실 하나로 {:?}까지 늘었습니다",
        stat.patience()
    );
}

#[test]
fn a_server_that_answered_on_one_connection_twice_is_not_given_up_at_the_first_silence() {
    let stat = UpstreamStat::default();
    stat.note_second_answer();
    assert!(stat.keeps_answering());
    stat.note_no_second_answer();
    assert!(!stat.keeps_answering() && !stat.answers_once());
    stat.note_no_second_answer();
    assert!(stat.answers_once());
}

#[test]
fn a_carried_latency_leaves_the_slowest_answer() {
    let stat = UpstreamStat::default();
    stat.record(Duration::from_millis(200), Waited::Alone, true);
    assert!(stat.carry(7.0, |_| true));
    assert_eq!(stat.latency().ms, 7.0);
    assert!(stat.latency().origin == Origin::Inherited);
    assert_eq!(stat.patience(), Duration::from_millis(400));
}
