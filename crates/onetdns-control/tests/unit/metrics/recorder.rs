use super::*;
use std::time::Duration;

use onetdns_core::{unix_now_ms, MutexExt};

use crate::metrics::testing::{push_event, wait_collected};
use crate::metrics::{channel, QueryEvent};

#[test]
/// A record held back during a round wakes the collector when the round ends, not before.
fn a_held_wakeup_is_sent_on_release() {
    let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    let deadline = Instant::now() + Duration::from_secs(2);
    while !recorder.collector_idle.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        recorder.collector_idle.load(Ordering::Acquire),
        "수집기가 쉬지 않는다"
    );
    let name = Name::from_str("held.example.").unwrap();
    recorder.hold_log();
    recorder.record(
        Transport::Do53Udp,
        Action::Resolved,
        "127.0.0.1".parse().unwrap(),
        Some(&name),
        Some(RecordType::A),
        true,
        true,
    );
    assert_eq!(
        recorder.metrics().snapshot().total,
        1,
        "계수는 기다리지 않는다"
    );
    assert!(WAKE_HELD.get(), "깨우기를 미뤄 두지 않았다");
    recorder.release_log();
    assert!(!WAKE_HELD.get());
    let deadline = Instant::now() + Duration::from_secs(2);
    while stats.recent(4).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(stats.recent(4).len(), 1);
}

#[test]
/// What the records carry reaches the query log, and the client is masked before it is kept.
fn records_reach_the_log_with_their_fields() {
    let (recorder, stats) = channel(
        64,
        100,
        0,
        RecorderOpts {
            anonymize: Some(AnonymizePrefixes { v4: 24, v6: 48 }),
            ..RecorderOpts::default()
        },
        PersistOpts::default(),
    );
    let name = Name::from_str("Fields.Example.").unwrap();
    recorder.record_detailed(
        Transport::DoH,
        Action::Blocked,
        "192.0.2.77".parse().unwrap(),
        QueryName::Wire(name.as_uncompressed_wire()),
        Some(RecordType::AAAA),
        true,
        true,
        EventDiag {
            rcode: Rcode::Code(3),
            reason: "FILTER_BLOCKED",
            rule: "||fields.example^",
            list: "ads",
            ..Default::default()
        },
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while stats.recent(4).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let event = stats.recent(4).remove(0);
    assert_eq!(event.client.to_string(), "192.0.2.0");
    assert_eq!(event.name.unwrap().to_string(), "Fields.Example.");
    assert_eq!(event.qtype, "AAAA");
    assert_eq!(event.transport, Transport::DoH.name());
    assert_eq!(event.action, "blocked");
    assert_eq!(event.rcode, "NXDOMAIN");
    assert_eq!(event.rule, "||fields.example^");
    assert_eq!(event.list, "ads");
    let top = stats.top(4);
    assert_eq!(top.blocked, [("fields.example.".to_string(), 1)]);
    assert_eq!(top.clients, [("192.0.2.0/24".to_string(), 1)]);
}

#[test]
/// Headless deployments have neither a management listener nor files, so nothing collected here
/// can be read.
fn nothing_is_collected_when_nobody_can_read_it() {
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), PersistOpts::default());
    let name = Name::from_str("unread.example").unwrap();
    let hit = || {
        let _timer = RequestTimer::start();
        recorder.record_cache(true);
        recorder.record(
            Transport::Do53Udp,
            Action::Resolved,
            "127.0.0.1".parse().unwrap(),
            Some(&name),
            Some(RecordType::A),
            true,
            true,
        );
        let deadline = Instant::now() + Duration::from_millis(500);
        while stats.recent(8).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let counted = || {
        let totals = recorder.metrics().snapshot();
        (totals.total, totals.latency_count, totals.cache_lookups)
    };

    recorder.set_collecting(false);
    hit();
    assert_eq!(counted(), (0, 0, 0), "볼 곳이 없는데 누적 통계를 셌습니다");
    assert!(
        stats.recent(8).is_empty(),
        "볼 곳이 없는데 질의 기록을 남겼습니다"
    );

    // Control: once there is a reader, the same calls must be recorded. Without this, the
    // assertion above would pass even with a completely broken recorder.
    recorder.set_collecting(true);
    hit();
    assert_eq!(
        counted(),
        (1, 1, 1),
        "볼 곳이 있는데 누적 통계를 세지 않았습니다"
    );
    assert_eq!(
        stats.recent(8).len(),
        1,
        "볼 곳이 있는데 질의 기록을 남기지 않았습니다"
    );
}

#[test]
fn reconfigure_preserves_accumulated_metrics() {
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), PersistOpts::default());
    let name = Name::from_str("keep.example").unwrap();
    for _ in 0..3 {
        recorder.record(
            Transport::Do53Udp,
            Action::Resolved,
            "127.0.0.1".parse().unwrap(),
            Some(&name),
            Some(RecordType::A),
            true,
            true,
        );
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    while stats.recent(8).len() < 3 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(recorder.metrics().snapshot().total, 3);
    assert_eq!(stats.recent(8).len(), 3);

    recorder.reconfigure(
        false,
        Some(AnonymizePrefixes { v4: 24, v6: 48 }),
        vec!["x".into()],
        16,
        120,
        600,
    );

    assert_eq!(
        recorder.metrics().snapshot().total,
        3,
        "reconfigure 후 누적 통계 보존"
    );
    assert_eq!(stats.recent(8).len(), 3, "reconfigure 후 질의 로그 보존");
}

#[test]
fn reconfigure_trims_recent_log_immediately() {
    let (recorder, stats) = channel(8, 8, 0, RecorderOpts::default(), PersistOpts::default());
    {
        let mut recent = stats.recent.lock_recover();
        for index in 0..5u64 {
            push_event(
                &mut recent,
                QueryEvent {
                    id: index + 1,
                    ts_ms: unix_now_ms(),
                    client: "127.0.0.1".parse().expect("테스트용 주소"),
                    name: Some(
                        Name::from_str(&format!("{index}.example.")).expect("테스트용 이름"),
                    ),
                    qtype: "A".into(),
                    transport: "do53-udp",
                    action: "resolved",
                    rcode: "NOERROR".into(),
                    reason: String::new(),
                    stage: String::new(),
                    detail: String::new(),
                    answers: String::new(),
                    upstream: String::new(),
                    rule: String::new(),
                    list: String::new(),
                    latency_us: 0,
                    flags: 0,
                    client_id: String::new(),
                    profile: None,
                    response_size: 0,
                    log: true,
                    stat: false,
                },
            );
        }
    }
    recorder.reconfigure(true, None, Vec::new(), 2, 0, 0);
    let recent = stats.recent(8);
    assert_eq!(recent.len(), 2);
    assert_eq!(
        recent[0].name.as_ref().map(Name::to_string),
        Some("4.example.".to_string())
    );
    assert_eq!(
        recent[1].name.as_ref().map(Name::to_string),
        Some("3.example.".to_string())
    );
}

#[test]
/// Values that only go into the query log are not built while it is off; if that optimization
/// emptied the stats too, the top lists would be empty. With it on, the values must actually be
/// carried.
fn querylog_off_still_counts_stats_and_on_carries_detail() {
    let name = Name::from_str("gated.example.").unwrap();
    let shot = |querylog: bool| {
        let (recorder, stats) = channel(
            64,
            100,
            0,
            RecorderOpts {
                querylog,
                ..RecorderOpts::default()
            },
            PersistOpts::default(),
        );
        recorder.record(
            Transport::Do53Udp,
            Action::Resolved,
            "127.0.0.1".parse().unwrap(),
            Some(&name),
            Some(RecordType::A),
            true,
            true,
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while recorder.metrics().snapshot().total == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut top = stats.top(4);
        let mut seen = stats.recent(4);
        for _ in 0..100 {
            if !top.domains.is_empty() && (!querylog || !seen.is_empty()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            top = stats.top(4);
            seen = stats.recent(4);
        }
        (top, seen)
    };

    let (top_off, seen_off) = shot(false);
    assert!(
        top_off.domains.iter().any(|(d, _)| d == "gated.example."),
        "기록을 꺼도 상위 이름 집계는 남아야 합니다"
    );
    assert!(
        seen_off.is_empty(),
        "기록이 꺼졌으면 질의 로그는 비어야 합니다"
    );

    let (top_on, seen_on) = shot(true);
    assert!(
        top_on.domains.iter().any(|(d, _)| d == "gated.example."),
        "기록을 켜도 집계는 그대로여야 합니다"
    );
    assert_eq!(seen_on.len(), 1, "기록이 켜졌으면 항목이 남아야 합니다");
    assert_eq!(seen_on[0].rcode, "NOERROR", "응답 코드가 실려야 합니다");
    assert_eq!(seen_on[0].qtype, "A", "질의 종류가 실려야 합니다");
}

#[test]
/// With an empty ignore list, the lock is never taken.
fn ignored_active_flag_gates_stat_counting() {
    let (rec, _stats) = channel(16, 100, 0, RecorderOpts::default(), PersistOpts::default());
    let total = || rec.metrics().snapshot().total;
    let ignored = Name::from_str("ignored.test").unwrap();
    let other = Name::from_str("other.test").unwrap();
    let record = |name: &Name| {
        rec.record(
            Transport::Do53Udp,
            Action::Resolved,
            "1.2.3.4".parse().unwrap(),
            Some(name),
            Some(RecordType::A),
            true,
            true,
        );
    };

    record(&ignored);
    assert_eq!(total(), 1);

    rec.reconfigure(true, None, vec!["ignored.test".to_string()], 100, 0, 0);
    record(&ignored);
    assert_eq!(total(), 1, "무시 도메인은 카운트되지 않음");

    record(&other);
    assert_eq!(total(), 2, "무시목록 밖 도메인은 카운트");
}

#[test]
/// Cache lookups count with the record of the request they belong to, so the hit rate covers the
/// queries the totals count. Those a nested request leaves without a record count with the outer
/// one, and none count outside a request or for one that made no record.
fn cache_lookups_count_with_their_request() {
    let (rec, _stats) = channel(16, 100, 0, RecorderOpts::default(), PersistOpts::default());
    rec.reconfigure(true, None, vec!["ignored.test".to_string()], 100, 0, 0);
    let counted = || {
        let snapshot = rec.metrics().snapshot();
        (snapshot.cache_lookups, snapshot.cache_hits)
    };
    let ignored = Name::from_str("ignored.test").unwrap();
    let other = Name::from_str("other.test").unwrap();
    let ask = |stat: bool, name: &Name| {
        rec.record(
            Transport::Do53Udp,
            Action::Resolved,
            "127.0.0.1".parse().unwrap(),
            name,
            Some(RecordType::A),
            false,
            stat,
        );
    };
    let request = |hit: bool, stat: bool, name: &Name| {
        let _timer = RequestTimer::start();
        {
            let _inner = RequestTimer::start();
            rec.record_cache(hit);
        }
        ask(stat, name);
    };

    request(true, false, &other);
    request(true, true, &ignored);
    assert_eq!(counted(), (0, 0), "통계에서 뺀 질의의 캐시 조회를 셌습니다");
    request(true, true, &other);
    request(false, true, &other);
    assert_eq!(counted(), (2, 1), "세는 질의의 캐시 조회를 빠뜨렸습니다");

    rec.record_cache(true);
    request(false, true, &other);
    assert_eq!(counted(), (3, 1), "요청 밖의 캐시 조회를 셌습니다");
    {
        let _unrecorded = RequestTimer::start();
        rec.record_cache(true);
    }
    request(false, true, &other);
    assert_eq!(
        counted(),
        (4, 1),
        "기록하지 않은 요청의 캐시 조회를 셌습니다"
    );
    {
        let _outer = RequestTimer::start();
        request(true, true, &ignored);
        ask(true, &other);
    }
    assert_eq!(
        counted(),
        (4, 1),
        "통계에서 뺀 안쪽 질의의 캐시 조회가 바깥 질의로 넘어갔습니다"
    );
}

#[test]
fn request_timer_measures_and_restores() {
    assert_eq!(request_latency_us(), None, "타이머 없으면 재지 않음");
    {
        let _timer = RequestTimer::start();
        std::thread::sleep(Duration::from_millis(2));
        assert!(
            request_latency_us().is_some_and(|us| us >= 1_000),
            "경과시간 측정"
        );
    }
    assert_eq!(request_latency_us(), None, "드롭 후 이전 값으로 복원");
}

#[test]
/// A query, its latency and its cache lookups enter the totals in one shard update, so a graph
/// sample taken at any moment holds all of them or none.
fn a_sample_never_splits_a_query_from_its_latency() {
    const QUERIES: u64 = 20_000;
    let (rec, _stats) = channel(16, 100, 0, RecorderOpts::default(), PersistOpts::default());
    let name = Name::from_str("split.test").unwrap();
    let parts = || {
        let totals = rec.metrics().snapshot();
        (
            totals.total,
            totals.latency_count,
            totals.cache_lookups,
            totals.cache_hits,
        )
    };
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for _ in 0..QUERIES {
                let _timer = RequestTimer::start();
                rec.record_cache(true);
                rec.record(
                    Transport::Do53Udp,
                    Action::Resolved,
                    "127.0.0.1".parse().unwrap(),
                    Some(&name),
                    Some(RecordType::A),
                    false,
                    true,
                );
            }
        });
        while !writer.is_finished() {
            let (total, timed, lookups, hits) = parts();
            assert_eq!(
                (timed, lookups, hits),
                (total, total, total),
                "질의와 처리 시간, 캐시 조회가 따로 들어갔습니다"
            );
        }
    });
    assert_eq!(parts(), (QUERIES, QUERIES, QUERIES, QUERIES));
}

#[test]
/// The totals add the latency the query log shows for the same query.
fn the_totals_add_the_latency_the_log_shows() {
    let (rec, stats) = channel(16, 100, 0, RecorderOpts::default(), PersistOpts::default());
    let name = Name::from_str("timed.test").unwrap();
    {
        let _timer = RequestTimer::start();
        std::thread::sleep(Duration::from_millis(2));
        rec.record(
            Transport::Do53Udp,
            Action::Resolved,
            "127.0.0.1".parse().unwrap(),
            Some(&name),
            Some(RecordType::A),
            true,
            true,
        );
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while stats.recent(1).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let logged = stats.recent(1)[0].latency_us;
    let totals = rec.metrics().snapshot();
    assert!(logged >= 1_000, "처리 시간을 재지 않았습니다: {logged}");
    assert_eq!(
        (totals.latency_sum_us, totals.latency_count),
        (logged, 1),
        "누계의 처리 시간이 기록과 다릅니다"
    );
}

#[test]
/// The kept record reaches the shard only when the guard drops, so it is collected after the
/// records pushed meanwhile.
fn a_pending_response_gives_its_size_to_the_record_made_before_it() {
    let opts = RecorderOpts {
        querylog: true,
        ..RecorderOpts::default()
    };
    let (recorder, stats) = channel(8, 8, 0, opts, PersistOpts::default());
    let record = |name: &str, response_size: u16| {
        recorder.record_detailed(
            Transport::Do53Udp,
            Action::Resolved,
            "198.51.100.4".parse().unwrap(),
            &Name::from_str(name).unwrap(),
            Some(RecordType::A),
            true,
            true,
            EventDiag {
                response_size,
                ..EventDiag::default()
            },
        );
    };
    {
        let mut pending = PendingResponse::open(Some(&recorder));
        record("kept.example", 0);
        {
            let mut inner = PendingResponse::open(Some(&recorder));
            inner.sent(&[0]);
        }
        record("second.example", 0);
        record("known.example", 77);
        pending.sent(&[0; 300]);
    }
    {
        let _unsent = PendingResponse::open(Some(&recorder));
        record("unsent.example", 0);
    }
    record("outside.example", 0);

    wait_collected(&stats, 5);
    let mut events = stats.recent(8);
    events.sort_by_key(|event| event.id);
    let logged: Vec<_> = events
        .iter()
        .map(|event| {
            let name = event.name.as_ref().map(Name::to_string).unwrap_or_default();
            (name, event.response_size)
        })
        .collect();
    let expected = [
        ("second.example.", 0),
        ("known.example.", 77),
        ("kept.example.", 300),
        ("unsent.example.", 0),
        ("outside.example.", 0),
    ];
    assert!(
        logged.iter().map(|(n, s)| (n.as_str(), *s)).eq(expected),
        "응답 크기를 엉뚱한 레코드에 붙였다: {logged:?}"
    );
}
