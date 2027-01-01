use super::*;

use std::time::Duration;

use onetdns_core::{unix_now_ms, MutexExt};

use crate::querylog::record::{flag, Rcode};
use crate::querylog::QueryEvent;
use crate::recording::testing::{ask, push_event, wait_collected};
use crate::recording::{channel, RecorderOpts, RecorderRuntime};

fn unattended(requests: usize) -> (Recorder, Stats, mpsc::Receiver<CollectorEvent>) {
    let opts = RecorderOpts::default();
    let (events, received) = mpsc::sync_channel(requests);
    let stats = Stats::open(PersistOpts::default(), 100, 0, &opts, events.clone());
    let runtime = Arc::new(RecorderRuntime {
        stop: Arc::default(),
        sampler: Mutex::new(None),
        collector_events: events.clone(),
        collector: Mutex::new(None),
    });
    let recorder = Recorder::new(&stats, &opts, events, runtime);
    (recorder, stats, received)
}

fn arrivals(stats: &Stats) -> u64 {
    let mut seen = 0;
    stats.arrived.wait(&mut seen, Instant::now());
    seen
}

#[test]
fn a_full_batch_wakes_the_collector_once_the_responses_are_out() {
    let (recorder, stats, requests) = unattended(8);
    let _listening = stats.arrived.listen();
    recorder.hold_log();
    let mut asked = 0;
    while !HELD.get().unwrap().filled {
        ask(&recorder, "held.example.", Action::Resolved, true);
        asked += 1;
    }
    assert!(asked > 1, "기록 하나로 묶음이 찼습니다");
    ask(&recorder, "held.example.", Action::Resolved, true);
    asked += 1;
    assert_eq!(
        recorder.metrics().snapshot().total,
        asked,
        "계수는 기다리지 않는다"
    );
    assert!(
        requests.try_recv().is_err(),
        "응답을 보내는 동안 수집기를 깨웠습니다"
    );
    recorder.release_log();
    assert!(matches!(requests.try_recv(), Ok(CollectorEvent::Ready)));
    assert_eq!(arrivals(&stats), 1, "묶음이 차자 시작을 잊었습니다");
    ask(&recorder, "held.example.", Action::Resolved, true);
    assert!(
        requests.try_recv().is_err(),
        "찬 묶음을 두고 수집기를 거듭 깨웠습니다"
    );
}

#[test]
fn a_query_is_announced_only_while_someone_listens() {
    let (recorder, stats, _requests) = unattended(8);
    ask(&recorder, "alone.example.", Action::Resolved, true);
    assert_eq!(arrivals(&stats), 0, "듣는 곳이 없는데 알렸습니다");

    let listening = stats.arrived.listen();
    stats.collect();
    ask(&recorder, "first.example.", Action::Resolved, true);
    assert_eq!(arrivals(&stats), 1);
    ask(&recorder, "second.example.", Action::Resolved, true);
    assert_eq!(arrivals(&stats), 1, "이미 알린 묶음을 다시 알렸습니다");
    stats.collect();
    recorder.hold_log();
    ask(&recorder, "held.example.", Action::Resolved, true);
    ask(&recorder, "also-held.example.", Action::Resolved, true);
    assert_eq!(arrivals(&stats), 1, "응답을 보내는 동안 알렸습니다");
    recorder.release_log();
    assert_eq!(arrivals(&stats), 2);

    drop(listening);
    stats.collect();
    ask(&recorder, "gone.example.", Action::Resolved, true);
    assert_eq!(arrivals(&stats), 2, "듣던 곳이 떠났는데 알렸습니다");
}

#[test]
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
    recorder.query(Instant::now()).record(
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
fn nothing_is_collected_when_nobody_can_read_it() {
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), PersistOpts::default());
    let name = Name::from_str("unread.example").unwrap();
    let hit = || {
        let query = recorder.query(Instant::now());
        query.looked_up(&name, true, true, (1, 1));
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

    // Without this, the assertion above would pass with a broken recorder too.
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
fn cache_lookups_count_with_their_request() {
    let (rec, _stats) = channel(16, 100, 0, RecorderOpts::default(), PersistOpts::default());
    rec.reconfigure(true, None, vec!["ignored.test".to_string()], 100, 0, 0);
    let counted = || {
        let snapshot = rec.metrics().snapshot();
        (snapshot.cache_lookups, snapshot.cache_hits)
    };
    let ignored = Name::from_str("ignored.test").unwrap();
    let other = Name::from_str("other.test").unwrap();
    let request = |hit: bool, stat: bool, name: &Name| {
        let query = rec.query(Instant::now());
        query.looked_up(name, false, stat, (1, hit.into()));
    };

    request(true, false, &other);
    request(true, true, &ignored);
    assert_eq!(counted(), (0, 0), "통계에서 뺀 질의의 캐시 조회를 셌습니다");
    request(true, true, &other);
    request(false, true, &other);
    assert_eq!(counted(), (2, 1), "세는 질의의 캐시 조회를 빠뜨렸습니다");
}

#[test]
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
                let query = rec.query(Instant::now());
                query.looked_up(&name, false, true, (1, 1));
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
fn the_totals_add_the_latency_the_log_shows() {
    let (rec, stats) = channel(16, 100, 0, RecorderOpts::default(), PersistOpts::default());
    let name = Name::from_str("timed.test").unwrap();
    {
        let query = rec.query(Instant::now());
        std::thread::sleep(Duration::from_millis(2));
        query.outline(&name, true, true);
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
fn a_response_gives_its_size_to_the_record_made_before_it() {
    let opts = RecorderOpts {
        querylog: true,
        ..RecorderOpts::default()
    };
    let (recorder, stats) = channel(8, 8, 0, opts, PersistOpts::default());
    let record = |query: &QueryRecord<'_>, name: &str, response_size: u16| {
        query.record(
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
    let ask = || recorder.query(Instant::now());
    {
        let waiting = ask().until_sent();
        record(&waiting, "kept.example", 0);
        ask().until_sent().sent(&[0]);
        record(&waiting, "second.example", 0);
        record(&waiting, "known.example", 77);
        waiting.sent(&[0; 300]);
    }
    record(&ask().until_sent(), "unsent.example", 0);
    record(&ask(), "outside.example", 0);
    for (name, cut) in [("whole.example", false), ("cut.example", true)] {
        let waiting = ask().until_sent();
        record(&waiting, name, 0);
        waiting.sent(&[0; 20]);
        if cut {
            waiting.cut();
        }
    }

    wait_collected(&stats, 7);
    let mut events = stats.recent(8);
    events.sort_by_key(|event| event.id);
    let logged: Vec<_> = events
        .iter()
        .map(|event| {
            let name = event.name.as_ref().map(Name::to_string).unwrap_or_default();
            let cut = event.flags & flag::TRUNCATED != 0;
            (name, event.response_size, cut)
        })
        .collect();
    let expected = [
        ("second.example.", 0, false),
        ("known.example.", 77, false),
        ("kept.example.", 300, false),
        ("unsent.example.", 0, false),
        ("outside.example.", 0, false),
        ("whole.example.", 20, false),
        ("cut.example.", 20, true),
    ];
    assert!(
        logged
            .iter()
            .map(|(name, size, cut)| (name.as_str(), *size, *cut))
            .eq(expected),
        "응답 크기를 엉뚱한 레코드에 붙였다: {logged:?}"
    );
}
