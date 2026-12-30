use super::*;
use onetdns_core::test_scratch::ScratchDir;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicU64;

use onetdns_core::{unix_now, unix_now_us, Transport};
use onetdns_proto::{Name, RecordType};

use crate::metrics::testing::{ask, log, logged_names, replayed, stored, with_store};
use crate::metrics::totals::Tally;
use crate::metrics::{
    channel, Action, CopiedRecords, GraphRange, PersistOpts, QueryEvent, QueryName, Recorder,
    RecorderOpts,
};
use crate::querylog::record::{self, Entry, EventDiag, Rcode};

fn history_queries(recorder: &Recorder) -> u64 {
    let hour = GraphRange::of(3_600).unwrap();
    let points = recorder.metrics().history(hour, unix_now() + 1);
    points.iter().map(|point| point.queries).sum()
}

#[test]
/// The successor's totals, top lists, graph and query log go on from the predecessor's: nothing
/// counted twice, nothing lost, the predecessor's log IDs kept and its own numbered after them.
fn a_successor_goes_on_counting_from_the_predecessor_state() {
    let (old, _) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    ask(&old, "a1.example", Action::Resolved, true);
    ask(&old, "a2.example", Action::Blocked, true);
    ask(&old, "a3.example", Action::Resolved, true);
    ask(&old, "s1.example", Action::Resolved, false);
    ask(&old, "s2.example", Action::Resolved, false);
    // Exported at once: what is still queued is counted first.
    let state = old.export_state(usize::MAX).unwrap();

    let (new, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    ask(&new, "b1.example", Action::Resolved, true);
    ask(&new, "a1.example", Action::Resolved, true);
    new.merge_state(&state, &PersistOpts::default()).unwrap();

    let snapshot = new.metrics().snapshot();
    assert_eq!(snapshot.total, 7);
    assert_eq!(snapshot.blocked, 1);
    assert_eq!(snapshot.resolved, 6);
    assert_eq!(snapshot.by_transport[Transport::Do53Udp.index()], 7);
    let top = stats.top(10);
    assert_eq!(top.domains[0], ("a1.example.".to_string(), 2));
    assert_eq!(top.blocked, [("a2.example.".to_string(), 1)]);
    assert_eq!(top.clients, [("192.0.2.1".to_string(), 7)]);

    let names = |list: &[&str]| -> Vec<(u64, String)> {
        list.iter()
            .enumerate()
            .map(|(index, name)| (index as u64 + 1, format!("{name}.")))
            .collect()
    };
    assert_eq!(
        logged_names(&stats),
        names(&[
            "a1.example",
            "a2.example",
            "a3.example",
            "b1.example",
            "a1.example"
        ])
    );
    ask(&new, "b2.example", Action::Resolved, true);
    for _ in 0..200 {
        if stats.recent(10).len() == 6 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        logged_names(&stats).last(),
        Some(&(6, "b2.example.".to_string()))
    );

    assert_eq!(
        history_queries(&new),
        8,
        "the graph lost or doubled queries"
    );
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(
        history_queries(&new),
        8,
        "the merged totals showed up as a spike"
    );
}

#[test]
/// A successor that masks clients masks the ones it takes over too.
fn a_successor_masks_what_it_takes_over() {
    let (old, _) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    ask(&old, "a1.example", Action::Resolved, true);
    let state = old.export_state(usize::MAX).unwrap();

    let opts = RecorderOpts {
        anonymize: Some(AnonymizePrefixes { v4: 24, v6: 48 }),
        ..RecorderOpts::default()
    };
    let (new, stats) = channel(64, 100, 0, opts, PersistOpts::default());
    new.merge_state(&state, &PersistOpts::default()).unwrap();

    assert_eq!(stats.top(10).clients, [("192.0.2.0/24".to_string(), 1)]);
    let clients: Vec<IpAddr> = stats.recent(8).iter().map(|event| event.client).collect();
    assert_eq!(
        clients,
        [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0))],
        "넘겨받은 기록의 주소를 가리지 않았다"
    );
}

#[test]
/// Records the successor trimmed before the merge leave a gap after the predecessor's; a new
/// subscription reads across it.
fn a_subscription_reads_across_the_gap_a_merge_leaves() {
    let (old, _) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    ask(&old, "a1.example", Action::Resolved, true);
    let state = old.export_state(usize::MAX).unwrap();

    let (new, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    ask(&new, "b1.example", Action::Resolved, true);
    ask(&new, "b2.example", Action::Resolved, true);
    new.save_now().unwrap();
    stats.recent.lock_recover().trim(1, 0);
    new.merge_state(&state, &PersistOpts::default()).unwrap();

    let mut subscription = stats.subscribe_after(None);
    let names: Vec<String> = replayed(&mut subscription)
        .iter()
        .map(|event| event.name.as_ref().unwrap().to_string())
        .collect();
    assert_eq!(
        names,
        ["a1.example.", "b2.example."],
        "빈 구간 앞에 남은 기록을 건너뛰었다"
    );
}

#[test]
/// A predecessor that ended without handing over its state still saved it; the successor adds
/// what the stats file and the store hold instead, and numbers its own records after the store's.
fn a_successor_adds_the_saved_state_when_none_was_handed_over() {
    let dir = ScratchDir::new();
    let saved = PersistOpts {
        stats_file: Some(dir.join("stats.json")),
        ..with_store(&dir)
    };
    let (old, old_stats) = channel(64, 100, 0, RecorderOpts::default(), saved.clone());
    ask(&old, "a1.example", Action::Resolved, true);
    ask(&old, "a2.example", Action::Blocked, true);
    // Turning persistence off saves the last state, as a predecessor does when it lets go.
    old.export_state(usize::MAX).unwrap();
    old_stats
        .reconfigure_persist(PersistOpts::default())
        .unwrap();

    let (new, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    stats.hold_for_store();
    ask(&new, "b1.example", Action::Resolved, true);
    new.merge_saved(&saved).unwrap();

    assert_eq!(new.metrics().snapshot().total, 3);
    let all = [
        (1, "a1.example.".to_string()),
        (2, "a2.example.".to_string()),
        (3, "b1.example.".to_string()),
    ];
    assert_eq!(logged_names(&stats), all);
    stats.reconfigure_persist(saved).unwrap();
    new.save_now().unwrap();
    assert_eq!(
        stored(&stats),
        all,
        "저장소가 후속 프로세스의 기록을 받지 못했다"
    );
    drop((new, stats));
}

#[test]
/// With a store open, the predecessor hands over no query log; the successor reads the newest
/// records from the store it closed, so a large ring cannot outgrow the handoff.
fn a_successor_reads_the_query_log_from_the_store_its_predecessor_closed() {
    let dir = ScratchDir::new();
    let (old, old_stats) = channel(64, 100, 0, RecorderOpts::default(), with_store(&dir));
    ask(&old, "a1.example", Action::Resolved, true);
    ask(&old, "a2.example", Action::Blocked, true);
    let state = old.export_state(usize::MAX).unwrap();
    old_stats
        .reconfigure_persist(PersistOpts::default())
        .unwrap();
    drop((old, old_stats));
    let carried = crate::persist::decode_carried(&state).unwrap();
    assert_eq!(
        (carried.recent.len(), carried.recent.next_id()),
        (0, 3),
        "저장소에 있는 레코드를 넘겼다"
    );

    let (new, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    stats.hold_for_store();
    ask(&new, "b1.example", Action::Resolved, true);
    new.merge_state(&state, &with_store(&dir)).unwrap();

    assert_eq!(new.metrics().snapshot().total, 3);
    let all = [
        (1, "a1.example.".to_string()),
        (2, "a2.example.".to_string()),
        (3, "b1.example.".to_string()),
    ];
    assert_eq!(logged_names(&stats), all);
    stats.reconfigure_persist(with_store(&dir)).unwrap();
    new.save_now().unwrap();
    assert_eq!(stored(&stats), all);
    drop((new, stats));
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns-control --release bench_record_path -- --ignored --nocapture"]
/// What one record call costs a worker while the collector keeps up, alone and with others on
/// their own shards, and what the collector spends on each record it takes.
#[expect(clippy::too_many_lines)]
fn bench_record_path() {
    const ROUNDS: usize = 200;
    // Well inside the shards' share, so the rounds measure the push and not the drop.
    const PER_ROUND: usize = 2_000;
    let name = Name::from_str("bench.example.com").unwrap();
    let answers: Vec<onetdns_proto::Record> = (1..=2)
        .map(|i| {
            onetdns_proto::Record::new(
                name.clone(),
                60,
                onetdns_proto::RData::A(Ipv4Addr::new(192, 0, 2, i)),
            )
        })
        .collect();
    let diag = || EventDiag {
        rcode: Rcode::Code(0),
        answers: crate::querylog::Answers::Records(&answers),
        upstream: "192.0.2.53:53",
        flags: flag::RD | flag::EDNS,
        ..Default::default()
    };
    let call = |recorder: &Recorder, i: usize| {
        recorder.record_detailed(
            Transport::Do53Udp,
            Action::Resolved,
            IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8)),
            QueryName::Wire(name.as_uncompressed_wire()),
            Some(RecordType::A),
            true,
            true,
            diag(),
        );
    };
    for threads in [1, 4] {
        for querylog in [false, true] {
            let (recorder, _stats) = channel(
                64,
                200,
                0,
                RecorderOpts {
                    querylog,
                    ..RecorderOpts::default()
                },
                PersistOpts::default(),
            );
            let busy_ns = AtomicU64::new(0);
            std::thread::scope(|scope| {
                for _ in 0..threads {
                    scope.spawn(|| {
                        let shard = recorder.metrics().shard();
                        for _ in 0..ROUNDS {
                            let started = Instant::now();
                            for i in 0..PER_ROUND {
                                call(&recorder, i);
                            }
                            busy_ns
                                .fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
                            // Untimed: the collector empties the shard before the next round.
                            while shard.holds_records() {
                                std::thread::yield_now();
                            }
                        }
                    });
                }
            });
            let calls = (threads * ROUNDS * PER_ROUND) as f64;
            let snapshot = recorder.metrics().snapshot();
            eprintln!(
                "record call: threads={threads} querylog={querylog} {:.0}ns, dropped log={} stat={}",
                busy_ns.load(Ordering::Relaxed) as f64 / calls,
                snapshot.dropped_log_events,
                snapshot.dropped_stat_events
            );
        }
    }

    // `live` adds a subscriber reading every record on its own thread.
    for (querylog, live) in [(false, false), (true, false), (true, true)] {
        let opts = RecorderOpts {
            anonymize: Some(AnonymizePrefixes { v4: 24, v6: 56 }),
            ..RecorderOpts::default()
        };
        let unattended = mpsc::sync_channel(1).0;
        let stats = Stats::open(PersistOpts::default(), 2 * PER_ROUND, 0, &opts, unattended);
        let mut collector =
            Collector::new(stats.clone(), Arc::new(AtomicUsize::new(2 * PER_ROUND)));
        let mut subscriber = stats.subscribe_after(None);
        // The next ID the subscriber reads; 0 once it fell behind.
        let read_to = AtomicU64::new(1);
        let stop = AtomicBool::new(false);
        let mut encoded = Vec::new();
        let bare = EventDiag::default();
        let full = diag();
        let mut spent = Duration::ZERO;
        std::thread::scope(|scope| {
            if live {
                scope.spawn(|| {
                    let (mut seen, mut copied) = (0, CopiedRecords::default());
                    while !stop.load(Ordering::Relaxed) {
                        let by = Instant::now() + Duration::from_millis(10);
                        stats.arrived.wait(&mut seen, by);
                        let Some(events) = subscriber.read(&mut copied) else {
                            read_to.store(0, Ordering::Release);
                            return;
                        };
                        events.for_each(|event| drop(std::hint::black_box(event)));
                        read_to.store(subscriber.next_id(), Ordering::Release);
                    }
                });
            }
            for round in 0..ROUNDS {
                for i in 0..PER_ROUND {
                    encoded.clear();
                    record::encode(
                        &mut encoded,
                        &Entry {
                            ts_us: 1,
                            latency_us: 1,
                            transport: Transport::Do53Udp,
                            action: Action::Resolved,
                            client: IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8)),
                            qname: Some(name.as_uncompressed_wire()),
                            qtype: Some(RecordType::A),
                            stat: true,
                            diag: if querylog { &full } else { &bare },
                        },
                    );
                    let resolved = Tally::bare(Transport::Do53Udp, Action::Resolved);
                    stats
                        .metrics
                        .push(&encoded, &resolved, querylog, true)
                        .expect("한 라운드가 샤드에 다 들어가야 한다");
                }
                let started = Instant::now();
                assert!(collector.drain());
                spent += started.elapsed();
                // Untimed: the subscriber reads the round before the next one comes.
                let next = (PER_ROUND * (round + 1) + 1) as u64;
                while live && (1..next).contains(&read_to.load(Ordering::Acquire)) {
                    std::thread::yield_now();
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
        eprintln!(
            "collector: querylog={querylog} live={live} {:.0}ns per record{}",
            spent.as_nanos() as f64 / (ROUNDS * PER_ROUND) as f64,
            if read_to.load(Ordering::Relaxed) == 0 {
                ", subscriber fell behind"
            } else {
                ""
            }
        );
    }
}

#[test]
fn last_recorder_drop_drains_events_and_joins_metrics_threads() {
    let dir = ScratchDir::new();
    let stats_file = dir.join("metrics-drain.json");
    let (recorder, stats) = channel(
        8,
        8,
        60,
        RecorderOpts::default(),
        PersistOpts {
            stats_file: Some(stats_file.clone()),
            flush_secs: 3_600,
            ..PersistOpts::default()
        },
    );
    let runtime = Arc::downgrade(&recorder._runtime);
    let name = Name::from_str("drain.example").unwrap();
    recorder.record(
        Transport::Do53Udp,
        Action::Resolved,
        "127.0.0.1".parse().unwrap(),
        Some(&name),
        Some(RecordType::A),
        true,
        true,
    );
    let clone = recorder.clone();
    drop(recorder);
    assert!(runtime.upgrade().is_some());

    // Dropped on another thread, so a collector that never stops fails the test instead of
    // hanging it.
    let (dropped, done) = mpsc::channel();
    std::thread::spawn(move || {
        drop(clone);
        let _ = dropped.send(());
    });
    assert!(
        done.recv_timeout(Duration::from_secs(1)).is_ok(),
        "마지막 기록기를 놓았는데 수집기가 멈추지 않았습니다"
    );
    assert!(runtime.upgrade().is_none());
    assert_eq!(
        stats.recent(1)[0].name.as_ref().map(Name::to_string),
        Some("drain.example.".to_string())
    );
    let persisted = std::fs::read_to_string(&stats_file).unwrap();
    assert!(persisted.contains("drain.example."));
}

#[test]
/// Idle, the collector sleeps until a record or a request wakes it, or until the stats file is due.
/// A change to the stats file settings moves that time, so it wakes the collector too.
fn an_idle_collector_sleeps_until_woken_or_a_save_is_due() {
    let dir = ScratchDir::new();
    let persist = PersistOpts {
        stats_file: Some(dir.join("stats.json")),
        flush_secs: 60,
        ..PersistOpts::default()
    };
    let (wake, woken) = mpsc::sync_channel(1);
    let stats = Stats::open(persist.clone(), 8, 60, &RecorderOpts::default(), wake);
    let mut collector = Collector::new(stats.clone(), Arc::new(AtomicUsize::new(8)));
    assert_eq!(collector.wait(true), Some(BUSY_DRAIN_INTERVAL));
    assert_eq!(
        collector.wait(false),
        None,
        "저장할 것이 없는데 수집기가 정해진 때에 깹니다"
    );

    collector.dirty = true;
    let due = collector
        .wait(false)
        .expect("저장할 것이 있는데 저장할 때를 기다리지 않습니다");
    assert!(due <= Duration::from_secs(60) && due > Duration::from_secs(30));

    stats
        .reconfigure_persist(PersistOpts {
            flush_secs: 5,
            ..persist
        })
        .unwrap();
    assert!(
        matches!(woken.try_recv(), Ok(CollectorEvent::Ready)),
        "저장 주기가 바뀌었는데 수집기를 깨우지 않습니다"
    );
    assert!(collector
        .wait(false)
        .is_some_and(|due| due <= Duration::from_secs(5)));

    give_up_stats_file(&stats, &mut collector, &woken);
    assert_eq!(
        collector.wait(false),
        None,
        "통계 파일이 없는데 수집기가 저장하려고 깹니다"
    );
}

#[test]
/// The last save to a stats file given up counts what the shards still hold, in the totals and the
/// top lists alike.
fn a_stats_file_given_up_last_saves_what_is_queued() {
    let dir = ScratchDir::new();
    let path = dir.join("stats.json");
    let persist = PersistOpts {
        stats_file: Some(path.clone()),
        flush_secs: 3_600,
        ..PersistOpts::default()
    };
    let (events, requests) = mpsc::sync_channel(1);
    let stats = Stats::open(persist, 8, 0, &RecorderOpts::default(), events);
    let mut collector = Collector::new(stats.clone(), Arc::new(AtomicUsize::new(8)));
    log(&stats, "queued.example", unix_now_us());
    give_up_stats_file(&stats, &mut collector, &requests);

    let saved = crate::persist::read_stats(&path).unwrap().unwrap();
    let domains: u64 = saved.domains.values().sum();
    assert_eq!(
        (saved.totals.total, domains),
        (1, 1),
        "마지막 저장의 총계와 도메인별 수가 서로 다른 때를 담았습니다"
    );
}

/// Turns the stats file off, answering as the collector the request that moves it.
fn give_up_stats_file(
    stats: &Stats,
    collector: &mut Collector,
    requests: &mpsc::Receiver<CollectorEvent>,
) {
    std::thread::scope(|scope| {
        let giving_up = scope.spawn(|| stats.reconfigure_persist(PersistOpts::default()));
        let request = requests
            .recv_timeout(Duration::from_secs(10))
            .expect("통계 파일을 옮기는 요청이 수집기로 가지 않았습니다");
        assert!(matches!(request, CollectorEvent::MoveFile(None, _)));
        let _ = collector.answer(request);
        giving_up.join().unwrap().unwrap();
    });
}

#[test]
/// What is still queued when the process stops reaches the disk without waiting for the period.
fn save_now_writes_what_is_still_queued() {
    let dir = ScratchDir::new();
    let persist = PersistOpts {
        stats_file: Some(dir.join("stats.json")),
        ..with_store(&dir)
    };
    let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), persist);
    ask(&recorder, "logged.example", Action::Resolved, true);
    ask(&recorder, "counted.example", Action::Blocked, false);
    recorder.save_now().unwrap();

    assert_eq!(
        stored(&stats),
        [(1, "logged.example.".to_string())],
        "큐에 있던 질의 로그가 저장소에 없다"
    );
    let saved = std::fs::read_to_string(dir.join("stats.json")).unwrap();
    assert!(
        saved.contains("\"total\":\"2\""),
        "총계가 저장되지 않았다: {saved}"
    );
    assert!(
        saved.contains("counted.example"),
        "슬롯에 남은 통계 이벤트가 상위 목록에 저장되지 않았다: {saved}"
    );
    // The last recorder saves once more as it stops, recreating the directory.
    drop((recorder, stats));
}

#[test]
/// A gap would make subscribers think they missed something.
fn non_log_events_do_not_gap_log_ids() {
    let (rec, stats) = channel(32, 100, 0, RecorderOpts::default(), PersistOpts::default());
    rec.record(
        Transport::Do53Udp,
        Action::Resolved,
        "192.0.2.1".parse().unwrap(),
        Some(&Name::from_str("a.example").unwrap()),
        Some(RecordType::A),
        true,
        true,
    );

    rec.record(
        Transport::Do53Udp,
        Action::Resolved,
        "192.0.2.2".parse().unwrap(),
        Some(&Name::from_str("stat-only.example").unwrap()),
        Some(RecordType::A),
        false,
        true,
    );
    rec.record(
        Transport::Do53Udp,
        Action::Resolved,
        "192.0.2.3".parse().unwrap(),
        Some(&Name::from_str("b.example").unwrap()),
        Some(RecordType::A),
        true,
        true,
    );
    for _ in 0..100 {
        if stats.recent(10).len() == 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let mut ordered = stats.recent(usize::MAX);
    ordered.reverse();
    assert_eq!(ordered.len(), 2, "로그 이벤트만 recent에 로드되어야");
    assert_eq!(
        ordered[1].id,
        ordered[0].id + 1,
        "로그 ID는 연속이어야: 비로그/드롭 이벤트가 틈을 만들면 안 됨"
    );
    let mut subscription = stats.subscribe_after(Some(crate::metrics::LastRead {
        id: ordered[0].id,
        ts_ms: ordered[0].ts_ms,
    }));
    assert!(
        !subscription.replay_gap,
        "연속 ID이므로 replay_gap이 없어야"
    );
    assert_eq!(replayed(&mut subscription).len(), 1);
}

#[test]
/// The collector takes the shards before deleting, so a query logged before the deletion goes too
/// and memory and the store keep the same records.
fn clearing_takes_what_the_shards_still_hold() {
    let dir = ScratchDir::new();
    let (events, requests) = mpsc::sync_channel(1);
    let stats = Stats::open(with_store(&dir), 8, 0, &RecorderOpts::default(), events);
    let mut collector = Collector::new(stats.clone(), Arc::new(AtomicUsize::new(8)));
    log(&stats, "collected.example", unix_now_us());
    assert!(collector.drain());
    log(&stats, "waiting.example", unix_now_us());

    let before = std::thread::scope(|scope| {
        let clearing = scope.spawn(|| stats.clear_queries());
        let request = requests
            .recv_timeout(Duration::from_secs(10))
            .expect("삭제 요청이 수집기로 가지 않았습니다");
        assert!(matches!(request, CollectorEvent::Clear(_)));
        let _ = collector.answer(request);
        clearing.join().unwrap().unwrap()
    });
    collector.drain();
    assert_eq!(before, 3, "두 기록 다음 번호를 돌려줘야 합니다");
    assert!(
        stats.recent(8).is_empty(),
        "샤드에 남아 있던 기록이 삭제 뒤 메모리에 다시 나타났습니다"
    );
    assert!(
        stored(&stats).is_empty(),
        "샤드에 남아 있던 기록이 삭제 뒤 저장소에 다시 나타났습니다"
    );
}

#[test]
/// Records are numbered in the order the collector takes them, not by their time, so an older one
/// can stay behind a newer one past its retention. Every read skips it.
fn reads_skip_logged_queries_past_the_retention() {
    let (events, _requests) = mpsc::sync_channel(1);
    let stats = Stats::open(
        PersistOpts::default(),
        8,
        60,
        &RecorderOpts::default(),
        events,
    );
    let mut collector = Collector::new(stats.clone(), Arc::new(AtomicUsize::new(8)));
    let now = unix_now_us();
    log(&stats, "fresh.example", now);
    log(&stats, "stale.example", now - 120_000_000);
    assert!(collector.drain());
    assert_eq!(
        logged_names(&stats).len(),
        2,
        "앞의 기록이 만료되지 않았으니 둘 다 남습니다"
    );

    let names = |events: Vec<QueryEvent>| -> Vec<String> {
        let names = events.into_iter().filter_map(|event| event.name);
        names.map(|name| name.to_string()).collect()
    };
    let fresh = ["fresh.example.".to_string()];
    assert_eq!(
        names(stats.recent(8)),
        fresh,
        "최근 로그가 만료된 기록을 보여 줍니다"
    );
    let mut subscription = stats.subscribe_after(None);
    let replay = names(replayed(&mut subscription));
    assert_eq!(replay, fresh, "실시간 로그가 만료된 기록을 다시 보냅니다");
    let found = stats.search_json(&crate::querylog::LogQuery::default(), 8);
    assert!(
        found.contains("fresh.example") && !found.contains("stale.example"),
        "검색이 만료된 기록을 보여 줍니다: {found}"
    );
}

#[test]
/// With no queries coming, the collector still wakes when the first logged one expires.
fn an_idle_collector_drops_logged_queries_as_they_expire() {
    let (events, _requests) = mpsc::sync_channel(1);
    let stats = Stats::open(
        PersistOpts::default(),
        8,
        1,
        &RecorderOpts::default(),
        events,
    );
    let mut collector = Collector::new(stats.clone(), Arc::new(AtomicUsize::new(8)));
    assert_eq!(
        collector.wait(false),
        None,
        "기록이 없는데 깨어날 때를 정했습니다"
    );
    log(&stats, "aging.example", unix_now_us() - 700_000);
    assert!(collector.drain());

    let due = collector
        .wait(false)
        .expect("만료될 기록이 있는데 깨어날 때를 정하지 않았습니다");
    assert!(due <= Duration::from_millis(300), "{due:?}");
    std::thread::sleep(due + Duration::from_millis(2));
    collector.expire();
    assert!(
        logged_names(&stats).is_empty(),
        "만료된 기록이 메모리에 남았습니다"
    );
    assert_eq!(collector.wait(false), None);
}
