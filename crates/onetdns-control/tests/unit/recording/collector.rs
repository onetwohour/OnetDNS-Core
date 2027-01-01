use super::*;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;

use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_time::wait_until;
use onetdns_core::{unix_now, unix_now_us, Transport};
use onetdns_proto::{Name, RecordType};

use crate::action::Action;
use crate::metrics::{GraphRange, Tally};
use crate::querylog::record::{self, flag, Entry, EventDiag, Rcode};
use crate::querylog::store::Limits;
use crate::querylog::{CopiedRecords, QueryEvent};
use crate::recording::channel;
use crate::recording::options::{PersistOpts, RecorderOpts};
use crate::recording::recorder::{QueryName, Recorder};
use crate::recording::stats::CollectorEvent;
use crate::recording::testing::{ask, log, logged_names, replayed, stored, with_store};

fn history_queries(recorder: &Recorder) -> u64 {
    let hour = GraphRange::of(3_600).unwrap();
    let points = recorder.metrics().history(hour, unix_now() + 1);
    points.iter().map(|point| point.queries).sum()
}

#[test]
fn a_successor_goes_on_counting_from_the_predecessor_state() {
    let (old, _) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    ask(&old, "a1.example", Action::Resolved, true);
    ask(&old, "a2.example", Action::Blocked, true);
    ask(&old, "a3.example", Action::Resolved, true);
    ask(&old, "s1.example", Action::Resolved, false);
    ask(&old, "s2.example", Action::Resolved, false);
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
fn a_successor_adds_the_saved_state_when_none_was_handed_over() {
    let dir = ScratchDir::new();
    let saved = PersistOpts {
        stats_file: Some(dir.join("stats.json")),
        ..with_store(&dir)
    };
    let (old, old_stats) = channel(64, 100, 0, RecorderOpts::default(), saved.clone());
    ask(&old, "a1.example", Action::Resolved, true);
    ask(&old, "a2.example", Action::Blocked, true);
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

const BENCH_ROUNDS: usize = 200;
// Within the shards' share, so the rounds measure the push and not the drop.
const BENCH_CALLS: usize = 2_000;

fn bench_name() -> Name {
    Name::from_str("bench.example.com").unwrap()
}

fn bench_client(i: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8))
}

fn bench_answers() -> [onetdns_proto::Record; 2] {
    [1, 2].map(|i| {
        let address = onetdns_proto::RData::A(Ipv4Addr::new(192, 0, 2, i));
        onetdns_proto::Record::new(bench_name(), 60, address)
    })
}

fn bench_diag(answers: &[onetdns_proto::Record]) -> EventDiag<'_> {
    EventDiag {
        rcode: Rcode::Code(0),
        answers: crate::querylog::Answers::Records(answers),
        upstream: "192.0.2.53:53",
        flags: flag::RD | flag::EDNS,
        ..Default::default()
    }
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns-control --release bench_ -- --ignored --nocapture"]
fn bench_record_call() {
    let (name, answers) = (bench_name(), bench_answers());
    for (threads, querylog) in [(1, false), (1, true), (4, false), (4, true)] {
        let opts = RecorderOpts {
            querylog,
            ..RecorderOpts::default()
        };
        let (recorder, stats) = channel(64, 200, 0, opts, PersistOpts::default());
        let busy_ns = AtomicU64::new(0);
        let work = || {
            for _ in 0..BENCH_ROUNDS {
                let started = Instant::now();
                for i in 0..BENCH_CALLS {
                    recorder.query(Instant::now()).record(
                        Transport::Do53Udp,
                        Action::Resolved,
                        bench_client(i),
                        QueryName::Wire(name.as_uncompressed_wire()),
                        Some(RecordType::A),
                        true,
                        true,
                        bench_diag(&answers),
                    );
                }
                busy_ns.fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
                stats.collect();
            }
        };
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(work);
            }
        });
        let calls = (threads * BENCH_ROUNDS * BENCH_CALLS) as f64;
        let snapshot = recorder.metrics().snapshot();
        eprintln!(
            "record call: threads={threads} querylog={querylog} {:.0}ns, dropped log={} stat={}",
            busy_ns.load(Ordering::Relaxed) as f64 / calls,
            snapshot.dropped_log_events,
            snapshot.dropped_stat_events
        );
    }
}

/// Zero in `read_to` says that the subscriber fell behind.
fn bench_subscriber(stats: &Stats, stop: &AtomicBool, read_to: &AtomicU64) {
    let mut subscriber = stats.subscribe_after(None);
    read_to.store(1, Ordering::Release);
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
}

fn bench_push(stats: &Stats, name: &Name, diag: &EventDiag, querylog: bool) {
    let mut encoded = Vec::new();
    for i in 0..BENCH_CALLS {
        encoded.clear();
        let entry = Entry {
            ts_us: 1,
            latency_us: 1,
            transport: Transport::Do53Udp,
            action: Action::Resolved,
            client: bench_client(i),
            qname: Some(name.as_uncompressed_wire()),
            qtype: Some(RecordType::A),
            stat: true,
            diag,
        };
        record::encode(&mut encoded, &entry);
        let resolved = Tally::bare(Transport::Do53Udp, Action::Resolved);
        let pushed = stats.metrics.push(&encoded, &resolved, querylog, true);
        pushed.expect("한 라운드가 샤드에 다 들어가야 한다");
    }
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns-control --release bench_ -- --ignored --nocapture"]
fn bench_collector_drain() {
    let (name, answers) = (bench_name(), bench_answers());
    for (querylog, live) in [(false, false), (true, false), (true, true)] {
        let opts = RecorderOpts {
            anonymize: Some(AnonymizePrefixes { v4: 24, v6: 56 }),
            ..RecorderOpts::default()
        };
        let unattended = mpsc::sync_channel(1).0;
        let held = 2 * BENCH_CALLS;
        let stats = Stats::open(PersistOpts::default(), held, 0, &opts, unattended);
        let diag = if querylog {
            bench_diag(&answers)
        } else {
            EventDiag::default()
        };
        let (stop, read_to) = (AtomicBool::new(false), AtomicU64::new(u64::from(!live)));
        let mut spent = Duration::ZERO;
        std::thread::scope(|scope| {
            if live {
                scope.spawn(|| bench_subscriber(&stats, &stop, &read_to));
                while read_to.load(Ordering::Acquire) == 0 {
                    std::thread::yield_now();
                }
            }
            for round in 0..BENCH_ROUNDS {
                bench_push(&stats, &name, &diag, querylog);
                let started = Instant::now();
                stats.collect();
                spent += started.elapsed();
                if live {
                    stats.arrived.advance();
                }
                let next = (BENCH_CALLS * (round + 1) + 1) as u64;
                while live && (1..next).contains(&read_to.load(Ordering::Acquire)) {
                    std::thread::yield_now();
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
        let behind = read_to.load(Ordering::Relaxed) == 0;
        eprintln!(
            "collector: querylog={querylog} live={live} behind={behind} {:.0}ns per record",
            spent.as_nanos() as f64 / (BENCH_ROUNDS * BENCH_CALLS) as f64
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

    // On another thread, so a collector that never stops fails the test, not hangs it.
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
fn a_shorter_period_wakes_the_collector() {
    let dir = ScratchDir::new();
    let persist = PersistOpts {
        stats_file: Some(dir.join("stats.json")),
        flush_secs: 60,
        ..PersistOpts::default()
    };
    let (wake, woken) = mpsc::sync_channel(1);
    let stats = Stats::open(persist.clone(), 8, 0, &RecorderOpts::default(), wake);
    let mut collector = Collector::new(stats.clone());
    let due = collector.wait();
    assert!(due <= Duration::from_secs(60) && due > Duration::from_secs(30));

    let shorter = PersistOpts {
        flush_secs: 5,
        ..persist
    };
    stats.reconfigure_persist(shorter.clone()).unwrap();
    assert!(
        matches!(woken.try_recv(), Ok(CollectorEvent::Ready)),
        "저장 주기가 바뀌었는데 수집기를 깨우지 않습니다"
    );
    assert!(collector.wait() <= Duration::from_secs(5));

    collector.last_flush = Instant::now() - Duration::from_secs(5);
    assert_eq!(collector.wait(), Duration::ZERO);
    let _ = collector.answer(CollectorEvent::Ready);
    assert!(collector.wait() > Duration::ZERO);

    let none = PersistOpts {
        flush_secs: 0,
        ..shorter
    };
    stats.reconfigure_persist(none).unwrap();
    assert!(
        stats.flush_period() > Duration::ZERO,
        "수집기가 쉬지 않고 돕니다"
    );
}

fn flush(collector: &mut Collector) {
    collector.last_flush = Instant::now() - collector.stats.flush_period();
    assert!(collector.answer(CollectorEvent::Ready).is_continue());
}

#[test]
fn every_event_first_collects_what_the_shards_hold() {
    let dir = ScratchDir::new();
    let (events, _requests) = mpsc::sync_channel(1);
    let stats = Stats::open(with_store(&dir), 8, 0, &RecorderOpts::default(), events);
    let mut collector = Collector::new(stats.clone());
    log(&stats, "ready.example", unix_now_us());
    assert!(collector.answer(CollectorEvent::Ready).is_continue());
    assert_eq!(logged_names(&stats), [(1, "ready.example.".to_string())]);

    log(&stats, "saved.example", unix_now_us());
    let (reply, saved) = mpsc::sync_channel(1);
    let _ = collector.answer(CollectorEvent::Save(reply));
    saved.recv().unwrap().unwrap();
    assert_eq!(stored(&stats).len(), 2);

    log(&stats, "last.example", unix_now_us());
    assert!(collector.answer(CollectorEvent::Stop).is_break());
    stats.disk.lock_recover().as_ref().unwrap().sync().unwrap();
    assert_eq!(stored(&stats).len(), 3);
}

#[test]
fn a_flush_applies_the_limits_of_the_store() {
    let dir = ScratchDir::new();
    let persist = PersistOpts {
        flush_secs: 1,
        ..with_store(&dir)
    };
    let (events, _requests) = mpsc::sync_channel(1);
    let stats = Stats::open(persist, 8, 0, &RecorderOpts::default(), events);
    let mut collector = Collector::new(stats.clone());
    log(&stats, "old.example", 1);
    flush(&mut collector);
    let disk = stats.disk.lock_recover().clone().unwrap();
    disk.sync().unwrap();
    assert_eq!(stored(&stats).len(), 1);

    disk.set_limits(Limits {
        max_bytes: 1 << 30,
        retention_us: 1,
    });
    flush(&mut collector);
    wait_until(
        "저장 주기가 지났는데 보관 기간이 지난 기록이 남아 있습니다",
        || stored(&stats).is_empty(),
    );
}

#[test]
fn what_a_successor_took_over_is_saved_at_the_next_flush() {
    let dir = ScratchDir::new();
    let path = dir.join("stats.json");
    let open = |persist: PersistOpts| {
        let unattended = mpsc::sync_channel(1).0;
        Stats::open(persist, 8, 0, &RecorderOpts::default(), unattended)
    };
    let old = open(PersistOpts::default());
    log(&old, "old.example", unix_now_us());
    let (reply, state) = mpsc::sync_channel(1);
    let _ = Collector::new(old).answer(CollectorEvent::Export(usize::MAX, reply));
    let carried = crate::persist::decode_carried(&state.recv().unwrap()).unwrap();

    let mut collector = Collector::new(open(PersistOpts {
        stats_file: Some(path.clone()),
        flush_secs: 1,
        ..PersistOpts::default()
    }));
    let (reply, merged) = mpsc::sync_channel(1);
    let _ = collector.answer(CollectorEvent::Merge(Box::new(carried), reply));
    merged.recv().unwrap();
    flush(&mut collector);
    let saved = crate::persist::read_stats(&path).unwrap().unwrap();
    assert_eq!(saved.totals.total, 1);
}

#[test]
fn a_flush_saves_what_the_shards_hold_and_nothing_twice() {
    let dir = ScratchDir::new();
    let path = dir.join("stats.json");
    let persist = PersistOpts {
        stats_file: Some(path.clone()),
        flush_secs: 1,
        ..with_store(&dir)
    };
    let (events, _requests) = mpsc::sync_channel(1);
    let stats = Stats::open(persist, 8, 0, &RecorderOpts::default(), events);
    let mut collector = Collector::new(stats.clone());
    flush(&mut collector);
    assert!(!path.exists(), "센 것이 없는데 통계 파일을 썼습니다");

    log(&stats, "waiting.example", unix_now_us());
    flush(&mut collector);
    let total = || {
        crate::persist::read_stats(&path)
            .unwrap()
            .unwrap()
            .totals
            .total
    };
    assert_eq!(total(), 1);
    assert!(!stats.unsaved.load(Ordering::Relaxed));
    stats.disk.lock_recover().as_ref().unwrap().sync().unwrap();
    assert_eq!(stored(&stats), [(1, "waiting.example.".to_string())]);

    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    log(&stats, "unsaved.example", unix_now_us());
    flush(&mut collector);
    std::fs::remove_dir(&path).unwrap();
    flush(&mut collector);
    assert_eq!(total(), 2, "실패한 저장을 다음 주기에 다시 하지 않았습니다");
}

#[test]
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
    let mut collector = Collector::new(stats.clone());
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
    drop((recorder, stats));
}

#[test]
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
    let mut subscription = stats.subscribe_after(Some(crate::recording::subscription::LastRead {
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
fn clearing_takes_what_the_shards_still_hold() {
    let dir = ScratchDir::new();
    let (events, requests) = mpsc::sync_channel(1);
    let stats = Stats::open(with_store(&dir), 8, 0, &RecorderOpts::default(), events);
    let mut collector = Collector::new(stats.clone());
    log(&stats, "collected.example", unix_now_us());
    stats.collect();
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
    stats.collect();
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
fn reads_skip_logged_queries_past_the_retention() {
    let (events, _requests) = mpsc::sync_channel(1);
    let stats = Stats::open(
        PersistOpts::default(),
        8,
        60,
        &RecorderOpts::default(),
        events,
    );
    let now = unix_now_us();
    log(&stats, "fresh.example", now);
    log(&stats, "stale.example", now - 120_000_000);
    stats.collect();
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
    let found = stats.search_json(&crate::querylog::LogQuery::default(), 8, usize::MAX);
    assert!(
        found.contains("fresh.example") && !found.contains("stale.example"),
        "검색이 만료된 기록을 보여 줍니다: {found}"
    );
}

#[test]
fn an_idle_collector_drops_logged_queries_as_they_expire() {
    let retention = Duration::from_secs(1);
    let (events, _requests) = mpsc::sync_channel(1);
    let persist = PersistOpts {
        flush_secs: 3_600,
        ..PersistOpts::default()
    };
    let stats = Stats::open(
        persist,
        8,
        retention.as_secs(),
        &RecorderOpts::default(),
        events,
    );
    let mut collector = Collector::new(stats.clone());
    assert_eq!(
        collector.wait(),
        retention,
        "샤드에만 있는 기록이 보관 기간보다 오래 남을 수 있습니다"
    );
    log(&stats, "aging.example", unix_now_us() - 700_000);
    stats.collect();

    let due = collector.wait();
    assert!(due <= Duration::from_millis(300), "{due:?}");
    std::thread::sleep(due + Duration::from_millis(2));
    let _ = collector.answer(CollectorEvent::Ready);
    assert!(
        logged_names(&stats).is_empty(),
        "만료된 기록이 메모리에 남았습니다"
    );
    assert_eq!(collector.wait(), retention);
}
