use super::*;

use std::time::{Duration, Instant};

use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::{json, Transport};
use onetdns_proto::{Name, RecordType};

use crate::action::Action;
use crate::anonymize::AnonymizePrefixes;
use crate::metrics::Totals;
use crate::recording::channel;
use crate::recording::options::RecorderOpts;
use crate::recording::recorder::Recorder;
use crate::recording::testing::{ask, log, save_stats, stored, with_store};

#[test]
fn a_search_pages_through_the_store_and_the_recent_log() {
    let dir = ScratchDir::new();
    for persist in [with_store(&dir), PersistOpts::default()] {
        let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), persist);
        for name in ["a.example", "x.other", "b.example", "c.example"] {
            ask(&recorder, name, Action::Resolved, true);
        }
        recorder.save_now().unwrap();
        let page = |query: &LogQuery| {
            let text = stats.search_json(query, 2, usize::MAX);
            let page = json::parse(&text).unwrap();
            let names: Vec<String> = page
                .get("queries")
                .and_then(json::Json::as_array)
                .unwrap()
                .iter()
                .map(|found| found.get("name").unwrap().as_str().unwrap().to_string())
                .collect();
            (names, page.get("next_before").and_then(json::Json::as_u64))
        };
        let (query, _) = LogQuery::from_params("domain=example").unwrap();
        let (first, next) = page(&query);
        assert_eq!(first, ["c.example.", "b.example."]);
        let (second, end) = page(&LogQuery {
            before: next,
            ..query
        });
        assert_eq!(second, ["a.example."], "커서 다음 쪽이 이어지지 않았다");
        assert_eq!(end, None);
        let (by_client, _) = page(&LogQuery::from_params("q=192.0.2.1").unwrap().0);
        assert_eq!(by_client.len(), 2, "q 가 클라이언트 주소를 찾지 못했다");
        drop((recorder, stats));
    }
}

#[test]
fn a_search_shows_every_query_asked_before_it() {
    let dir = ScratchDir::new();
    let unattended = mpsc::sync_channel(1).0;
    let stats = Stats::open(with_store(&dir), 1, 0, &RecorderOpts::default(), unattended);
    for asked in 1..=32 {
        log(&stats, "asked.example", asked);
        let text = stats.search_json(&LogQuery::default(), 64, usize::MAX);
        let page = json::parse(&text).unwrap();
        let found = page.get("queries").and_then(json::Json::as_array);
        assert_eq!(found.unwrap().len() as u64, asked);
    }
}

#[test]
fn a_page_ends_before_it_outgrows_the_memory_for_answers() {
    const ROOM: usize = 4096;
    let dir = ScratchDir::new();
    for persist in [with_store(&dir), PersistOpts::default()] {
        let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), persist);
        for index in 0..40 {
            ask(
                &recorder,
                &format!("n{index}.example"),
                Action::Resolved,
                true,
            );
        }
        recorder.save_now().unwrap();
        let (mut query, mut seen, mut pages) = (LogQuery::default(), 0, 0);
        loop {
            let page = stats.search_json(&query, usize::MAX, ROOM);
            assert!(
                page.capacity() <= ROOM,
                "{}바이트를 쥐었다",
                page.capacity()
            );
            let page = json::parse(&page).unwrap();
            let found = page.get("queries").and_then(json::Json::as_array).unwrap();
            assert!(!found.is_empty() || pages > 0);
            seen += found.len();
            pages += 1;
            query.before = page.get("next_before").and_then(json::Json::as_u64);
            if query.before.is_none() {
                break;
            }
        }
        assert_eq!(seen, 40);
        assert!(pages > 2, "{pages}쪽에 다 담았다");
        drop((recorder, stats));
    }
}

#[test]
fn persistence_paths_can_change_without_resetting_stats() {
    let dir = ScratchDir::new();
    let stats_file = dir.join("stats-reconfigure.json");
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), PersistOpts::default());
    let name = Name::from_str("persist-switch.example").unwrap();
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
    while stats.recent(1).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }

    stats
        .reconfigure_persist(PersistOpts {
            stats_file: Some(stats_file.clone()),
            flush_secs: 30,
            querylog_store: None,
        })
        .unwrap();

    assert_eq!(recorder.metrics().snapshot().total, 1);
    let saved = std::fs::read_to_string(&stats_file).unwrap();
    assert!(saved.contains("\"total\":\"1\""));
    assert!(saved.contains("persist-switch.example"));
    drop(stats);
    drop(recorder);
}

#[test]
fn disabling_persistence_flushes_the_previous_files() {
    let dir = ScratchDir::new();
    let stats_file = dir.join("stats-disable-persist.json");
    let (recorder, stats) = channel(
        8,
        8,
        60,
        RecorderOpts::default(),
        PersistOpts {
            stats_file: Some(stats_file.clone()),
            flush_secs: 3_600,
            querylog_store: None,
        },
    );
    let name = Name::from_str("persist-disable.example").unwrap();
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
    while stats.recent(1).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }

    stats.reconfigure_persist(PersistOpts::default()).unwrap();

    let saved = std::fs::read_to_string(&stats_file).unwrap();
    assert!(saved.contains("\"total\":\"1\""));
    assert!(saved.contains("persist-disable.example"));
    drop(stats);
    drop(recorder);
}

#[test]
fn a_failed_save_is_reported_and_tried_again() {
    let dir = ScratchDir::new();
    let stats_file = dir.join("stats-unwritable.json");
    // A directory where the file goes makes every write fail.
    std::fs::create_dir(&stats_file).unwrap();
    let persist = PersistOpts {
        stats_file: Some(stats_file.clone()),
        flush_secs: 1,
        querylog_store: None,
    };
    let (recorder, _stats) = channel(8, 8, 60, RecorderOpts::default(), persist);
    ask(&recorder, "persist-retry.example", Action::Resolved, true);
    assert!(
        recorder.save_now().is_err(),
        "저장하지 못했는데 성공으로 답했다"
    );
    std::fs::remove_dir(&stats_file).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !stats_file.is_file() {
        assert!(
            Instant::now() < deadline,
            "실패한 저장을 다음 주기에 다시 하지 않았다"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_store_that_cannot_open_leaves_the_old_one_writing() {
    let dir = ScratchDir::new();
    let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), with_store(&dir));
    std::fs::write(dir.join("file"), b"").unwrap();
    let mut unusable = with_store(&dir);
    unusable.querylog_store.as_mut().unwrap().dir = dir.join("file").join("querylog");
    assert!(stats.reconfigure_persist(unusable).is_err());
    stats.reconfigure_persist(with_store(&dir)).unwrap();
    ask(&recorder, "after.example", Action::Resolved, true);
    recorder.save_now().unwrap();
    assert!(
        stored(&stats)
            .iter()
            .any(|(_, name)| name == "after.example."),
        "열지 못한 저장소로 바꾸려다 기존 저장소의 기록이 끊겼습니다"
    );
}

#[test]
fn a_stats_file_that_cannot_be_written_leaves_the_store_alone() {
    let dir = ScratchDir::new();
    let previous = PersistOpts {
        stats_file: Some(dir.join("stats.json")),
        ..with_store(&dir)
    };
    let unwritable = dir.join("stats-elsewhere.json");
    std::fs::create_dir(&unwritable).unwrap();
    let mut next = with_store(&dir);
    next.stats_file = Some(unwritable);
    next.querylog_store.as_mut().unwrap().dir = dir.join("querylog-elsewhere");
    let (_recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), previous.clone());
    assert!(stats.reconfigure_persist(next).is_err());
    stats.reconfigure_persist(previous).unwrap();
    let reopened = crate::querylog::store::Store::open(
        &dir.join("querylog-elsewhere"),
        crate::querylog::store::Limits {
            max_bytes: 1 << 30,
            retention_us: 0,
        },
    );
    assert!(
        reopened.is_ok(),
        "통계 파일을 쓸 수 없는데도 새 저장소로 옮겼습니다"
    );
}

#[test]
fn a_dropped_change_leaves_what_it_names_as_it_was() {
    let dir = ScratchDir::new();
    let mut next = filled(&dir, "candidate", &["kept.example"]);
    let candidate = dir.join("candidate.json");
    std::fs::write(&candidate, b"{}").unwrap();
    next.stats_file = Some(candidate.clone());
    next.querylog_store.as_mut().unwrap().max_bytes = 1;
    let (_recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), with_store(&dir));
    drop(stats.prepare_persist(next.clone()).unwrap());

    assert_eq!(
        std::fs::read(&candidate).unwrap(),
        b"{}",
        "적용하지 않은 변경이 통계 파일을 덮어썼습니다"
    );
    next.querylog_store.as_mut().unwrap().max_bytes = 1 << 30;
    next.stats_file = None;
    let (_recorder, after) = channel(8, 8, 60, RecorderOpts::default(), next);
    assert!(
        stored(&after)
            .iter()
            .any(|(_, name)| name == "kept.example."),
        "적용하지 않은 변경이 저장소의 기록을 지웠습니다"
    );
}

#[test]
fn a_store_closes_under_its_own_retention() {
    let dir = ScratchDir::new();
    let (recorder, stats) = channel(8, 8, 0, RecorderOpts::default(), with_store(&dir));
    let two_hours_ago = onetdns_core::unix_now_us() - 7_200_000_000;
    crate::recording::testing::log(&stats, "old.example", two_hours_ago);
    recorder.save_now().unwrap();

    let mut next = with_store(&dir);
    let store = next.querylog_store.as_mut().unwrap();
    store.dir = dir.join("next");
    store.retention_secs = 3_600;
    recorder.reconfigure(true, None, Vec::new(), 8, 3_600, 0);
    stats.reconfigure_persist(next).unwrap();

    let (_recorder, before) = channel(8, 8, 0, RecorderOpts::default(), with_store(&dir));
    assert!(
        stored(&before)
            .iter()
            .any(|(_, name)| name == "old.example."),
        "닫힌 저장소가 바뀐 설정의 보존 기간으로 기록을 지웠습니다"
    );
}

#[test]
fn a_store_opens_under_its_own_retention() {
    let dir = ScratchDir::new();
    let mut next = with_store(&dir);
    next.querylog_store.as_mut().unwrap().dir = dir.join("next");
    let (recorder, stats) = channel(8, 8, 0, RecorderOpts::default(), next.clone());
    let two_hours_ago = onetdns_core::unix_now_us() - 7_200_000_000;
    crate::recording::testing::log(&stats, "old.example", two_hours_ago);
    recorder.save_now().unwrap();
    drop((recorder, stats));

    let (_recorder, stats) = channel(8, 8, 3_600, RecorderOpts::default(), with_store(&dir));
    next.querylog_store.as_mut().unwrap().retention_secs = 3 * 3_600;
    stats.reconfigure_persist(next.clone()).unwrap();
    stats.reconfigure_persist(PersistOpts::default()).unwrap();

    next.querylog_store.as_mut().unwrap().retention_secs = 0;
    let (_recorder, after) = channel(8, 8, 0, RecorderOpts::default(), next);
    assert!(
        stored(&after)
            .iter()
            .any(|(_, name)| name == "old.example."),
        "새 저장소가 이전 보존 기간으로 기록을 지웠습니다"
    );
}

#[test]
fn a_change_prepared_before_a_handoff_is_dropped() {
    let dir = ScratchDir::new();
    let persist = PersistOpts {
        stats_file: Some(dir.join("stats.json")),
        ..with_store(&dir)
    };
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), persist.clone());
    let mut moved = persist;
    moved.querylog_store.as_mut().unwrap().dir = dir.join("moved");
    let stale = stats.prepare_persist(moved).unwrap();
    recorder.export_state(usize::MAX).unwrap();
    stats.reconfigure_persist(PersistOpts::default()).unwrap();
    stats.commit_persist(stale);
    assert!(
        stats.disk.lock_recover().is_none(),
        "인계한 뒤에 먼저 준비한 변경이 저장소를 열었습니다"
    );
}

#[test]
fn taking_a_stats_file_back_adds_what_the_successor_saved_once() {
    let dir = ScratchDir::new();
    let persist = PersistOpts {
        stats_file: Some(dir.join("stats.json")),
        flush_secs: 3_600,
        querylog_store: None,
    };
    let (old, old_stats) = channel(8, 8, 60, RecorderOpts::default(), persist.clone());
    ask(&old, "old.example", Action::Resolved, true);
    let state = old.export_state(usize::MAX).unwrap();
    old_stats
        .reconfigure_persist(PersistOpts::default())
        .unwrap();

    let (new, new_stats) = channel(8, 8, 60, RecorderOpts::default(), PersistOpts::default());
    new.merge_state(&state, &persist).unwrap();
    new_stats.reconfigure_persist(persist.clone()).unwrap();
    ask(&new, "new.example", Action::Resolved, true);
    drop((new, new_stats));

    old_stats.reconfigure_persist(persist.clone()).unwrap();
    assert_eq!(
        old.metrics().snapshot().total,
        2,
        "후임이 센 질의를 되받지 못했거나 두 번 더했습니다"
    );
    let mut domains = old_stats.top(8).domains;
    domains.sort();
    assert_eq!(
        domains,
        [
            ("new.example.".to_string(), 1),
            ("old.example.".to_string(), 1)
        ]
    );
    let saved = crate::persist::read_stats(persist.stats_file.as_deref().unwrap());
    assert_eq!(saved.unwrap().unwrap().totals.total, 2);
}

#[test]
fn a_stats_file_never_read_goes_over_unread() {
    let readable = |persist: &PersistOpts| {
        let path = persist.stats_file.as_deref().unwrap();
        std::fs::remove_dir(path).unwrap();
        let earlier = Totals {
            total: 5,
            ..Totals::default()
        };
        save_stats(path, earlier, &TopCounters::default()).unwrap();
    };
    let hand_over = |persist: &PersistOpts| {
        let (old, old_stats) = channel(8, 8, 60, RecorderOpts::default(), persist.clone());
        ask(&old, "old.example", Action::Resolved, true);
        let state = old.export_state(usize::MAX).unwrap();
        old_stats
            .reconfigure_persist(PersistOpts::default())
            .unwrap();
        (old, old_stats, state)
    };
    let successor = |state: &[u8], persist: &PersistOpts| {
        let (new, new_stats) = channel(8, 8, 60, RecorderOpts::default(), PersistOpts::default());
        new.merge_state(state, persist).unwrap();
        new_stats.reconfigure_persist(persist.clone()).unwrap();
        ask(&new, "new.example", Action::Resolved, true);
        (new, new_stats)
    };

    let dir = ScratchDir::new();
    let persist = unreadable_stats_file(&dir);
    let (old, old_stats, state) = hand_over(&persist);
    readable(&persist);
    let (new, new_stats) = successor(&state, &persist);
    new.save_now().unwrap();
    assert_eq!(
        new.metrics().snapshot().total,
        7,
        "후임이 선임이 읽지 못한 통계 파일을 읽지 않고 덮었습니다"
    );
    drop((new, new_stats));
    old_stats.reconfigure_persist(persist.clone()).unwrap();
    assert_eq!(
        old.metrics().snapshot().total,
        7,
        "되찾으며 넘긴 몫을 두 번 더했거나 후임이 센 것을 잃었습니다"
    );

    let dir = ScratchDir::new();
    let persist = unreadable_stats_file(&dir);
    let (old, old_stats, state) = hand_over(&persist);
    drop(successor(&state, &persist));
    readable(&persist);
    old_stats.reconfigure_persist(persist.clone()).unwrap();
    assert_eq!(
        old.metrics().snapshot().total,
        6,
        "후임이 쓰지 않은 파일을 되찾으며 그 누계를 잃었습니다"
    );
}

#[test]
fn a_stats_file_still_unread_goes_over_unread_again() {
    let path = |persist: &PersistOpts| persist.stats_file.clone().unwrap();
    // A directory where the file goes cannot be read.
    let hide = |persist: &PersistOpts| {
        std::fs::rename(path(persist), path(persist).with_extension("hidden")).unwrap();
        std::fs::create_dir(path(persist)).unwrap();
    };
    let show = |persist: &PersistOpts| {
        std::fs::remove_dir(path(persist)).unwrap();
        std::fs::rename(path(persist).with_extension("hidden"), path(persist)).unwrap();
    };
    let release = |old: &Recorder, old_stats: &Stats| {
        let state = old.export_state(usize::MAX).unwrap();
        old_stats
            .reconfigure_persist(PersistOpts::default())
            .unwrap();
        state
    };
    let successor = |state: &[u8], persist: &PersistOpts| {
        let (new, new_stats) = channel(8, 8, 60, RecorderOpts::default(), PersistOpts::default());
        new.merge_state(state, persist).unwrap();
        new_stats.reconfigure_persist(persist.clone()).unwrap();
        ask(&new, "new.example", Action::Resolved, true);
        new.metrics().snapshot().total
    };
    let start = |persist: &PersistOpts| {
        let (old, old_stats) = channel(8, 8, 60, RecorderOpts::default(), persist.clone());
        ask(&old, "old.example", Action::Resolved, true);
        (old, old_stats)
    };

    let dir = ScratchDir::new();
    let persist = unreadable_stats_file(&dir);
    let (old, old_stats) = start(&persist);
    successor(&release(&old, &old_stats), &persist);
    old_stats.reconfigure_persist(persist.clone()).unwrap();
    let state = release(&old, &old_stats);
    std::fs::remove_dir(path(&persist)).unwrap();
    let earlier = Totals {
        total: 5,
        ..Totals::default()
    };
    save_stats(&path(&persist), earlier, &TopCounters::default()).unwrap();
    assert_eq!(
        successor(&state, &persist),
        7,
        "두 번째 후임이 아무도 읽지 못한 통계 파일을 덮었습니다"
    );
    old_stats.reconfigure_persist(persist.clone()).unwrap();
    assert_eq!(old.metrics().snapshot().total, 7);

    let dir = ScratchDir::new();
    let persist = unreadable_stats_file(&dir);
    let (old, old_stats) = start(&persist);
    let state = release(&old, &old_stats);
    std::fs::remove_dir(path(&persist)).unwrap();
    save_stats(&path(&persist), earlier, &TopCounters::default()).unwrap();
    assert_eq!(successor(&state, &persist), 7);
    hide(&persist);
    old_stats.reconfigure_persist(persist.clone()).unwrap();
    let state = release(&old, &old_stats);
    show(&persist);
    assert_eq!(
        successor(&state, &persist),
        8,
        "앞선 후임이 표지와 함께 저장한 몫을 잃었거나 넘긴 몫을 두 번 더했습니다"
    );
    old_stats.reconfigure_persist(persist.clone()).unwrap();
    assert_eq!(old.metrics().snapshot().total, 8);

    let dir = ScratchDir::new();
    let persist = PersistOpts {
        stats_file: Some(dir.join("stats.json")),
        flush_secs: 3_600,
        querylog_store: None,
    };
    let (old, old_stats) = start(&persist);
    assert_eq!(successor(&release(&old, &old_stats), &persist), 2);
    hide(&persist);
    old_stats.reconfigure_persist(persist.clone()).unwrap();
    let state = release(&old, &old_stats);
    show(&persist);
    assert_eq!(
        successor(&state, &persist),
        3,
        "앞선 후임이 저장한 몫을 잃었거나 넘긴 몫을 두 번 더했습니다"
    );
    old_stats.reconfigure_persist(persist.clone()).unwrap();
    assert_eq!(old.metrics().snapshot().total, 3);
}

#[test]
fn a_store_switched_to_shows_what_it_held() {
    let dir = ScratchDir::new();
    let mut other = with_store(&dir);
    other.querylog_store.as_mut().unwrap().dir = dir.join("other");
    let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), other.clone());
    ask(&recorder, "held.example", Action::Resolved, true);
    recorder.save_now().unwrap();
    stats.reconfigure_persist(with_store(&dir)).unwrap();
    stats.reconfigure_persist(other).unwrap();
    recorder.save_now().unwrap();
    let held = stored(&stats)
        .into_iter()
        .filter(|(_, name)| name == "held.example.")
        .count();
    assert_eq!(
        held, 1,
        "바꾼 저장소의 기록을 검색에서 빠뜨리거나 두 번 썼습니다"
    );
}

fn filled(dir: &ScratchDir, name: &str, names: &[&str]) -> PersistOpts {
    let mut persist = with_store(dir);
    persist.querylog_store.as_mut().unwrap().dir = dir.join(name);
    let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), persist.clone());
    for name in names {
        ask(&recorder, name, Action::Resolved, true);
    }
    recorder.save_now().unwrap();
    stats.reconfigure_persist(PersistOpts::default()).unwrap();
    persist
}

#[test]
fn searches_move_to_a_new_store_when_it_takes_over() {
    let dir = ScratchDir::new();
    let new = filled(&dir, "new", &["new.example"]);
    let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), with_store(&dir));
    ask(&recorder, "old.example", Action::Resolved, true);
    recorder.save_now().unwrap();
    let found = |stats: &Stats| stats.search_json(&LogQuery::default(), 10, usize::MAX);
    let store = open_store(new.querylog_store.as_ref().unwrap()).unwrap();
    let (disk, base) = stats.start_writer(store).unwrap();
    let during = found(&stats);
    assert!(
        during.contains("old.example") && !during.contains("new.example"),
        "전환을 마치기 전에 검색이 새 저장소로 넘어갔습니다: {during}"
    );
    stats.hold_for_store();
    stats.close_store();
    stats.take_over(disk, base);
    assert!(found(&stats).contains("new.example"));
}

#[test]
fn another_store_takes_what_memory_holds_under_its_ids() {
    for (theirs, ours) in [(3, 1), (2, 4)] {
        let dir = ScratchDir::new();
        let names: Vec<String> = (0..theirs).map(|n| format!("their{n}.example")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let other = filled(&dir, "other", &names);
        let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), with_store(&dir));
        for n in 0..ours {
            ask(
                &recorder,
                &format!("our{n}.example"),
                Action::Resolved,
                true,
            );
        }
        recorder.save_now().unwrap();
        stats.reconfigure_persist(other).unwrap();
        ask(&recorder, "after.example", Action::Resolved, true);
        recorder.save_now().unwrap();
        let found = stored(&stats);
        let memory: Vec<(u64, String)> = stats
            .recent(16)
            .into_iter()
            .map(|event| (event.id, event.name.unwrap().to_string()))
            .collect();
        assert!(
            memory.iter().all(|record| found.contains(record)),
            "{theirs}개가 있는 저장소로 옮긴 뒤 메모리와 저장소의 번호가 다른 기록을 가리킵니다: {memory:?} / {found:?}"
        );
        assert_eq!(memory.len(), ours + 1);
        assert!(
            found.windows(2).all(|pair| pair[0].0 < pair[1].0),
            "저장소의 번호가 차례대로 늘지 않습니다: {found:?}"
        );
    }
}

#[test]
fn held_records_below_a_stores_ids_move_too() {
    let dir = ScratchDir::new();
    let busy = filled(&dir, "busy", &["a.example", "b.example", "c.example"]);
    let (recorder, stats) = channel(64, 2, 0, RecorderOpts::default(), PersistOpts::default());
    stats.hold_for_store();
    let names: Vec<String> = (0..6).map(|n| format!("held{n}.example")).collect();
    for name in &names {
        ask(&recorder, name, Action::Resolved, true);
    }
    recorder.save_now().unwrap();
    stats.reconfigure_persist(busy).unwrap();
    recorder.save_now().unwrap();
    let found: Vec<String> = stored(&stats).into_iter().map(|(_, name)| name).collect();
    assert!(
        names.iter().all(|name| found.contains(&format!("{name}."))),
        "보류한 기록 중 저장소 번호보다 작은 것을 빠뜨렸습니다: {found:?}"
    );
}

#[test]
fn clearing_gives_the_id_the_deleted_queries_were_below() {
    let dir = ScratchDir::new();
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), with_store(&dir));
    ask(&recorder, "old.example", Action::Resolved, true);
    recorder.save_now().unwrap();
    let last = stats.recent(1)[0].id;
    assert_eq!(stats.clear_queries().unwrap(), last + 1);
    assert!(stats.recent(8).is_empty());
    assert!(stored(&stats).is_empty(), "디스크의 기록이 남았습니다");

    ask(&recorder, "new.example", Action::Resolved, true);
    recorder.save_now().unwrap();
    assert_eq!(stats.recent(8)[0].id, last + 1);
    drop((recorder, stats));
}

#[test]
fn a_run_with_anonymization_masks_what_earlier_runs_saved() {
    let dir = ScratchDir::new();
    let at = |name: &str| {
        let mut persist = with_store(&dir);
        persist.querylog_store.as_mut().unwrap().dir = dir.join(name);
        persist.stats_file = Some(dir.join("stats.json"));
        persist
    };
    let found = |stats: &Stats| {
        let (query, _) = LogQuery::from_params("client=192.0.2.1").unwrap();
        let text = stats.search_json(&query, 8, usize::MAX);
        let page = json::parse(&text).unwrap();
        page.get("queries")
            .and_then(json::Json::as_array)
            .unwrap()
            .len()
    };
    for name in ["first", "second"] {
        let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), at(name));
        ask(&recorder, "unmasked.example", Action::Resolved, true);
        recorder.save_now().unwrap();
        assert_eq!(found(&stats), 1);
        drop((recorder, stats));
    }

    let opts = RecorderOpts {
        anonymize: Some(AnonymizePrefixes { v4: 16, v6: 48 }),
        ..RecorderOpts::default()
    };
    let (recorder, stats) = channel(8, 8, 60, opts, at("first"));
    recorder.save_now().unwrap();
    assert_eq!(found(&stats), 0, "앞서 저장한 주소를 가리지 않았습니다");
    assert_eq!(
        stats.recent(8)[0].client,
        "192.0.0.0".parse::<std::net::IpAddr>().unwrap(),
        "저장소에서 채운 최근 기록의 주소를 가리지 않았습니다"
    );
    assert_eq!(
        stats.top.lock_recover().lists(8).clients,
        [("192.0.0.0/16".to_string(), 2)],
        "통계 파일에서 읽은 클라이언트를 가리지 않았습니다"
    );
    stats.reconfigure_persist(at("second")).unwrap();
    recorder.save_now().unwrap();
    assert_eq!(
        found(&stats),
        0,
        "옮겨 간 저장소의 주소를 가리지 않았습니다"
    );
    drop((recorder, stats));
}

#[test]
fn ids_go_on_after_a_clear_and_a_restart() {
    let dir = ScratchDir::new();
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), with_store(&dir));
    ask(&recorder, "old.example", Action::Resolved, true);
    recorder.save_now().unwrap();
    stats.recent.lock_recover().advance_to(100);
    assert_eq!(stats.clear_queries().unwrap(), 100);
    drop((recorder, stats));

    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), with_store(&dir));
    ask(&recorder, "new.example", Action::Resolved, true);
    recorder.save_now().unwrap();
    assert_eq!(
        stats.recent(1)[0].id,
        100,
        "지운 뒤 다시 시작하자 이미 준 번호를 다시 썼습니다"
    );
    drop((recorder, stats));
}

#[test]
fn a_search_leaves_out_records_past_retention() {
    let dir = ScratchDir::new();
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), with_store(&dir));
    ask(&recorder, "old.example", Action::Resolved, true);
    recorder.save_now().unwrap();
    let found = || {
        let text = stats.search_json(&LogQuery::default(), 8, usize::MAX);
        let page = json::parse(&text).unwrap();
        page.get("queries")
            .and_then(json::Json::as_array)
            .unwrap()
            .len()
    };
    assert_eq!(found(), 1);
    stats.retention_ms.store(1, Ordering::Release);
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(found(), 0, "보존 기간이 지난 기록을 검색에 보였습니다");
    drop((recorder, stats));
}

#[test]
fn clearing_keeps_memory_when_the_disk_cannot_be_cleared() {
    let dir = ScratchDir::new();
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), with_store(&dir));
    ask(&recorder, "clear-failure.example", Action::Resolved, true);
    recorder.save_now().unwrap();
    assert_eq!(stats.recent(8).len(), 1);

    let disk = stats.disk.lock_recover().clone().unwrap();
    disk.close().unwrap();
    assert!(stats.clear_queries().is_err());
    assert_eq!(
        stats.recent(8).len(),
        1,
        "저장소를 비우지 못하면 메모리 기록도 유지해야 합니다"
    );

    drop((recorder, stats));
}

#[test]
fn a_stats_file_read_late_is_added_before_it_is_written() {
    let dir = ScratchDir::new();
    let persist = unreadable_stats_file(&dir);
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), persist.clone());
    ask(&recorder, "counted.example", Action::Resolved, true);
    assert!(recorder.save_now().is_err());
    assert_added_once_readable(&recorder, &persist);
    drop((recorder, stats));
}

#[test]
fn a_successor_adds_a_stats_file_read_late() {
    let dir = ScratchDir::new();
    let persist = unreadable_stats_file(&dir);
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), PersistOpts::default());
    recorder.merge_saved(&persist).unwrap();
    stats.reconfigure_persist(persist.clone()).unwrap();
    ask(&recorder, "counted.example", Action::Resolved, true);
    assert_added_once_readable(&recorder, &persist);
    drop((recorder, stats));
}

#[test]
fn a_stats_file_read_late_is_masked() {
    let dir = ScratchDir::new();
    let persist = unreadable_stats_file(&dir);
    let opts = RecorderOpts {
        anonymize: Some(AnonymizePrefixes { v4: 24, v6: 48 }),
        ..RecorderOpts::default()
    };
    let (recorder, stats) = channel(8, 8, 60, opts, persist.clone());
    assert!(recorder.save_now().is_err());
    let path = persist.stats_file.as_deref().unwrap();
    std::fs::remove_dir(path).unwrap();
    let mut earlier = TopCounters::default();
    earlier.clients.insert("192.0.2.7".parse().unwrap(), 5);
    save_stats(path, Totals::default(), &earlier).unwrap();

    recorder.save_now().unwrap();
    assert_eq!(stats.top(8).clients, [("192.0.2.0/24".to_string(), 5)]);
    let saved = std::fs::read_to_string(path).unwrap();
    assert!(
        !saved.contains("192.0.2.7"),
        "나중에 읽은 통계 파일의 주소를 가리지 않고 저장했습니다: {saved}"
    );
    drop((recorder, stats));
}

#[test]
fn a_stats_file_given_up_is_not_saved_again() {
    let dir = ScratchDir::new();
    let path = dir.join("stats.json");
    let persist = PersistOpts {
        stats_file: Some(path.clone()),
        flush_secs: 3_600,
        querylog_store: None,
    };
    let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), persist);
    ask(&recorder, "before.example", Action::Resolved, true);
    stats.reconfigure_persist(PersistOpts::default()).unwrap();
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("before.example"));
    std::fs::remove_file(&path).unwrap();
    ask(&recorder, "after.example", Action::Resolved, true);
    recorder.save_now().unwrap();
    drop((recorder, stats));
    assert!(
        !path.try_exists().unwrap(),
        "내놓은 통계 파일에 다시 저장했습니다"
    );
}

fn unreadable_stats_file(dir: &ScratchDir) -> PersistOpts {
    let path = dir.join("stats.json");
    std::fs::create_dir(&path).unwrap();
    PersistOpts {
        stats_file: Some(path),
        flush_secs: 3_600,
        querylog_store: None,
    }
}

fn assert_added_once_readable(recorder: &Recorder, persist: &PersistOpts) {
    let path = persist.stats_file.as_deref().unwrap();
    std::fs::remove_dir(path).unwrap();
    let earlier = Totals {
        total: 5,
        ..Totals::default()
    };
    save_stats(path, earlier, &TopCounters::default()).unwrap();

    recorder.save_now().unwrap();
    assert_eq!(recorder.metrics().snapshot().total, 6);
    let saved = std::fs::read_to_string(path).unwrap();
    assert!(
        saved.contains("\"total\":\"6\""),
        "읽지 못했던 통계 파일의 누계를 덮어썼습니다: {saved}"
    );
}
