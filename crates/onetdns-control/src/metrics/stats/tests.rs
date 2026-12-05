use super::*;
use std::time::{Duration, Instant};

use onetdns_core::{json, unix_now_ms, Transport};
use onetdns_proto::{Name, RecordType};

use crate::metrics::testing::{ask, store_dir, with_store};
use crate::metrics::{channel, Action, RecorderOpts};

#[test]
/// The store and the recent log give the same page, newest first, and the cursor goes on
/// where the page ended.
fn a_search_pages_through_the_store_and_the_recent_log() {
    let dir = store_dir("search");
    for persist in [with_store(&dir), PersistOpts::default()] {
        let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), persist);
        for name in ["a.example", "x.other", "b.example", "c.example"] {
            ask(&recorder, name, Action::Resolved, true);
        }
        recorder.save_now().unwrap();
        let page = |query: &LogQuery| {
            let page = json::parse(&stats.search_json(query, 2)).unwrap();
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
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn persistence_paths_can_change_without_resetting_stats() {
    let suffix = format!("{}-{}", std::process::id(), unix_now_ms());
    let querylog = std::env::temp_dir().join(format!("onetdns-metrics-reconfigure-{suffix}.jsonl"));
    let stats_file = std::env::temp_dir().join(format!("onetdns-stats-reconfigure-{suffix}.json"));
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
            querylog_file: Some(querylog.clone()),
            stats_file: Some(stats_file.clone()),
            flush_secs: 30,
            querylog_store: None,
        })
        .unwrap();

    assert_eq!(recorder.metrics().snapshot().total, 1);
    assert!(std::fs::read_to_string(&querylog)
        .unwrap()
        .contains("persist-switch.example."));
    assert!(std::fs::read_to_string(&stats_file)
        .unwrap()
        .contains("\"total\":\"1\""));
    drop(stats);
    drop(recorder);
    let _ = std::fs::remove_file(querylog);
    let _ = std::fs::remove_file(stats_file);
}

#[test]
fn disabling_persistence_flushes_the_previous_files() {
    let suffix = format!("{}-{}", std::process::id(), unix_now_ms());
    let querylog =
        std::env::temp_dir().join(format!("onetdns-metrics-disable-persist-{suffix}.jsonl"));
    let stats_file =
        std::env::temp_dir().join(format!("onetdns-stats-disable-persist-{suffix}.json"));
    let (recorder, stats) = channel(
        8,
        8,
        60,
        RecorderOpts::default(),
        PersistOpts {
            querylog_file: Some(querylog.clone()),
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

    assert!(std::fs::read_to_string(&querylog)
        .unwrap()
        .contains("persist-disable.example."));
    assert!(std::fs::read_to_string(&stats_file)
        .unwrap()
        .contains("\"total\":\"1\""));
    drop(stats);
    drop(recorder);
    let _ = std::fs::remove_file(querylog);
    let _ = std::fs::remove_file(stats_file);
}

#[test]
/// Clearing only one would bring them back at restart.
fn clear_recent_keeps_memory_when_persistent_clear_fails() {
    let suffix = format!("{}-{}", std::process::id(), unix_now_ms());
    let querylog =
        std::env::temp_dir().join(format!("onetdns-querylog-clear-failure-{suffix}.jsonl"));
    let (recorder, stats) = channel(
        8,
        8,
        60,
        RecorderOpts::default(),
        PersistOpts {
            querylog_file: Some(querylog.clone()),
            stats_file: None,
            flush_secs: 3_600,
            querylog_store: None,
        },
    );
    let name = Name::from_str("clear-failure.example").unwrap();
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
    assert_eq!(stats.recent(8).len(), 1);

    let _ = std::fs::remove_file(&querylog);
    std::fs::create_dir(&querylog).unwrap();
    assert!(stats.clear_recent().is_err());
    assert_eq!(
        stats.recent(8).len(),
        1,
        "영속 파일을 비우지 못하면 메모리 기록도 유지해야 합니다"
    );

    drop(stats);
    drop(recorder);
    let _ = std::fs::remove_dir(querylog);
}
