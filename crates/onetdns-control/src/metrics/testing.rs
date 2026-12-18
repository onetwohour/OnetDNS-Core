//! Recorders, stores and queries that the tests of several modules share.

use std::path::{Path, PathBuf};
use std::time::Duration;

use onetdns_core::{unix_now_ms, MutexExt, Transport};
use onetdns_proto::{Name, RecordType};

use crate::metrics::{
    Action, PersistOpts, QueryEvent, QuerySubscription, Recorder, Stats, StoreOpts,
};
use crate::querylog::recent::RecentLog;

pub(super) fn ask(recorder: &Recorder, name: &str, action: Action, log: bool) {
    recorder.record(
        Transport::Do53Udp,
        action,
        "192.0.2.1".parse().unwrap(),
        Some(&Name::from_str(name).unwrap()),
        Some(RecordType::A),
        log,
        true,
    );
}

pub(super) fn logged_names(stats: &Stats) -> Vec<(u64, String)> {
    stats
        .recent
        .lock_recover()
        .iter()
        .map(|(id, record)| (id, record.name().unwrap().to_string()))
        .collect()
}

pub(super) fn store_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "onetdns-store-{name}-{}-{}",
        std::process::id(),
        unix_now_ms()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

pub(super) fn with_store(dir: &Path) -> PersistOpts {
    PersistOpts {
        flush_secs: 3_600,
        querylog_store: Some(StoreOpts {
            dir: dir.join("querylog"),
            max_bytes: 1 << 30,
            optional: false,
            import: None,
        }),
        ..PersistOpts::default()
    }
}

/// What the store holds, oldest first.
pub(super) fn stored(stats: &Stats) -> Vec<(u64, String)> {
    let mut hits = crate::querylog::store::Hits::default();
    crate::querylog::store::search(
        &stats.catalog.load(),
        &crate::querylog::LogQuery::default(),
        usize::MAX,
        u64::MAX,
        &mut hits,
    );
    let mut found: Vec<(u64, String)> = hits
        .iter()
        .map(|(id, record)| (id, record.name().unwrap().to_string()))
        .collect();
    found.reverse();
    found
}

/// Everything a new subscription replays.
pub(super) fn replayed(subscription: &mut QuerySubscription) -> Vec<QueryEvent> {
    let mut events = Vec::new();
    while subscription.replaying() {
        events.extend(
            subscription
                .read(Duration::ZERO)
                .expect("재생하다 뒤처졌다"),
        );
    }
    events
}

pub(super) fn push_event(recent: &mut RecentLog, event: QueryEvent) {
    let mut encoded = Vec::new();
    event.to_record(&mut encoded);
    recent.push(event.id, &encoded, 1);
}

pub(super) fn wait_collected(stats: &Stats, id: u64) {
    for _ in 0..400 {
        if stats.recent(1).first().is_some_and(|event| event.id == id) {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("기록 {id}까지 처리되지 않았다");
}
