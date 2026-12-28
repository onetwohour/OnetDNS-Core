//! Recorders, stores and queries that the tests of several modules share.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::Duration;

use onetdns_core::{MutexExt, Transport};
use onetdns_proto::{Name, RecordType};

use crate::metrics::{
    Action, PersistOpts, QueryEvent, QuerySubscription, Recorder, Stats, StoreOpts,
};
use crate::querylog::recent::RecentLog;
use crate::querylog::record::{self, Entry, EventDiag};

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

pub(super) fn with_store(dir: &Path) -> PersistOpts {
    PersistOpts {
        flush_secs: 3_600,
        querylog_store: Some(StoreOpts {
            dir: dir.join("querylog"),
            max_bytes: 1 << 30,
            retention_secs: 0,
            optional: false,
        }),
        ..PersistOpts::default()
    }
}

/// What the open store holds, oldest first; nothing while none is open.
pub(super) fn stored(stats: &Stats) -> Vec<(u64, String)> {
    let Some(disk) = stats.disk.lock_recover().clone() else {
        return Vec::new();
    };
    let mut hits = crate::querylog::store::Hits::default();
    crate::querylog::store::search(
        &disk.catalog(),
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

/// Puts a query for `name` logged at `ts_us` in a shard, where the collector takes it from.
pub(super) fn log(stats: &Stats, name: &str, ts_us: u64) {
    let name = Name::from_str(name).unwrap();
    let mut encoded = Vec::new();
    let entry = Entry {
        ts_us,
        latency_us: 1,
        transport: Transport::Do53Udp,
        action: Action::Resolved,
        client: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        qname: Some(name.as_uncompressed_wire()),
        qtype: Some(RecordType::A),
        stat: true,
        diag: &EventDiag::default(),
    };
    record::encode(&mut encoded, &entry);
    let shard = stats.metrics.shard();
    let resolved = super::totals::Tally::bare(Transport::Do53Udp, Action::Resolved);
    let pushed = shard.push(&encoded, &resolved, true, true);
    pushed.expect("샤드에 기록이 들어가야 합니다");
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
