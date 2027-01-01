use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::{Duration, Instant};

use onetdns_core::{MutexExt, Transport};
use onetdns_proto::{Name, RecordType};

use crate::action::Action;
use crate::metrics::{TopCounters, Totals};
use crate::persist::{atomic_write, stats_json};
use crate::querylog::recent::RecentLog;
use crate::querylog::record::{self, Entry, EventDiag, Rcode};
use crate::querylog::{CopiedRecords, QueryEvent};
use crate::recording::options::{PersistOpts, StoreOpts};
use crate::recording::recorder::{QueryName, QueryRecord, Recorder};
use crate::recording::stats::Stats;
use crate::recording::subscription::QuerySubscription;

fn outcome(action: Action) -> EventDiag<'static> {
    let (rcode, reason) = match action {
        Action::ServFail => (Rcode::Code(2), "UNSPECIFIED_SERVFAIL"),
        Action::Refused | Action::Denied => (Rcode::Code(5), "POLICY_REFUSED"),
        Action::Blocked => (Rcode::Code(3), "FILTER_BLOCKED"),
        Action::Throttled => (Rcode::Dropped, "RATE_LIMITED"),
        _ => (Rcode::Code(0), ""),
    };
    EventDiag {
        rcode,
        reason,
        ..EventDiag::default()
    }
}

impl Recorder {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record<'n>(
        &self,
        transport: Transport,
        action: Action,
        client: IpAddr,
        name: impl Into<QueryName<'n>>,
        qtype: Option<RecordType>,
        log: bool,
        stat: bool,
    ) {
        let query = self.query(Instant::now());
        let diag = outcome(action);
        query.record(transport, action, client, name, qtype, log, stat, diag);
    }
}

impl QueryRecord<'_> {
    pub(super) fn outline(&self, name: &Name, log: bool, stat: bool) {
        self.looked_up(name, log, stat, (0, 0));
    }

    pub(super) fn looked_up(&self, name: &Name, log: bool, stat: bool, lookups: (u64, u64)) {
        let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (transport, action) = (Transport::Do53Udp, Action::Resolved);
        let qtype = Some(RecordType::A);
        let diag = EventDiag {
            cache_lookups_and_hits: lookups,
            ..outcome(action)
        };
        self.record(transport, action, client, name, qtype, log, stat, diag);
    }
}

pub fn ask(recorder: &Recorder, name: &str, action: Action, log: bool) {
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

pub(crate) fn save_stats(path: &Path, totals: Totals, top: &TopCounters) -> std::io::Result<()> {
    atomic_write(path, stats_json(totals, top, None).as_bytes())
}

pub(crate) fn logged_names(stats: &Stats) -> Vec<(u64, String)> {
    stats
        .recent
        .lock_recover()
        .iter()
        .map(|(id, record)| (id, record.name().unwrap().to_string()))
        .collect()
}

pub fn with_store(dir: &Path) -> PersistOpts {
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

pub(super) fn stored(stats: &Stats) -> Vec<(u64, String)> {
    let Some(disk) = stats.disk.lock_recover().clone() else {
        return Vec::new();
    };
    let mut found: Vec<(u64, String)> = Vec::new();
    let everything = crate::querylog::LogQuery::default();
    crate::querylog::store::search(&disk.catalog(), &everything, None, |id, record| {
        found.push((id, record.name().unwrap().to_string()));
        true
    });
    found.reverse();
    found
}

pub(super) fn replayed(subscription: &mut QuerySubscription) -> Vec<QueryEvent> {
    let (mut events, mut copied) = (Vec::new(), CopiedRecords::default());
    while subscription.replaying() {
        events.extend(subscription.read(&mut copied).expect("재생하다 뒤처졌다"));
    }
    events
}

pub fn push_event(recent: &mut RecentLog, event: QueryEvent) {
    let mut encoded = Vec::new();
    event.to_record(&mut encoded);
    recent.push(event.id, &encoded, 1);
}

pub(crate) fn log(stats: &Stats, name: &str, ts_us: u64) {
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
    let resolved = crate::metrics::Tally::bare(Transport::Do53Udp, Action::Resolved);
    let pushed = stats.metrics.push(&encoded, &resolved, true, true);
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
