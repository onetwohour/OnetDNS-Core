use std::cell::{Cell, RefCell};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Instant;

use onetdns_core::{unix_now_us, MutexExt, SnapshotCell, Transport};
use onetdns_proto::{Name, RecordType};

use super::anonymize::{AnonymizePrefixes, AnonymizeState};
use super::collector::CollectorEvent;
use super::ignored::IgnoredNames;
use super::save::PersistOpts;
use super::stats::{mark_unread, Stats, Unread};
use super::store::saved_log;
use super::totals::{Metrics, Tally};
use super::{retention_cutoff_us, Action, RecorderRuntime};
use crate::querylog::recent::RecentLog;
use crate::querylog::record::{self, Entry, EventDiag};

thread_local! {
    static HOLDING_LOG: Cell<bool> = const { Cell::new(false) };
    static WAKE_HELD: Cell<bool> = const { Cell::new(false) };
    static ENCODED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub struct QueryRecord<'a> {
    recorder: &'a Recorder,
    received: Instant,
    lookups: Cell<(u64, u64)>,
    response: RefCell<Response>,
}

#[derive(Default)]
struct Response {
    awaited: bool,
    held: Option<Held>,
    sent: record::Delivery,
}

struct Held {
    record: Vec<u8>,
    tally: Tally,
    stat: bool,
}

impl QueryRecord<'_> {
    pub fn until_sent(self) -> Self {
        self.response.borrow_mut().awaited = true;
        self
    }

    pub fn sent(&self, wire: &[u8]) {
        self.response.borrow_mut().sent.add(wire);
    }

    pub fn cut(&self) {
        self.response.borrow_mut().sent.cut();
    }

    pub fn cache_lookup(&self, hit: bool) {
        let (lookups, hits) = self.lookups.get();
        self.lookups.set((lookups + 1, hits + u64::from(hit)));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record<'n>(
        &self,
        transport: Transport,
        action: Action,
        client: IpAddr,
        name: impl Into<QueryName<'n>>,
        qtype: Option<RecordType>,
        log_client: bool,
        stat_client: bool,
        diag: EventDiag,
    ) {
        let recorder = self.recorder;
        let cache = self.lookups.take();
        if !recorder.collecting() {
            return;
        }
        let name = name.into();
        let ignored = recorder.is_ignored(name);
        let log = recorder.querylog_enabled() && log_client && !ignored;
        let stat = stat_client && !ignored;
        if !log && !stat {
            return;
        }
        let elapsed = self.received.elapsed().as_micros();
        let latency_us = u64::try_from(elapsed).unwrap_or(u64::MAX);
        let tally = Tally {
            transport,
            action,
            latency_us,
            cache,
        };
        ENCODED.with_borrow_mut(|encoded| {
            encoded.clear();
            let bare = EventDiag::default();
            record::encode(
                encoded,
                &Entry {
                    ts_us: if log { unix_now_us() } else { 0 },
                    latency_us: if log { latency_us } else { 0 },
                    transport,
                    action,
                    client,
                    qname: name.wire(),
                    qtype,
                    stat,
                    diag: if log { &diag } else { &bare },
                },
            );
            let mut response = self.response.borrow_mut();
            let holds = log && diag.response_size == 0 && response.awaited;
            if holds && response.held.is_none() {
                response.held = Some(Held {
                    record: std::mem::take(encoded),
                    tally,
                    stat,
                });
            } else {
                recorder.push(encoded, &tally, log, stat);
            }
        });
    }
}

impl Drop for QueryRecord<'_> {
    fn drop(&mut self) {
        let Response { held, sent, .. } = self.response.get_mut();
        let Some(Held {
            mut record,
            tally,
            stat,
        }) = held.take()
        else {
            return;
        };
        record::add_response(&mut record, sent);
        self.recorder.push(&record, &tally, true, stat);
        // Drop must not panic, not even at thread exit.
        let _ = ENCODED.try_with(|encoded| {
            if let Ok(mut encoded) = encoded.try_borrow_mut() {
                *encoded = record;
            }
        });
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub enum QueryName<'a> {
    #[default]
    None,
    Name(&'a Name),
    Wire(&'a [u8]),
}

impl QueryName<'_> {
    fn wire(&self) -> Option<&[u8]> {
        match self {
            QueryName::None => None,
            QueryName::Name(name) => Some(name.as_uncompressed_wire()),
            QueryName::Wire(wire) => Some(wire),
        }
    }
}

impl<'a> From<Option<&'a Name>> for QueryName<'a> {
    fn from(name: Option<&'a Name>) -> Self {
        name.map_or(QueryName::None, QueryName::Name)
    }
}

impl<'a> From<&'a Name> for QueryName<'a> {
    fn from(name: &'a Name) -> Self {
        QueryName::Name(name)
    }
}

#[derive(Clone)]
pub struct RecorderOpts {
    pub querylog: bool,

    pub anonymize: Option<AnonymizePrefixes>,

    pub ignored: Vec<String>,

    pub stats_retention_secs: u64,
}

impl Default for RecorderOpts {
    fn default() -> Self {
        Self {
            querylog: true,
            anonymize: None,
            ignored: vec![],
            stats_retention_secs: 0,
        }
    }
}

#[derive(Clone)]
pub struct Recorder {
    metrics: Arc<Metrics>,
    /// A send makes a system call even with no waiter, so sustained load sends nothing.
    log_tx: mpsc::SyncSender<CollectorEvent>,
    collector_idle: Arc<AtomicBool>,
    querylog: Arc<AtomicBool>,

    /// Without a management listener or a stats or log file nothing could read the records.
    collecting: Arc<AtomicBool>,
    anonymize: Arc<AnonymizeState>,
    ignored: Arc<SnapshotCell<IgnoredNames>>,

    ignored_active: Arc<AtomicBool>,
    log_cap: Arc<AtomicUsize>,
    retention_ms: Arc<AtomicU64>,
    recent: Arc<Mutex<RecentLog>>,
    unread: Arc<Mutex<Option<Unread>>>,
    handover: Arc<OnceLock<u64>>,
    pub(super) _runtime: Arc<RecorderRuntime>,
}

impl Recorder {
    pub(super) fn new(
        stats: &Stats,
        opts: &RecorderOpts,
        log_tx: mpsc::SyncSender<CollectorEvent>,
        collector_idle: Arc<AtomicBool>,
        log_cap: Arc<AtomicUsize>,
        runtime: Arc<RecorderRuntime>,
    ) -> Self {
        Recorder {
            metrics: stats.metrics.clone(),
            log_tx,
            collector_idle,
            querylog: Arc::new(AtomicBool::new(opts.querylog)),
            collecting: Arc::new(AtomicBool::new(true)),
            anonymize: stats.anonymize.clone(),
            ignored_active: Arc::new(AtomicBool::new(!opts.ignored.is_empty())),
            ignored: Arc::new(SnapshotCell::from_pointee(IgnoredNames::new(&opts.ignored))),
            log_cap,
            retention_ms: stats.retention_ms.clone(),
            recent: stats.recent.clone(),
            unread: stats.unread.clone(),
            handover: stats.handover.clone(),
            _runtime: runtime,
        }
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    pub fn reconfigure(
        &self,
        querylog: bool,
        anonymize: Option<AnonymizePrefixes>,
        ignored: Vec<String>,
        log_cap: usize,
        retention_secs: u64,
        stats_retention_secs: u64,
    ) {
        self.querylog.store(querylog, Ordering::Release);
        let previous = self.anonymize.swap(anonymize);
        if let Some(prefixes) = anonymize.filter(|_| previous != anonymize) {
            let _ = self.log_tx.send(CollectorEvent::Anonymize(prefixes));
        }
        let ignored_active = !ignored.is_empty();
        self.ignored.store(Arc::new(IgnoredNames::new(&ignored)));

        self.ignored_active.store(ignored_active, Ordering::Release);
        self.log_cap.store(log_cap.max(1), Ordering::Release);
        let retention_ms = retention_secs.saturating_mul(1000);
        let old_retention_ms = self.retention_ms.swap(retention_ms, Ordering::AcqRel);
        self.metrics.set_history_retention(stats_retention_secs);
        self.recent
            .lock_recover()
            .trim(log_cap.max(1), retention_cutoff_us(retention_ms));
        if old_retention_ms != retention_ms {
            // The expiry it sleeps until has moved.
            let _ = self.log_tx.try_send(CollectorEvent::Ready);
        }
    }

    pub fn querylog_enabled(&self) -> bool {
        self.querylog.load(Ordering::Acquire)
    }

    pub fn set_collecting(&self, on: bool) {
        self.collecting.store(on, Ordering::Release);
    }

    pub fn collecting(&self) -> bool {
        self.collecting.load(Ordering::Acquire)
    }

    pub fn export_state(&self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let (reply, state) = mpsc::sync_channel(1);
        self.log_tx
            .send(CollectorEvent::Export(max_bytes, reply))
            .map_err(|_| COLLECTOR_GONE.to_string())?;
        state.recv().map_err(|_| COLLECTOR_GONE.to_string())
    }

    /// Only for a recorder started without saved statistics, or they would count twice.
    pub fn merge_state(&self, state: &[u8], persist: &PersistOpts) -> Result<(), String> {
        let carried = crate::persist::decode_carried(state)?;
        let named = persist.stats_file.as_ref();
        if let Some(unread) = carried.unread.as_ref().filter(|u| Some(&u.path) == named) {
            let saved = carried.saved.clone();
            let (base, handed) = if unread.read {
                (Some(saved), None)
            } else {
                (None, Some((unread.handover, saved)))
            };
            *self.unread.lock_recover() = Some(Unread {
                path: unread.path.clone(),
                base,
                handed,
            });
            let _ = self.handover.set(unread.handover);
        }
        self.merge(crate::persist::CarriedStats {
            recent: self.after_saved(persist, carried.recent),
            ..carried
        })
    }

    pub fn merge_saved(&self, persist: &PersistOpts) -> Result<(), String> {
        let saved = persist.stats_file.as_deref().and_then(|path| {
            crate::persist::read_stats(path).unwrap_or_else(|error| {
                mark_unread(&self.unread, path, &error);
                None
            })
        });
        self.merge(crate::persist::CarriedStats {
            saved: saved.unwrap_or_default(),
            recent: self.after_saved(persist, RecentLog::default()),
            seconds: Vec::new(),
            minutes: Vec::new(),
            unread: None,
        })
    }

    fn after_saved(&self, persist: &PersistOpts, mut carried: RecentLog) -> RecentLog {
        let log_cap = self.log_cap.load(Ordering::Acquire).max(1);
        let retention_ms = self.retention_ms.load(Ordering::Acquire);
        let mut saved = persist
            .querylog_store
            .as_ref()
            .and_then(|opts| saved_log(opts, log_cap, retention_ms))
            .unwrap_or_default();
        // A predecessor without the directory may have numbered its records below it.
        carried.shift_ids(
            saved
                .next_id()
                .saturating_sub(carried.first_id().unwrap_or(u64::MAX)),
        );
        let next = carried.next_id();
        saved.append(carried);
        saved.advance_to(next);
        saved
    }

    /// The periodic save alone loses up to `persist_flush_secs` of records.
    pub fn save_now(&self) -> Result<(), String> {
        let (reply, done) = mpsc::sync_channel(1);
        self.log_tx
            .send(CollectorEvent::Save(reply))
            .map_err(|_| COLLECTOR_GONE.to_string())?;
        done.recv().map_err(|_| COLLECTOR_GONE.to_string())?
    }

    fn merge(&self, carried: crate::persist::CarriedStats) -> Result<(), String> {
        let (reply, done) = mpsc::sync_channel(1);
        self.log_tx
            .send(CollectorEvent::Merge(Box::new(carried), reply))
            .map_err(|_| COLLECTOR_GONE.to_string())?;
        done.recv().map_err(|_| COLLECTOR_GONE.to_string())
    }

    pub fn query(&self, received: Instant) -> QueryRecord<'_> {
        QueryRecord {
            recorder: self,
            received,
            lookups: Cell::default(),
            response: RefCell::default(),
        }
    }

    fn push(&self, record: &[u8], tally: &Tally, log: bool, stat: bool) {
        let pushed = self.metrics.push(record, tally, log, stat);
        match pushed {
            Ok(true) => self.wake(),
            Ok(false) => {}
            Err(dropped) => Self::note_full(log, dropped),
        }
    }

    /// `dropped` counts one shard, so each shard warns on its own powers of two.
    fn note_full(log: bool, dropped: u64) {
        if !dropped.is_power_of_two() {
            return;
        }
        if log {
            onetdns_core::warn!(
                event = "querylog.queue_full",
                dropped,
                "Query log records are arriving faster than they are collected; some were not recorded"
            );
        } else {
            onetdns_core::warn!(
                event = "stats.slot_full",
                dropped,
                "Statistics are arriving faster than they are collected; some top domain and client counts were lost, but total query counts are intact"
            );
        }
    }

    fn wake(&self) {
        if HOLDING_LOG.get() {
            WAKE_HELD.set(true);
        } else if self.collector_idle.swap(false, Ordering::AcqRel) {
            // A full channel means the collector already has work.
            let _ = self.log_tx.try_send(CollectorEvent::Ready);
        }
    }

    /// Waking the collector is a system call, which should not delay responses.
    pub fn hold_log(&self) {
        HOLDING_LOG.set(true);
    }

    pub fn release_log(&self) {
        HOLDING_LOG.set(false);
        if WAKE_HELD.replace(false) {
            self.wake();
        }
    }

    fn is_ignored(&self, name: QueryName<'_>) -> bool {
        self.ignored_active.load(Ordering::Acquire)
            && name
                .wire()
                .is_some_and(|wire| self.ignored.load().matches(wire))
    }
}

pub(super) const COLLECTOR_GONE: &str = "The statistics thread is not running";

#[cfg(test)]
#[path = "../../tests/unit/metrics/recorder.rs"]
mod tests;
