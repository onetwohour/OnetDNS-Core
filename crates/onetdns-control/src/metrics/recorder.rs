//! The data path's side: recording a query in this worker's shard without blocking, timing the
//! request, and completing a record with the response size.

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
use crate::querylog::record::{self, Entry, EventDiag, Rcode};

thread_local! {
    static REQUEST_START: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
    /// Cache lookups and hits of the request this thread is timing, counted with its record.
    static CACHE_LOOKUPS: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
    static HOLDING_LOG: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A shard got its first record while this thread held the wakeup back.
    static WAKE_HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Encoding happens here, outside the shard lock.
    static ENCODED: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    static PENDING: std::cell::RefCell<Pending> = const {
        std::cell::RefCell::new(Pending {
            open: false,
            record: Vec::new(),
            tally: Tally {
                transport: Transport::Do53Udp,
                action: Action::Resolved,
                latency_us: None,
                cache: (0, 0),
            },
            stat: false,
        })
    };
}

/// The query log record kept by a [`PendingResponse`] on this thread.
struct Pending {
    open: bool,
    /// Empty when none is kept.
    record: Vec<u8>,
    tally: Tally,
    stat: bool,
}

/// Keeps the first query log record this thread makes without a response size until dropped, then
/// completes it with what [`PendingResponse::sent`] says went out. The structured path records a
/// query before a transport encodes the response, so the record could not carry it otherwise.
pub struct PendingResponse<'a> {
    /// None without a recorder, or inside another one, which then keeps the record.
    recorder: Option<&'a Recorder>,
    /// What went out so far; a zone transfer sends several messages.
    sent: record::Delivery,
}

impl<'a> PendingResponse<'a> {
    pub fn open(recorder: Option<&'a Recorder>) -> Self {
        let recorder = recorder.filter(|_| {
            PENDING.with_borrow_mut(|pending| !std::mem::replace(&mut pending.open, true))
        });
        PendingResponse {
            recorder,
            sent: record::Delivery::default(),
        }
    }

    /// `wire` is the DNS message that went out, without the transport's framing or encryption.
    pub fn sent(&mut self, wire: &[u8]) {
        self.sent.add(wire);
    }

    /// The transport could not send the rest, so a client that got part of it got it cut short.
    pub fn cut(&mut self) {
        self.sent.cut();
    }
}

impl Drop for PendingResponse<'_> {
    fn drop(&mut self) {
        let Some(recorder) = self.recorder else {
            return;
        };
        // Drop must not panic, not even at thread exit.
        let _ = PENDING.try_with(|pending| {
            let Ok(mut pending) = pending.try_borrow_mut() else {
                return;
            };
            pending.open = false;
            if pending.record.is_empty() {
                return;
            }
            record::add_response(&mut pending.record, &self.sent);
            recorder.push(&pending.record, &pending.tally, true, pending.stat);
            pending.record.clear();
        });
    }
}

/// None without a running timer.
fn request_latency_us() -> Option<u64> {
    REQUEST_START
        .with(|c| c.get())
        .map(|start| start.elapsed().as_micros().min(u64::MAX as u128) as u64)
}

/// Scope guard timing a request: sets the thread-local start and restores the previous value on
/// drop, so nested requests keep the outer start. Cache lookups a nested request makes no record
/// for go to the outer one.
pub struct RequestTimer {
    prev: Option<Instant>,
    prev_lookups: (u64, u64),
}

impl RequestTimer {
    pub fn start() -> Self {
        Self::start_at(Instant::now())
    }

    /// For passing the exact time the request arrived.
    pub fn start_at(start: Instant) -> Self {
        let prev = REQUEST_START.with(|c| c.replace(Some(start)));
        let prev_lookups = CACHE_LOOKUPS.with(|c| c.replace((0, 0)));
        RequestTimer { prev, prev_lookups }
    }
}

impl Drop for RequestTimer {
    fn drop(&mut self) {
        REQUEST_START.with(|c| c.set(self.prev));
        CACHE_LOOKUPS.with(|c| {
            let ((lookups, hits), (outer_lookups, outer_hits)) = (c.get(), self.prev_lookups);
            let outer = (outer_lookups + lookups, outer_hits + hits);
            c.set(if self.prev.is_some() { outer } else { (0, 0) });
        });
    }
}

/// The question name, parsed or as the request carried it.
#[derive(Clone, Copy, Debug, Default)]
pub enum QueryName<'a> {
    #[default]
    None,
    Name(&'a Name),
    /// Uncompressed wire form, in any case.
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

    /// `None` keeps whole addresses.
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
/// The data path's recorder. record calls never block: on a full shard they drop the record and
/// return.
pub struct Recorder {
    metrics: Arc<Metrics>,
    /// Shard wakeups and requests to the collector. A send makes a wakeup system call even with no
    /// waiter, so only a record entering an empty shard while the collector idles sends one, and
    /// sustained load touches the channel at most once per drain.
    log_tx: mpsc::SyncSender<CollectorEvent>,
    /// Set while the collector idles, so the first record must wake it.
    collector_idle: Arc<AtomicBool>,
    querylog: Arc<AtomicBool>,

    /// Whether anything can read what is collected. With neither a management listener nor stats or
    /// log files, nothing can, and building an event per query is pure waste for a headless
    /// deployment.
    ///
    /// Defaults to true: unless told otherwise, collect.
    ///
    /// A live update that adds a management address must set it true. Some update paths do not
    /// rebuild the generation, so they must set it again in place.
    collecting: Arc<AtomicBool>,
    /// The collector applies it to every event it takes in.
    anonymize: Arc<AnonymizeState>,
    ignored: Arc<SnapshotCell<IgnoredNames>>,

    /// Whether the ignore list is non-empty; when empty, the list is not even loaded.
    ignored_active: Arc<AtomicBool>,
    log_cap: Arc<AtomicUsize>,
    retention_ms: Arc<AtomicU64>,
    /// The dashboard reads from here.
    recent: Arc<Mutex<RecentLog>>,
    /// `Stats::unread`, for a stats file `merge_saved` could not read or a predecessor handed over
    /// unread.
    unread: Arc<Mutex<Option<Unread>>>,
    /// `Stats::handover`.
    handover: Arc<OnceLock<u64>>,
    /// Background threads, stopped when the last recorder drops.
    pub(super) _runtime: Arc<RecorderRuntime>,
}

impl Recorder {
    /// A recorder for the state `stats` reads.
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

    /// Cumulative stats are kept.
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
            // It sleeps until the first logged query expires, which has moved. A full queue means
            // it already has work and reads the retention on its next loop.
            let _ = self.log_tx.try_send(CollectorEvent::Ready);
        }
    }

    /// Lets callers skip building values only the query log uses; strings built while it is off are
    /// just thrown away.
    pub fn querylog_enabled(&self) -> bool {
        self.querylog.load(Ordering::Acquire)
    }

    /// `on` when a management listener or a stats or log file exists.
    pub fn set_collecting(&self, on: bool) {
        self.collecting.store(on, Ordering::Release);
    }

    /// Lets callers skip building values only the record uses: naming and reading the clock cost
    /// something per query, so skip them when nothing can read the result.
    pub fn collecting(&self) -> bool {
        self.collecting.load(Ordering::Acquire)
    }

    /// Counts what is still queued, then returns what a successor process needs to go on counting
    /// from here: the totals and top lists, the graph history, and the query log unless the store
    /// holds it. The successor numbers query log records from here on, so the store takes no more
    /// from this process, and saves the stats file, which gets this state last from here. Past
    /// `max_bytes`, the oldest records are left out.
    pub fn export_state(&self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let (reply, state) = mpsc::sync_channel(1);
        self.log_tx
            .send(CollectorEvent::Export(max_bytes, reply))
            .map_err(|_| COLLECTOR_GONE.to_string())?;
        state.recv().map_err(|_| COLLECTOR_GONE.to_string())
    }

    /// Adds a predecessor's `export_state` to what this recorder counted, its query log after the
    /// newest records of the query log directory it closed. The recorder must have started without
    /// saved statistics, or they would be counted twice.
    pub fn merge_state(&self, state: &[u8], persist: &PersistOpts) -> Result<(), String> {
        let carried = crate::persist::decode_carried(state)?;
        let named = persist.stats_file.as_ref();
        if let Some(unread) = carried.unread.as_ref().filter(|u| Some(&u.path) == named) {
            // Its counts may not be in the state, so it is read before it is written. What a
            // process wrote there since the file was last read started from the state.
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

    /// Adds the saved statistics and the newest records of the query log directory, for a
    /// predecessor that ended without handing over its state. Same precondition as `merge_state`.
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
            // The graph history is not saved.
            seconds: Vec::new(),
            minutes: Vec::new(),
            unread: None,
        })
    }

    /// The newest records of the query log directory, then `carried` numbered after them. The
    /// records logged here are numbered after both, so the directory takes them once it opens.
    fn after_saved(&self, persist: &PersistOpts, mut carried: RecentLog) -> RecentLog {
        let log_cap = self.log_cap.load(Ordering::Acquire).max(1);
        let retention_ms = self.retention_ms.load(Ordering::Acquire);
        let mut saved = persist
            .querylog_store
            .as_ref()
            .and_then(|opts| saved_log(opts, log_cap, retention_ms))
            .unwrap_or_default();
        // A predecessor without the directory may have numbered its records below the directory's.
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

    /// Counts what is still queued and writes the files, for a process about to exit: the periodic
    /// save alone loses up to `persist_flush_secs` of records.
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

    #[allow(clippy::too_many_arguments)]
    /// Derives the rcode and reason from the action and passes on to record_detailed.
    pub fn record<'n>(
        &self,
        transport: Transport,
        action: Action,
        client: IpAddr,
        name: impl Into<QueryName<'n>>,
        qtype: Option<RecordType>,
        log_client: bool,
        stat_client: bool,
    ) {
        let (rcode, reason) = match action {
            Action::ServFail => (Rcode::Code(2), "UNSPECIFIED_SERVFAIL"),
            Action::Refused | Action::Denied => (Rcode::Code(5), "POLICY_REFUSED"),
            Action::Blocked => (Rcode::Code(3), "FILTER_BLOCKED"),
            Action::Throttled => (Rcode::Dropped, "RATE_LIMITED"),
            _ => (Rcode::Code(0), ""),
        };
        self.record_detailed(
            transport,
            action,
            client,
            name,
            qtype,
            log_client,
            stat_client,
            EventDiag {
                rcode,
                reason,
                ..Default::default()
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    /// Encodes the query into this worker's shard and returns at once; on a full shard it drops
    /// the record and counts the drop. Waiting here would turn metric collection into an outage.
    pub fn record_detailed<'n>(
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
        // The record takes its request's cache lookups, counted or not, so none pass to another.
        let cache = CACHE_LOOKUPS.with(|c| c.replace((0, 0)));
        // With nothing to read it, do not even count: cumulative metrics are read only through the
        // management listener, so anything added here would vanish unread.
        if !self.collecting.load(Ordering::Acquire) {
            return;
        }
        let name = name.into();
        let ignored = self.is_ignored(name);
        let log = self.querylog.load(Ordering::Acquire) && log_client && !ignored;
        let stat = stat_client && !ignored;
        if !log && !stat {
            return;
        }
        // The totals add the latency the record shows, in the same shard update as the query.
        let tally = Tally {
            transport,
            action,
            latency_us: request_latency_us(),
            cache,
        };
        ENCODED.with_borrow_mut(|encoded| {
            encoded.clear();
            // The top lists read only the client, the name and the action, so a stats-only record
            // holds no time and formats nothing.
            let bare = EventDiag::default();
            record::encode(
                encoded,
                &Entry {
                    ts_us: if log { unix_now_us() } else { 0 },
                    latency_us: if log {
                        tally.latency_us.unwrap_or(0)
                    } else {
                        0
                    },
                    transport,
                    action,
                    client,
                    qname: name.wire(),
                    qtype,
                    stat,
                    diag: if log { &diag } else { &bare },
                },
            );
            let kept = log
                && diag.response_size == 0
                && PENDING.with_borrow_mut(|pending| {
                    if !pending.open || !pending.record.is_empty() {
                        return false;
                    }
                    std::mem::swap(&mut pending.record, encoded);
                    pending.tally = tally;
                    pending.stat = stat;
                    true
                });
            if !kept {
                self.push(encoded, &tally, log, stat);
            }
        });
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

    /// Wakes an idle collector, or leaves that to `release_log` while this thread holds it.
    fn wake(&self) {
        if HOLDING_LOG.get() {
            WAKE_HELD.set(true);
        } else if self.collector_idle.swap(false, Ordering::AcqRel) {
            // A full channel means the collector already has work and drains the shards on its
            // next loop.
            let _ = self.log_tx.try_send(CollectorEvent::Ready);
        }
    }

    /// Until `release_log` on this thread, records still enter the shard but do not wake the
    /// collector. Waking it is a system call, which a worker holding responses it has yet to send
    /// should not wait for.
    pub fn hold_log(&self) {
        HOLDING_LOG.set(true);
    }

    /// Stops holding, and wakes the collector if a record arrived meanwhile.
    pub fn release_log(&self) {
        HOLDING_LOG.set(false);
        if WAKE_HELD.replace(false) {
            self.wake();
        }
    }

    /// A missing name never matches.
    fn is_ignored(&self, name: QueryName<'_>) -> bool {
        self.ignored_active.load(Ordering::Acquire)
            && name
                .wire()
                .is_some_and(|wire| self.ignored.load().matches(wire))
    }

    /// Notes a cache lookup of the request this thread is timing, which the request's record counts
    /// with it. Outside a request, as on a thread resolving for another, it is not counted.
    pub fn record_cache(&self, hit: bool) {
        if REQUEST_START.with(std::cell::Cell::get).is_none() {
            return;
        }
        CACHE_LOOKUPS.with(|c| {
            let (lookups, hits) = c.get();
            c.set((lookups + 1, hits + u64::from(hit)));
        });
    }
}

pub(super) const COLLECTOR_GONE: &str = "The statistics thread is not running";

#[cfg(test)]
#[path = "../../tests/unit/metrics/recorder.rs"]
mod tests;
