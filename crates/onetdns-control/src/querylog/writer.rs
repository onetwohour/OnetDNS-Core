//! Background thread that writes query log records to the store.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onetdns_core::memory::{Budget, Buffer, Holder, Share};
use onetdns_core::{unix_now_us, MutexExt, Snapshot, SnapshotCell};

use super::store::{Catalog, Limits, Store};
use crate::metrics::{AnonymizePrefixes, Metrics};

/// What query log records and dnstap frames waiting to be written may hold together. Queries add
/// them as fast as they arrive and only a disk or a collector takes them, so what does not fit is
/// dropped and counted. Each queue holds a share, so one whose output stalls leaves the others
/// their part.
pub(crate) fn waiting() -> Arc<Budget> {
    static BUDGET: OnceLock<Arc<Budget>> = OnceLock::new();
    BUDGET
        .get_or_init(|| Arc::new(Budget::new(Holder::QueryLogWrites.bytes())))
        .clone()
}

/// Handle to the writer thread. Closing or dropping it flushes the queue and syncs.
pub(crate) struct DiskLog {
    shared: Arc<Shared>,
    thread: Mutex<Option<JoinHandle<()>>>,
    catalog: Arc<SnapshotCell<Catalog>>,
}

struct Shared {
    queue: Mutex<Queue>,
    wake: Condvar,
    /// Pays for the records queued and for those being written.
    budget: Arc<Budget>,
    max_bytes: AtomicU64,
    flush_secs: AtomicU64,
    metrics: Arc<Metrics>,
}

impl Shared {
    /// The time between syncs, read at each wake: a shorter one set while the writer waits counts
    /// at once.
    fn period(&self) -> Duration {
        Duration::from_secs(self.flush_secs.load(Ordering::Relaxed).max(1))
    }

    /// Waits until items are queued, the log closes, or a sync is due.
    fn wait(&self, last_sync: Instant) -> MutexGuard<'_, Queue> {
        let mut queue = self.queue.lock_recover();
        while queue.items.is_empty() && !queue.closing {
            let left = self.period().saturating_sub(last_sync.elapsed());
            if left.is_zero() {
                break;
            }
            queue = match self.wake.wait_timeout(queue, left) {
                Ok((queue, _)) => queue,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        queue
    }
}

struct Queue {
    bytes: Buffer,
    items: Vec<Item>,
    closing: bool,
    /// Takes no more records; other items still go through.
    sealed: bool,
}

enum Item {
    /// Records `first_id..first_id + count`, ending at byte `end`.
    Records {
        first_id: u64,
        count: u32,
        end: usize,
        masked: Option<AnonymizePrefixes>,
    },
    Mask(AnonymizePrefixes),
    /// Deletes every record; ids go on from the one given or later.
    Clear(u64, mpsc::SyncSender<io::Result<()>>),
    /// Replies after all earlier items are written and synced.
    Sync(mpsc::SyncSender<io::Result<()>>),
}

impl DiskLog {
    /// `retention_ms` is re-read at every sync. Records wait in a share of `budget`.
    pub(crate) fn start(
        store: Store,
        max_bytes: u64,
        flush_secs: u64,
        retention_ms: Arc<AtomicU64>,
        metrics: Arc<Metrics>,
        budget: Arc<Budget>,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue {
                bytes: Buffer::new(Share::new(budget.clone())),
                items: Vec::new(),
                closing: false,
                sealed: false,
            }),
            wake: Condvar::new(),
            budget,
            max_bytes: AtomicU64::new(max_bytes),
            flush_secs: AtomicU64::new(flush_secs),
            metrics,
        });
        let catalog = store.catalog().clone();
        let thread = std::thread::Builder::new()
            .name("onetdns-querylog-writer".into())
            .spawn({
                let shared = shared.clone();
                move || run(&shared, store, &retention_ms)
            })?;
        Ok(Self {
            shared,
            thread: Mutex::new(Some(thread)),
            catalog,
        })
    }

    /// What the store holds, for searches.
    pub(crate) fn catalog(&self) -> Snapshot<Catalog> {
        self.catalog.load()
    }

    /// Queues `count` records starting at `first_id`, with clients masked to `masked`. Records the
    /// queue's share cannot pay for are dropped and counted.
    pub(crate) fn push(
        &self,
        first_id: u64,
        bytes: &[u8],
        count: usize,
        masked: Option<AnonymizePrefixes>,
    ) {
        if count == 0 {
            return;
        }
        let mut queue = self.shared.queue.lock_recover();
        if queue.closing || queue.sealed {
            return;
        }
        if !queue.bytes.extend(bytes, self.shared.budget.limit()) {
            drop(queue);
            count_dropped(&self.shared.metrics, count as u64);
            return;
        }
        let was_empty = queue.items.is_empty();
        let end = queue.bytes.len();
        match queue.items.last_mut() {
            Some(Item::Records {
                first_id: first,
                count: queued,
                end: queued_end,
                masked: queued_masked,
            }) if first.saturating_add(u64::from(*queued)) == first_id
                && *queued_masked == masked =>
            {
                *queued += count as u32;
                *queued_end = end;
            }
            _ => queue.items.push(Item::Records {
                first_id,
                count: count as u32,
                end,
                masked,
            }),
        }
        drop(queue);
        if was_empty {
            self.shared.wake.notify_one();
        }
    }

    /// Takes no more records, for a process whose successor numbers them from here on.
    pub(crate) fn seal(&self) {
        self.shared.queue.lock_recover().sealed = true;
    }

    /// Masks the clients already on disk, trying again each sync period until it is done.
    pub(crate) fn mask(&self, prefixes: AnonymizePrefixes) {
        let _ = self.send(Item::Mask(prefixes));
    }

    /// Deletes every record on disk. Ids go on from `next_id`, after a restart too.
    pub(crate) fn clear(&self, next_id: u64) -> io::Result<()> {
        let (reply, done) = mpsc::sync_channel(1);
        self.send(Item::Clear(next_id, reply))?;
        done.recv().unwrap_or_else(|_| Err(gone()))
    }

    /// Waits until earlier items are written and synced.
    pub(crate) fn sync(&self) -> io::Result<()> {
        let (reply, done) = mpsc::sync_channel(1);
        self.send(Item::Sync(reply))?;
        done.recv().unwrap_or_else(|_| Err(gone()))
    }

    pub(crate) fn set_max_bytes(&self, max_bytes: u64) {
        self.shared.max_bytes.store(max_bytes, Ordering::Relaxed);
    }

    pub(crate) fn set_flush_secs(&self, flush_secs: u64) {
        self.shared.flush_secs.store(flush_secs, Ordering::Relaxed);
        self.shared.wake.notify_one();
    }

    /// Writes what is queued, syncs, and stops the thread.
    pub(crate) fn close(&self) -> io::Result<()> {
        let synced = self.sync();
        self.stop();
        synced
    }

    /// Fails once closing; items queued before that are still processed.
    fn send(&self, item: Item) -> io::Result<()> {
        let mut queue = self.shared.queue.lock_recover();
        if queue.closing {
            return Err(gone());
        }
        queue.items.push(item);
        drop(queue);
        self.shared.wake.notify_one();
        Ok(())
    }

    fn stop(&self) {
        let Some(thread) = self.thread.lock_recover().take() else {
            return;
        };
        self.shared.queue.lock_recover().closing = true;
        self.shared.wake.notify_one();
        let _ = thread.join();
    }
}

impl Drop for DiskLog {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Counts records that could not be saved in time, warning at powers of two so a stalled disk
/// does not flood the log.
pub(crate) fn count_dropped(metrics: &Metrics, count: u64) {
    let before = metrics
        .dropped_store_events
        .fetch_add(count, Ordering::Relaxed);
    let after = before.saturating_add(count);
    if before == 0 || after.ilog2() != before.ilog2() {
        onetdns_core::warn!(
            event = "querylog.store_behind",
            dropped = after,
            "Query log records arrived faster than they could be saved to disk; some were dropped"
        );
    }
}

fn gone() -> io::Error {
    io::Error::other("the query log writer stopped")
}

fn run(shared: &Shared, mut store: Store, retention_ms: &AtomicU64) {
    let metrics = &shared.metrics;
    let mut items = Vec::new();
    let mut last_sync = Instant::now();
    let mut failures = 0u64;
    let mut report = |result: io::Result<()>, what: &'static str| {
        let Err(error) = result else {
            return;
        };
        metrics.persist_failures.fetch_add(1, Ordering::Relaxed);
        failures += 1;
        if failures.is_power_of_two() {
            onetdns_core::warn!(
                event = "querylog.store_failed",
                operation = what,
                failures,
                %error,
                "Could not write the query log to disk"
            );
        }
    };
    loop {
        let (bytes, closing) = {
            let mut queue = shared.wait(last_sync);
            std::mem::swap(&mut queue.items, &mut items);
            let empty = Buffer::new(Share::new(shared.budget.clone()));
            (std::mem::replace(&mut queue.bytes, empty), queue.closing)
        };
        let mut start = 0;
        for item in items.drain(..) {
            match item {
                Item::Records {
                    first_id,
                    count,
                    end,
                    masked,
                } => {
                    let records = &bytes[start..end];
                    start = end;
                    let appended = store.append(first_id, records, count, masked, unix_now_us());
                    if let Err(unsaved) = appended {
                        // Lost like those the queue could not hold, though for another reason.
                        let dropped = &metrics.dropped_store_events;
                        dropped.fetch_add(unsaved.records, Ordering::Relaxed);
                        report(Err(unsaved.error), "append");
                    }
                }
                Item::Mask(prefixes) => report(store.mask_clients(prefixes), "mask"),
                Item::Clear(next_id, reply) => {
                    let _ = reply.send(store.clear(next_id, unix_now_us()));
                }
                Item::Sync(reply) => {
                    let _ = reply.send(store.sync());
                }
            }
        }
        // The records give their memory back before a sync, which can take long.
        drop(bytes);
        if closing || last_sync.elapsed() >= shared.period() {
            store.set_limits(Limits {
                max_bytes: shared.max_bytes.load(Ordering::Relaxed),
                retention_us: retention_ms.load(Ordering::Relaxed).saturating_mul(1_000),
            });
            report(store.tick(unix_now_us()), "sync");
            if !closing {
                // The next run asks for the mask again when its store opens.
                report(store.finish_mask(), "mask");
            }
            last_sync = Instant::now();
        }
        if closing {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::querylog::store::{search, Hits};
    use crate::querylog::testing::batch;
    use crate::querylog::LogQuery;
    use onetdns_core::test_scratch::ScratchDir;

    #[test]
    /// A mask that fails is tried again each sync period until it is done.
    fn a_mask_that_failed_is_tried_again() {
        let scratch = ScratchDir::new();
        let dir = scratch.join("qlog-mask");
        let limits = Limits {
            max_bytes: 1 << 30,
            retention_us: 0,
        };
        let (mut store, _) = Store::open(&dir, limits).unwrap();
        store
            .append(1, &batch(1, 10), 10, None, unix_now_us())
            .unwrap();
        // The rewrite cannot replace its leftover while a directory has that name.
        let blocker = dir.join("0000000000000001.qlog.tmp");
        std::fs::create_dir(&blocker).unwrap();
        let disk = DiskLog::start(
            store,
            1 << 30,
            1,
            Arc::new(AtomicU64::new(0)),
            Arc::new(Metrics::default()),
            Arc::new(Budget::new(1 << 16)),
        )
        .unwrap();
        let found = || {
            let query = LogQuery {
                client: Some("192.0.2.1/32".parse().unwrap()),
                ..LogQuery::default()
            };
            let mut hits = Hits::default();
            search(&disk.catalog(), &query, usize::MAX, u64::MAX, &mut hits);
            hits.len()
        };
        disk.mask(AnonymizePrefixes { v4: 16, v6: 48 });
        disk.sync().unwrap();
        assert_eq!(found(), 10, "막아 둔 마스킹이 됐다");
        std::fs::remove_dir(&blocker).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while found() > 0 {
            assert!(
                Instant::now() < deadline,
                "실패한 마스킹을 다시 시도하지 않았다"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        disk.close().unwrap();
    }

    #[test]
    /// Records the queue's share cannot pay for are dropped and counted. Those written give their
    /// memory back, so a disk that fell behind leaves nothing held once it catches up.
    fn the_queue_keeps_what_its_share_pays_for() {
        let scratch = ScratchDir::new();
        let dir = scratch.join("qlog-behind");
        let limits = Limits {
            max_bytes: 1 << 30,
            retention_us: 0,
        };
        let (store, _) = Store::open(&dir, limits).unwrap();
        let metrics = Arc::new(Metrics::default());
        let retention_ms = Arc::new(AtomicU64::new(0));
        let budget = Arc::new(Budget::new(1 << 16));
        let disk = DiskLog::start(
            store,
            1 << 30,
            3_600,
            retention_ms,
            metrics.clone(),
            budget.clone(),
        )
        .unwrap();
        // Past the budget even with the queue empty, so dropped whatever the writer does.
        disk.push(1, &vec![0; budget.limit() + 1], 3, None);
        assert_eq!(
            metrics.snapshot().dropped_store_events,
            3,
            "디스크가 받지 못한 레코드를 세지 않았다"
        );
        disk.push(4, &batch(4, 100), 100, None);
        disk.sync().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while budget.used() > 0 {
            assert!(
                Instant::now() < deadline,
                "디스크에 쓴 레코드가 메모리를 돌려주지 않았다"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(metrics.snapshot().dropped_store_events, 3);
        // The store refuses ids that go back; what it does not take is counted too.
        disk.push(50, &batch(50, 2), 2, None);
        disk.sync().unwrap();
        assert_eq!(
            metrics.snapshot().dropped_store_events,
            5,
            "저장소가 받지 않은 레코드를 세지 않았다"
        );
        disk.close().unwrap();
    }

    #[test]
    /// A shorter period set while nothing is queued counts from the last sync, not after the old one.
    fn a_shorter_period_ends_an_idle_wait() {
        let budget = Arc::new(Budget::new(1));
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue {
                bytes: Buffer::new(Share::new(budget.clone())),
                items: Vec::new(),
                closing: false,
                sealed: false,
            }),
            wake: Condvar::new(),
            budget,
            max_bytes: AtomicU64::new(0),
            flush_secs: AtomicU64::new(3_600),
            metrics: Arc::new(Metrics::default()),
        });
        let (done, waited) = mpsc::channel();
        std::thread::spawn({
            let shared = shared.clone();
            move || {
                drop(shared.wait(Instant::now()));
                let _ = done.send(());
            }
        });
        // Time for the writer to wait on the old period.
        std::thread::sleep(Duration::from_millis(100));
        let disk = DiskLog {
            shared,
            thread: Mutex::new(None),
            catalog: Catalog::cell(),
        };
        disk.set_flush_secs(1);
        assert!(
            waited.recv_timeout(Duration::from_secs(10)).is_ok(),
            "짧아진 저장 주기가 지나도 기록기가 옛 주기를 기다린다"
        );
    }
}
