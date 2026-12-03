//! Background thread that writes query log records to the store.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onetdns_core::MutexExt;

use super::store::{Limits, Store};
use crate::metrics::{AnonymizePrefixes, Metrics};

/// Bytes of records that may wait for the disk; the rest are dropped and counted.
pub(crate) const QUEUE_BYTES: usize = 8 << 20;

/// Handle to the writer thread. Closing or dropping it flushes the queue and syncs.
pub(crate) struct DiskLog {
    shared: Arc<Shared>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

struct Shared {
    queue: Mutex<Queue>,
    wake: Condvar,
    max_bytes: AtomicU64,
    flush_secs: AtomicU64,
    metrics: Arc<Metrics>,
}

#[derive(Default)]
struct Queue {
    bytes: Vec<u8>,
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
    Clear(mpsc::SyncSender<io::Result<()>>),
    /// Replies after all earlier items are written and synced.
    Sync(mpsc::SyncSender<io::Result<()>>),
}

impl DiskLog {
    /// `retention_ms` is re-read at every sync.
    pub(crate) fn start(
        store: Store,
        max_bytes: u64,
        flush_secs: u64,
        retention_ms: Arc<AtomicU64>,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue::default()),
            wake: Condvar::new(),
            max_bytes: AtomicU64::new(max_bytes),
            flush_secs: AtomicU64::new(flush_secs),
            metrics,
        });
        let thread = std::thread::Builder::new()
            .name("onetdns-querylog-writer".into())
            .spawn({
                let shared = shared.clone();
                move || run(&shared, store, &retention_ms)
            })?;
        Ok(Self {
            shared,
            thread: Mutex::new(Some(thread)),
        })
    }

    /// Queues `count` records starting at `first_id`, with clients masked to `masked`.
    pub(crate) fn push(
        &self,
        first_id: u64,
        bytes: &[u8],
        count: usize,
        masked: Option<AnonymizePrefixes>,
    ) {
        self.queue(first_id, bytes, count, masked, QUEUE_BYTES);
    }

    /// Queues a record the store missed while it was closed. What is in memory is bounded
    /// already, so the queue limit does not apply.
    pub(crate) fn catch_up(&self, id: u64, record: &[u8], masked: Option<AnonymizePrefixes>) {
        self.queue(id, record, 1, masked, usize::MAX);
    }

    fn queue(
        &self,
        first_id: u64,
        bytes: &[u8],
        count: usize,
        masked: Option<AnonymizePrefixes>,
        limit: usize,
    ) {
        if count == 0 {
            return;
        }
        let mut queue = self.shared.queue.lock_recover();
        if queue.closing || queue.sealed {
            return;
        }
        if queue.bytes.len() + bytes.len() > limit {
            drop(queue);
            count_dropped(&self.shared.metrics, count as u64);
            return;
        }
        let was_empty = queue.items.is_empty();
        queue.bytes.extend_from_slice(bytes);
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

    /// Masks the clients already on disk.
    pub(crate) fn mask(&self, prefixes: AnonymizePrefixes) {
        let _ = self.send(Item::Mask(prefixes));
    }

    pub(crate) fn clear(&self) -> io::Result<()> {
        let (reply, done) = mpsc::sync_channel(1);
        self.send(Item::Clear(reply))?;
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
    let mut bytes = Vec::new();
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
        let period = Duration::from_secs(shared.flush_secs.load(Ordering::Relaxed).max(1));
        let closing = {
            let mut queue = shared.queue.lock_recover();
            while queue.items.is_empty() && !queue.closing {
                let left = period.saturating_sub(last_sync.elapsed());
                if left.is_zero() {
                    break;
                }
                queue = match shared.wake.wait_timeout(queue, left) {
                    Ok((queue, _)) => queue,
                    Err(poisoned) => poisoned.into_inner().0,
                };
            }
            std::mem::swap(&mut queue.bytes, &mut bytes);
            std::mem::swap(&mut queue.items, &mut items);
            queue.closing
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
                    // Skip the records if the mask marker cannot be updated first.
                    let result = store
                        .update_mask_marker(masked)
                        .and_then(|()| store.append(first_id, records, count, now_us()));
                    report(result, "append");
                }
                Item::Mask(prefixes) => report(store.mask_clients(prefixes), "mask"),
                Item::Clear(reply) => {
                    let _ = reply.send(store.clear());
                }
                Item::Sync(reply) => {
                    let _ = reply.send(store.sync());
                }
            }
        }
        bytes.clear();
        if closing || last_sync.elapsed() >= period {
            store.set_limits(Limits {
                max_bytes: shared.max_bytes.load(Ordering::Relaxed),
                retention_us: retention_ms.load(Ordering::Relaxed).saturating_mul(1_000),
            });
            report(store.tick(now_us()), "sync");
            last_sync = Instant::now();
        }
        if closing {
            return;
        }
    }
}

fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_micros() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::querylog::store::Catalog;

    #[test]
    fn records_the_disk_cannot_take_are_counted_in_the_metrics() {
        let dir = std::env::temp_dir().join(format!("onetdns-qlog-{}-behind", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let limits = Limits {
            max_bytes: 1 << 30,
            retention_us: 0,
        };
        let (store, _) = Store::open(&dir, limits, Catalog::cell()).unwrap();
        let metrics = Arc::new(Metrics::default());
        let retention_ms = Arc::new(AtomicU64::new(0));
        let disk = DiskLog::start(store, 1 << 30, 3_600, retention_ms, metrics.clone()).unwrap();
        // Past the queue limit even with the queue empty, so dropped whatever the writer does.
        disk.push(1, &vec![0; QUEUE_BYTES + 1], 3, None);
        assert_eq!(
            metrics.snapshot().dropped_store_events,
            3,
            "디스크가 받지 못한 레코드를 세지 않았다"
        );
        disk.close().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
