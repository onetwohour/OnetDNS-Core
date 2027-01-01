use std::io;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Instant;

use onetdns_core::memory::{Budget, Buffer, Share};
use onetdns_core::{unix_now_us, MutexExt, Snapshot, SnapshotCell};

use super::store::{Catalog, Limits, Store};
use crate::anonymize::AnonymizePrefixes;
use crate::metrics::Metrics;

pub struct DiskLog {
    shared: Arc<Shared>,
    thread: Mutex<Option<JoinHandle<()>>>,
    catalog: Arc<SnapshotCell<Catalog>>,
}

struct Shared {
    queue: Mutex<Queue>,
    wake: Condvar,
    budget: Arc<Budget>,
    /// Read both at once: one old and one new could delete what neither would.
    limits: Mutex<Limits>,
    metrics: Arc<Metrics>,
}

impl Shared {
    fn new(limits: Limits, metrics: Arc<Metrics>, budget: Arc<Budget>) -> Self {
        Self {
            queue: Mutex::new(Queue {
                bytes: Buffer::new(Share::new(budget.clone())),
                items: Vec::new(),
                closing: false,
                sealed: false,
            }),
            wake: Condvar::new(),
            budget,
            limits: Mutex::new(limits),
            metrics,
        }
    }

    fn wait(&self) -> MutexGuard<'_, Queue> {
        let queue = self.queue.lock_recover();
        let idle = |queue: &mut Queue| queue.items.is_empty() && !queue.closing;
        self.wake
            .wait_while(queue, idle)
            .unwrap_or_else(PoisonError::into_inner)
    }
}

struct Queue {
    bytes: Buffer,
    items: Vec<Item>,
    closing: bool,
    sealed: bool,
}

enum Item {
    Records {
        first_id: u64,
        count: u32,
        end: usize,
        masked: Option<AnonymizePrefixes>,
    },
    Mask(AnonymizePrefixes),
    Clear(u64, mpsc::SyncSender<io::Result<()>>),
    Sync(mpsc::SyncSender<io::Result<()>>),
    Written(mpsc::SyncSender<()>),
    Flush,
}

pub(crate) struct Appending<'a> {
    shared: &'a Shared,
    queue: MutexGuard<'a, Queue>,
    limit: usize,
    first_id: u64,
    masked: Option<AnonymizePrefixes>,
    taken: u32,
    dropped: u64,
}

impl Appending<'_> {
    pub(crate) fn push(&mut self, record: &[u8]) {
        if self.dropped == 0 && self.queue.bytes.extend(record, self.limit) {
            self.taken += 1;
        } else {
            self.dropped += 1;
        }
    }
}

impl Drop for Appending<'_> {
    fn drop(&mut self) {
        if self.dropped > 0 {
            count_dropped(&self.shared.metrics, self.dropped);
        }
        if self.taken == 0 {
            return;
        }
        let Queue { bytes, items, .. } = &mut *self.queue;
        let was_empty = items.is_empty();
        match items.last_mut() {
            Some(Item::Records {
                first_id,
                count,
                end,
                masked,
            }) if first_id.saturating_add(u64::from(*count)) == self.first_id
                && *masked == self.masked =>
            {
                *count += self.taken;
                *end = bytes.len();
            }
            _ => items.push(Item::Records {
                first_id: self.first_id,
                count: self.taken,
                end: bytes.len(),
                masked: self.masked,
            }),
        }
        if was_empty {
            self.shared.wake.notify_one();
        }
    }
}

impl DiskLog {
    pub(crate) fn start(
        store: Store,
        metrics: Arc<Metrics>,
        budget: Arc<Budget>,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared::new(store.limits(), metrics, budget));
        let catalog = store.catalog().clone();
        let thread = std::thread::Builder::new()
            .name("onetdns-querylog-writer".into())
            .spawn({
                let shared = shared.clone();
                move || run(&shared, store)
            })?;
        Ok(Self {
            shared,
            thread: Mutex::new(Some(thread)),
            catalog,
        })
    }

    pub(crate) fn catalog(&self) -> Snapshot<Catalog> {
        self.catalog.load()
    }

    pub(crate) fn catalog_by(&self, until: Instant) -> Snapshot<Catalog> {
        let (reply, written) = mpsc::sync_channel(1);
        if self.send(Item::Written(reply)).is_ok() {
            let _ = written.recv_timeout(until.saturating_duration_since(Instant::now()));
        }
        self.catalog()
    }

    pub(crate) fn append(
        &self,
        first_id: u64,
        bytes: usize,
        masked: Option<AnonymizePrefixes>,
    ) -> Option<Appending<'_>> {
        let shared = &*self.shared;
        let mut queue = shared.queue.lock_recover();
        if queue.closing || queue.sealed {
            return None;
        }
        let limit = shared.budget.limit();
        queue.bytes.reserve(bytes, limit);
        Some(Appending {
            shared,
            queue,
            limit,
            first_id,
            masked,
            taken: 0,
            dropped: 0,
        })
    }

    pub(crate) fn seal(&self) {
        self.shared.queue.lock_recover().sealed = true;
    }

    pub(crate) fn mask(&self, prefixes: AnonymizePrefixes) {
        let _ = self.send(Item::Mask(prefixes));
    }

    pub(crate) fn clear(&self, next_id: u64) -> io::Result<()> {
        let (reply, done) = mpsc::sync_channel(1);
        self.send(Item::Clear(next_id, reply))?;
        done.recv().unwrap_or_else(|_| Err(gone()))
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        let (reply, done) = mpsc::sync_channel(1);
        self.send(Item::Sync(reply))?;
        done.recv().unwrap_or_else(|_| Err(gone()))
    }

    pub(crate) fn set_limits(&self, limits: Limits) {
        *self.shared.limits.lock_recover() = limits;
    }

    pub(crate) fn flush(&self) {
        let _ = self.send(Item::Flush);
    }

    pub(crate) fn close(&self) -> io::Result<()> {
        let synced = self.sync();
        self.stop();
        synced
    }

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

/// Warns at powers of two, so a stalled disk does not flood the log.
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

fn run(shared: &Shared, mut store: Store) {
    let metrics = &shared.metrics;
    let mut items = Vec::new();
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
        let mut flush = false;
        let (bytes, closing) = {
            let mut queue = shared.wait();
            std::mem::swap(&mut queue.items, &mut items);
            let empty = Buffer::new(Share::new(shared.budget.clone()));
            (std::mem::replace(&mut queue.bytes, empty), queue.closing)
        };
        let mut start = 0;
        for item in items.drain(..) {
            match item {
                Item::Records {
                    first_id,
                    end,
                    masked,
                    ..
                } => {
                    let records = &bytes[start..end];
                    start = end;
                    let appended = store.append(first_id, records, masked, unix_now_us());
                    if let Err(unsaved) = appended {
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
                Item::Written(reply) => {
                    let _ = reply.send(());
                }
                Item::Flush => flush = true,
            }
        }
        // Before a sync, which can take long.
        drop(bytes);
        if closing || flush {
            store.set_limits(*shared.limits.lock_recover());
            report(store.tick(unix_now_us()), "sync");
            if !closing {
                // The next run asks for the mask again when its store opens.
                report(store.finish_mask(), "mask");
            }
        }
        if closing {
            return;
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/querylog/writer.rs"]
mod tests;
