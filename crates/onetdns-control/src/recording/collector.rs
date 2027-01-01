use std::ops::ControlFlow;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onetdns_core::{unix_now_us, MutexExt};

use crate::anonymize::AnonymizePrefixes;
use crate::recording::stats::{CollectorEvent, Stats};
use crate::recording::warnings::PersistWarnings;

pub(super) fn spawn(
    stats: Stats,
    events: mpsc::Receiver<CollectorEvent>,
) -> Option<JoinHandle<()>> {
    let collector = Collector::new(stats);
    let spawned = std::thread::Builder::new()
        .name("onetdns-metrics-collector".into())
        .spawn(move || collector.run(&events));
    match spawned {
        Ok(thread) => Some(thread),
        Err(error) => {
            onetdns_core::warn!(event = "metrics.collector_start_failed", %error, "Could not start the statistics writer thread; query logging is disabled");
            None
        }
    }
}

struct Collector {
    stats: Stats,
    warnings: PersistWarnings,
    last_flush: Instant,
}

impl Collector {
    fn new(stats: Stats) -> Self {
        Collector {
            stats,
            warnings: PersistWarnings::default(),
            last_flush: Instant::now(),
        }
    }

    fn run(mut self, events: &mpsc::Receiver<CollectorEvent>) {
        loop {
            let event = match events.recv_timeout(self.wait()) {
                Ok(event) => event,
                Err(mpsc::RecvTimeoutError::Timeout) => CollectorEvent::Ready,
                Err(mpsc::RecvTimeoutError::Disconnected) => CollectorEvent::Stop,
            };
            if self.answer(event).is_break() {
                return;
            }
        }
    }

    fn wait(&self) -> Duration {
        let retention_ms = self.stats.retention_ms.load(Ordering::Acquire);
        if retention_ms == 0 {
            return self.flush_due();
        }
        let retention = Duration::from_millis(retention_ms);
        let first = self.stats.recent.lock_recover().first_ts();
        let expiry = first.map_or(retention, |first| {
            let expires = first.saturating_add(retention_ms.saturating_mul(1_000));
            Duration::from_micros(expires.saturating_add(1).saturating_sub(unix_now_us()))
        });
        self.flush_due().min(expiry)
    }

    fn expire(&self) {
        let cutoff = self.stats.cutoff_us();
        self.stats.recent.lock_recover().expire(cutoff);
    }

    fn answer(&mut self, event: CollectorEvent) -> ControlFlow<()> {
        self.stats.collect();
        match event {
            CollectorEvent::Stop => {
                let _ = self.save();
                return ControlFlow::Break(());
            }
            CollectorEvent::Ready => {}
            CollectorEvent::Export(max_bytes, reply) => {
                let _ = reply.send(self.export(max_bytes));
            }
            CollectorEvent::Merge(carried, reply) => {
                self.merge(*carried);
                self.stats.unsaved.store(true, Ordering::Relaxed);
                let _ = reply.send(());
            }
            CollectorEvent::Save(reply) => {
                let disk = self.stats.disk.lock_recover().clone();
                let synced = disk.map_or(Ok(()), |disk| disk.sync());
                let saved = self.save();
                let _ = reply.send(synced.and(saved).map_err(|error| error.to_string()));
            }
            CollectorEvent::MoveFile(next, reply) => {
                self.stats.move_file_at(next, &mut self.warnings);
                let _ = reply.send(());
            }
            CollectorEvent::Clear(reply) => {
                let _ = reply.send(self.clear());
            }
            CollectorEvent::Anonymize(prefixes) => {
                self.mask(prefixes);
                if let Some(disk) = self.stats.disk.lock_recover().as_ref() {
                    disk.mask(prefixes);
                }
                // Whole addresses must not stay on disk until the next period.
                let _ = self.save();
            }
        }
        self.expire();
        if self.flush_due().is_zero() {
            self.flush();
        }
        ControlFlow::Continue(())
    }

    /// Disk first: clearing only memory would bring the records back at restart.
    fn clear(&self) -> std::io::Result<u64> {
        let mut recent = self.stats.recent.lock_recover();
        let disk = self.stats.disk.lock_recover().clone();
        if let Some(disk) = disk {
            disk.clear(recent.next_id())?;
        }
        recent.clear();
        Ok(recent.next_id())
    }

    /// The successor reads the store itself, so the log goes along only without one.
    fn export(&mut self, max_bytes: usize) -> Vec<u8> {
        let stats = &self.stats;
        let (stats_line, unread) = stats.release_file(&mut self.warnings);
        let disk = stats.disk.lock_recover().clone();
        if let Some(disk) = &disk {
            disk.seal();
        }
        stats.metrics.sample_now();
        stats.metrics.with_history(|seconds, minutes| {
            let recent = stats.recent.lock_recover();
            crate::persist::encode_carried(
                &stats_line,
                unread.as_ref(),
                disk.is_none().then_some(&*recent),
                recent.next_id(),
                seconds,
                minutes,
                max_bytes,
            )
        })
    }

    fn merge(&self, carried: crate::persist::CarriedStats) {
        let crate::persist::CarriedStats {
            saved,
            recent: mut theirs,
            seconds,
            minutes,
            unread: _,
        } = carried;
        let stats = &self.stats;
        let masked = stats.anonymize.load();
        stats.metrics.carry(saved.totals);
        stats.metrics.add_history(seconds, minutes);
        stats
            .top
            .lock_recover()
            .add_counts(saved.domains, saved.blocked, saved.clients, masked);
        if let Some(prefixes) = masked {
            theirs.mask(prefixes);
        }

        let offset = theirs.next_id() - 1;
        let mut recent = stats.recent.lock_recover();
        let mut ours = std::mem::replace(&mut *recent, theirs);
        ours.shift_ids(offset);
        recent.append(ours);
        recent.trim(stats.log_cap.load(Ordering::Acquire), stats.cutoff_us());
    }

    fn mask(&self, prefixes: AnonymizePrefixes) {
        self.stats.recent.lock_recover().mask(prefixes);
        self.stats.top.lock_recover().mask_clients(prefixes);
    }

    fn flush_due(&self) -> Duration {
        let period = self.stats.flush_period();
        period.saturating_sub(self.last_flush.elapsed())
    }

    fn flush(&mut self) {
        self.last_flush = Instant::now();
        if let Some(disk) = self.stats.disk.lock_recover().as_ref() {
            disk.flush();
        }
        if self.stats.unsaved.load(Ordering::Relaxed) {
            let _ = self.save();
        }
    }

    fn save(&mut self) -> std::io::Result<()> {
        self.stats.save_named(&mut self.warnings)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/recording/collector.rs"]
mod tests;
