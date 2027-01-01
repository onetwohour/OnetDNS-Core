use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onetdns_core::{unix_now_us, MutexExt};

use crate::action::Action;
use crate::anonymize::AnonymizePrefixes;
use crate::metrics::{ClientNet, TopCounters, Totals};
use crate::persist::UnreadStats;
use crate::querylog::recent::mask_records;
use crate::querylog::record::{flag, RecordView};
use crate::querylog::records;
use crate::recording::retention_cutoff_us;
use crate::recording::stats::{CollectorEvent, Stats};
use crate::recording::warnings::PersistWarnings;

const BUSY_DRAIN_INTERVAL: Duration = Duration::from_millis(1);

pub(super) fn spawn(
    stats: Stats,
    log_cap: Arc<AtomicUsize>,
    idle: Arc<AtomicBool>,
    events: mpsc::Receiver<CollectorEvent>,
) -> Option<JoinHandle<()>> {
    let collector = Collector::new(stats, log_cap);
    let spawned = std::thread::Builder::new()
        .name("onetdns-metrics-collector".into())
        .spawn(move || collector.run(&events, &idle));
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
    log_cap: Arc<AtomicUsize>,
    spare: (Vec<u8>, Vec<u8>),
    warnings: PersistWarnings,
    last_save: Instant,
    dirty: bool,
}

impl Collector {
    fn new(stats: Stats, log_cap: Arc<AtomicUsize>) -> Self {
        Collector {
            stats,
            log_cap,
            spare: (Vec::new(), Vec::new()),
            warnings: PersistWarnings::default(),
            last_save: Instant::now(),
            dirty: false,
        }
    }

    fn run(mut self, events: &mpsc::Receiver<CollectorEvent>, idle: &AtomicBool) {
        loop {
            let mut busy = self.drain();
            if !busy {
                // Catches records that arrived between the last drain and the idle flag.
                idle.store(true, Ordering::Release);
                busy = self.drain();
            }
            if busy {
                idle.store(false, Ordering::Release);
            }
            let event = match self.wait(busy) {
                Some(wait) => events.recv_timeout(wait),
                None => events.recv().map_err(mpsc::RecvTimeoutError::from),
            };
            match event {
                Ok(event) => {
                    if self.answer(event).is_break() {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            self.expire();
            self.save_if_due();
        }
        let _ = self.save();
    }

    fn wait(&self, busy: bool) -> Option<Duration> {
        if busy {
            return Some(BUSY_DRAIN_INTERVAL);
        }
        self.save_due().into_iter().chain(self.expiry_due()).min()
    }

    fn expiry_due(&self) -> Option<Duration> {
        let retention_ms = self.stats.retention_ms.load(Ordering::Acquire);
        if retention_ms == 0 {
            return None;
        }
        let first = self.stats.recent.lock_recover().first_ts()?;
        let expires = first.saturating_add(retention_ms.saturating_mul(1_000));
        let left = expires.saturating_add(1).saturating_sub(unix_now_us());
        Some(Duration::from_micros(left))
    }

    fn expire(&self) {
        let cutoff = self.stats.cutoff_us();
        self.stats.recent.lock_recover().expire(cutoff);
    }

    /// Counts what the shards hold first, as records may have entered since the last drain.
    fn answer(&mut self, event: CollectorEvent) -> ControlFlow<()> {
        match event {
            CollectorEvent::Stop => return ControlFlow::Break(()),
            CollectorEvent::Ready => {}
            CollectorEvent::Export(max_bytes, reply) => {
                let counted = self.drain_cut();
                let (handed, unread) = self.stats.release_file(counted, &mut self.warnings);
                let _ = reply.send(self.export(handed, unread.as_ref(), max_bytes));
            }
            CollectorEvent::Merge(carried, reply) => {
                self.drain();
                self.merge(*carried);
                self.dirty = true;
                let _ = reply.send(());
            }
            CollectorEvent::Save(reply) => {
                let counted = self.drain_cut();
                let disk = self.stats.disk.lock_recover().clone();
                let synced = disk.map_or(Ok(()), |disk| disk.sync());
                let saved = self.save_at(counted);
                let _ = reply.send(synced.and(saved).map_err(|error| error.to_string()));
            }
            CollectorEvent::MoveFile(next, reply) => {
                let counted = self.drain_cut();
                let saved = self.stats.move_file_at(counted, next, &mut self.warnings);
                self.last_save = Instant::now();
                self.dirty = saved.is_err();
                let _ = reply.send(());
            }
            CollectorEvent::Clear(reply) => {
                self.drain();
                let _ = reply.send(self.clear());
            }
            CollectorEvent::Anonymize(prefixes) => {
                self.mask(prefixes);
                if let Some(disk) = self.stats.disk.lock_recover().as_ref() {
                    disk.mask(prefixes);
                }
                self.dirty = true;
                // Whole addresses must not stay on disk until the next period.
                let _ = self.save();
            }
        }
        ControlFlow::Continue(())
    }

    fn drain(&mut self) -> bool {
        self.drain_counting(None)
    }

    /// The totals of exactly the queries the top lists now hold.
    fn drain_cut(&mut self) -> Totals {
        let mut counted = Totals::default();
        self.drain_counting(Some(&mut counted));
        counted
    }

    fn drain_counting(&mut self, mut cut: Option<&mut Totals>) -> bool {
        let (mut seen, mut logged) = (false, false);
        for shard in self.stats.metrics.shards() {
            let Some(log_count) = shard.take(&mut self.spare, cut.as_deref_mut()) else {
                continue;
            };
            seen = true;
            let masked = self.stats.anonymize.load();
            if let Some(prefixes) = masked {
                mask_records(&mut self.spare.0, prefixes);
                mask_records(&mut self.spare.1, prefixes);
            }
            logged |= !self.spare.0.is_empty();
            self.take_log(&self.spare.0, log_count, masked);
            if !self.spare.1.is_empty() {
                let mut top = self.stats.top.lock_recover();
                for record in records(&self.spare.1) {
                    count_record(&record, masked, &mut top);
                }
            }
            self.spare.0.clear();
            self.spare.1.clear();
        }
        if logged {
            self.stats.arrived.advance();
        }
        self.dirty |= seen;
        seen
    }

    fn take_log(&self, bytes: &[u8], count: usize, masked: Option<AnonymizePrefixes>) {
        if bytes.is_empty() {
            return;
        }
        let log_cap = self.log_cap.load(Ordering::Acquire).max(1);
        let mut recent = self.stats.recent.lock_recover();
        // A store about to open needs them all.
        let keep_from = if recent.holding() {
            0
        } else {
            count.saturating_sub(log_cap)
        };
        let mut top = self.stats.top.lock_recover();
        let first_id = recent.next_id();
        let (mut taken, mut end, mut keep_at) = (0, 0, 0);
        for record in records(bytes) {
            if taken == keep_from {
                keep_at = end;
            }
            if record.flags() & flag::STAT != 0 {
                count_record(&record, masked, &mut top);
            }
            end += record.bytes().len();
            taken += 1;
        }
        if let Some(disk) = self.stats.disk.lock_recover().as_ref() {
            disk.push(first_id, &bytes[..end], taken, masked);
        }
        recent.skip_dropped(first_id.saturating_add(keep_from.min(taken) as u64));
        if taken > keep_from {
            recent.push(
                first_id.saturating_add(keep_from as u64),
                &bytes[keep_at..end],
                taken - keep_from,
            );
        }
        let retention_ms = self.stats.retention_ms.load(Ordering::Acquire);
        recent.trim(log_cap, retention_cutoff_us(retention_ms));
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
    fn export(&self, totals: Totals, unread: Option<&UnreadStats>, max_bytes: usize) -> Vec<u8> {
        let stats = &self.stats;
        let disk = stats.disk.lock_recover().clone();
        if let Some(disk) = &disk {
            disk.seal();
        }
        stats.metrics.sample_now();
        let stats_line = crate::persist::stats_json(totals, &stats.top.lock_recover(), None);
        stats.metrics.with_history(|seconds, minutes| {
            let recent = stats.recent.lock_recover();
            crate::persist::encode_carried(
                &stats_line,
                unread,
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
        recent.trim(
            self.log_cap.load(Ordering::Acquire).max(1),
            retention_cutoff_us(stats.retention_ms.load(Ordering::Acquire)),
        );
    }

    fn mask(&self, prefixes: AnonymizePrefixes) {
        self.stats.recent.lock_recover().mask(prefixes);
        self.stats.top.lock_recover().mask_clients(prefixes);
    }

    fn save_if_due(&mut self) {
        if self.save_due() == Some(Duration::ZERO) {
            let _ = self.save();
        }
    }

    fn save_due(&self) -> Option<Duration> {
        if !self.dirty {
            return None;
        }
        let period = self.stats.save_period()?;
        Some(period.saturating_sub(self.last_save.elapsed()))
    }

    fn save(&mut self) -> std::io::Result<()> {
        let counted = self.drain_cut();
        self.save_at(counted)
    }

    fn save_at(&mut self, counted: Totals) -> std::io::Result<()> {
        let saved = self.stats.save_named(counted, &mut self.warnings);
        self.last_save = Instant::now();
        self.dirty = saved.is_err();
        saved
    }
}

fn count_record(record: &RecordView<'_>, masked: Option<AnonymizePrefixes>, top: &mut TopCounters) {
    let mut lower = [0u8; 255];
    let client = ClientNet::of(record.client(), masked);
    let blocked = matches!(record.action(), Action::Blocked);
    top.count(&client, record.lower_name_wire(&mut lower), blocked);
}

#[cfg(test)]
#[path = "../../tests/unit/recording/collector.rs"]
mod tests;
