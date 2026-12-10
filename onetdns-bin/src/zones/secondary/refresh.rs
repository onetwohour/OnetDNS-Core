//! The refresh task: which checks and transfers run, and how their results are installed.

mod schedule;

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_authority::{Zone, ZoneStore};
use onetdns_config::Config;
use onetdns_core::{unix_now, uptime, MutexExt, SnapshotCell};
use onetdns_dnssec::tsig::TsigKey;
use onetdns_proto::{Name, RData, Soa};

use super::admission::{
    PreparedSecondaryXfr, SecondaryXfrAdmission, XfrBufferReservation,
    SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT,
};
use super::axfr::axfr_fetch_prepared;
use super::cache::{mark_secondary_refresh, secondary_last_refresh};
use super::ixfr::{ixfr_fetch_prepared, IxfrFetchResult};
use super::probe::{SecondarySoaProbeResult, SecondarySoaProber};
use super::xfr::{xfr_error_is_notimp, PreparedXfrIo};
use super::{
    refresh_delay, retry_delay, served_for, SecondaryRefreshJob, XferEntry, XferRole, SOA_TIMEOUT,
};
use crate::atomic_file::atomic_write;
use crate::config::SecondaryRestart;
use crate::threads::JobGroup;
use crate::zones::notify::NotifySender;
use crate::zones::{
    catalog_members, remove_zones, serial_gt, swap_zone, zonemd_ok, ZoneJournals, ZoneState,
    ZonemdPolicy,
};
use crate::{native, zones::tsig};
use schedule::{Checked, Schedule};

/// Transfers parsed at once.
const SECONDARY_REFRESH_MAX_IN_FLIGHT: usize = 4;

const SECONDARY_XFER_STACK_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy)]
enum SecondaryXferKind {
    Axfr,
    Ixfr,
    IxfrFull,
}

enum SecondaryXferOutcome {
    UpToDate,
    Zone(Box<Zone>, SecondaryXferKind),
    Catalog {
        /// As transferred; its serial and timers go with the member list.
        soa: Box<Soa>,
        /// Lowercase, sorted, without duplicates.
        members: Vec<Name>,
    },

    /// Changes alone cannot get there.
    NeedsFullTransfer {
        remote_serial: u32,
    },
}

struct ActiveSecondaryXfer {
    job: SecondaryRefreshJob,
    handle: std::thread::JoinHandle<Result<SecondaryXferOutcome, String>>,
}

/// A job back from the prober, the admission, or a parser, with what it found.
type Done = (SecondaryRefreshJob, Result<SecondaryXferOutcome, String>);

fn secondary_refresh_parallelism(entries: usize) -> usize {
    entries.clamp(1, SECONDARY_REFRESH_MAX_IN_FLIGHT)
}

/// How long the zone held for `entry` is served after a good check. A catalog is not held as a
/// zone.
fn held_expire(store: &ZoneStore, entry: &XferEntry) -> Option<u64> {
    if entry.is_catalog() {
        return None;
    }
    store
        .zone_exact(&entry.name)
        .map(|zone| served_for(zone.soa()))
}

fn run_prepared_secondary_transfer(
    entry: &XferEntry,
    current: Option<&Zone>,
    remote_serial: u32,
    tsig_keys: &[TsigKey],
    prepared: PreparedXfrIo,
    _reservation: XfrBufferReservation,
) -> Result<SecondaryXferOutcome, String> {
    let key = tsig::find(tsig_keys, entry.tsig_key.as_deref());
    if entry.tsig_key.is_some() && key.is_none() {
        return Err("Could not find the TSIG key for the secondary zone".to_string());
    }
    if entry.is_catalog() {
        let records = axfr_fetch_prepared(&entry.name, key, prepared)?;
        let Some(RData::Soa(soa)) = records.first().map(|record| &record.rdata) else {
            return Err("The catalog transfer does not start with its SOA".to_string());
        };
        return Ok(SecondaryXferOutcome::Catalog {
            soa: soa.clone(),
            members: catalog_members(&records, &entry.name)?,
        });
    }

    if let Some(current) = current {
        return match ixfr_fetch_prepared(current, key, prepared) {
            Ok(IxfrFetchResult::Unchanged) => Ok(SecondaryXferOutcome::UpToDate),
            Ok(IxfrFetchResult::Incremental(zone)) => Ok(SecondaryXferOutcome::Zone(
                Box::new(zone),
                SecondaryXferKind::Ixfr,
            )),
            Ok(IxfrFetchResult::Full(zone)) => Ok(SecondaryXferOutcome::Zone(
                Box::new(zone),
                SecondaryXferKind::IxfrFull,
            )),
            Err(error) if xfr_error_is_notimp(&error) => {
                Ok(SecondaryXferOutcome::NeedsFullTransfer { remote_serial })
            }
            Err(error) => Err(error),
        };
    }

    let records = axfr_fetch_prepared(&entry.name, key, prepared)?;
    let zone =
        Zone::from_records(records).map_err(|error| format!("Invalid AXFR zone data: {error}"))?;
    Ok(SecondaryXferOutcome::Zone(
        Box::new(zone),
        SecondaryXferKind::Axfr,
    ))
}

fn secondary_needs_transfer(job: &SecondaryRefreshJob, remote_serial: u32) -> bool {
    job.current_serial
        .is_none_or(|serial| serial_gt(remote_serial, serial))
}

/// Asks the serial first and transfers only when it is newer. Connect through the closing SOA runs
/// without threads, so a slow or stalled peer cannot hold a worker.
struct Refresh {
    store: Arc<SnapshotCell<ZoneStore>>,
    journal: ZoneJournals,
    notify: NotifySender,
    zonemd: ZonemdPolicy,
    tsig_keys: Arc<Vec<TsigKey>>,
    timeout: Duration,
    schedule: Schedule,
    prober: SecondarySoaProber,
    admission: SecondaryXfrAdmission,
    /// Received through the closing SOA, waiting for a parser.
    prepared: VecDeque<PreparedSecondaryXfr>,
    active: Vec<ActiveSecondaryXfer>,
}

impl Refresh {
    fn new(
        entries: Vec<XferEntry>,
        zonemd: ZonemdPolicy,
        tsig_keys: Vec<TsigKey>,
        store: Arc<SnapshotCell<ZoneStore>>,
        journal: ZoneJournals,
        notify: NotifySender,
        timeout: Duration,
    ) -> std::io::Result<Refresh> {
        let prober = SecondarySoaProber::new(&entries, timeout)?;
        let now = uptime().as_secs();
        let wall = unix_now();
        let held = store.load();
        let mut schedule = Schedule::default();
        for entry in entries {
            // A zone restored from its file is as old as its state file says; only the wall clock
            // outlives a restart.
            let age = entry
                .file
                .as_deref()
                .and_then(secondary_last_refresh)
                .map_or(0, |at| wall.saturating_sub(at));
            let expires = held_expire(&held, &entry)
                .map(|expire| now.saturating_add(expire.saturating_sub(age)));
            schedule.add(Arc::new(entry), now, expires);
        }
        Ok(Refresh {
            store,
            journal,
            notify,
            zonemd,
            tsig_keys: Arc::new(tsig_keys),
            timeout,
            schedule,
            prober,
            admission: SecondaryXfrAdmission::default(),
            prepared: VecDeque::new(),
            active: Vec::new(),
        })
    }

    fn run(mut self, kick: &native::NotifyKick, shutdown: &AtomicBool) {
        onetdns_core::info!(
            event = "authority.secondary_refresh_started",
            zones = self.schedule.len(),
            parser_max_in_flight = secondary_refresh_parallelism(self.schedule.len()),
            admission_max_in_flight = SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT,
            "Started secondary zone refresh with bounded parallelism"
        );
        let mut kicked = HashSet::new();
        while !shutdown.load(Ordering::Relaxed) {
            // One time for the round: the kicks from the last wait, expiry, and due checks.
            let now = uptime().as_secs();
            for origin in kicked {
                self.schedule.kick(&origin, now);
            }
            let mut done = Vec::new();
            self.expire(now);
            self.start_due_probes(now);
            self.collect_probes(&mut done);
            self.collect_admissions(&mut done);
            self.reap_parsers(&mut done);
            for (job, result) in done {
                self.complete(job, result);
            }
            self.admit_waiting();
            self.start_parsers();
            kicked = self.wait_for_kicks(kick);
        }
        for transfer in self.active {
            let _ = transfer.handle.join();
        }
    }

    /// Brings the job up to the SOA held now, the zone's or the one of the member list a catalog
    /// applied: its serial, and its timers once there is one. A job with nothing held goes first.
    /// Returns the zone held; a catalog is not held as a zone.
    fn sync<'s>(&self, job: &mut SecondaryRefreshJob, store: &'s ZoneStore) -> Option<&'s Zone> {
        let (held, soa) = if job.entry.is_catalog() {
            let applied = self.schedule.current(job);
            (
                None,
                applied.and_then(|catalog| catalog.catalog_soa.as_deref()),
            )
        } else {
            let held = store.zone_exact(&job.entry.name);
            (held, held.map(Zone::soa))
        };
        job.current_serial = soa.map(|soa| soa.serial);
        if let Some(soa) = soa {
            job.refresh = u64::from(soa.refresh);
            job.retry = u64::from(soa.retry);
        }
        job.priority |= job.current_serial.is_none();
        held
    }

    /// Stops answering for held zones past their expiry, whether or not their checks could finish.
    fn expire(&mut self, now: u64) {
        let mut expired = Vec::new();
        while let Some(entry) = self.schedule.pop_expired(now) {
            expired.push(entry.name.clone());
        }
        let Some(first) = expired.first() else {
            return;
        };
        remove_zones(&self.store, &mut self.journal.lock_recover(), &expired);
        onetdns_core::warn!(event = "authority.secondary_expired", origin = %first.to_ascii_lower(), count = expired.len(), "Secondary zones expired without a successful refresh; no longer answering for them");
    }

    /// A newer serial queues a transfer; any other answer is done. The serial held is read again,
    /// as the zone may have expired while the query was out.
    fn collect_probes(&mut self, done: &mut Vec<Done>) {
        let store = self.store.load();
        let answers = self
            .prober
            .poll(&self.tsig_keys, |primary| self.schedule.zones_at(primary));
        for SecondarySoaProbeResult { mut job, result } in answers {
            match result {
                Ok(remote_serial) => {
                    self.sync(&mut job, &store);
                    if secondary_needs_transfer(&job, remote_serial) {
                        self.schedule.wait(job, remote_serial);
                    } else {
                        done.push((job, Ok(SecondaryXferOutcome::UpToDate)));
                    }
                }
                Err(error) => done.push((job, Err(error))),
            }
        }
    }

    fn collect_admissions(&mut self, done: &mut Vec<Done>) {
        let (received, failed) = self.admission.poll();
        self.prepared.extend(received);
        done.extend(failed.into_iter().map(|(job, error)| (job, Err(error))));
    }

    fn reap_parsers(&mut self, done: &mut Vec<Done>) {
        let mut index = self.active.len();
        while index > 0 {
            index -= 1;
            if !self.active[index].handle.is_finished() {
                continue;
            }
            let finished = self.active.swap_remove(index);
            let result = finished
                .handle
                .join()
                .map_err(|_| "The secondary zone transfer task panicked".to_string())
                .and_then(|result| result);
            done.push((finished.job, result));
        }
    }

    /// Hands every due zone to the prober, which asks it once its primary has room.
    fn start_due_probes(&mut self, now: u64) {
        let store = self.store.load();
        while let Some(mut job) = self.schedule.pop_due(now) {
            self.sync(&mut job, &store);
            self.prober.start(job);
        }
    }

    /// Starts connections for waiting transfers. The last one is kept for the priority lane, so
    /// stalled background transfers cannot hold back a NOTIFY'd zone or one not held yet.
    fn admit_waiting(&mut self) {
        loop {
            let load = self.admission.len() + self.prepared.len();
            if load >= SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT {
                break;
            }
            let background = load < SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT - 1;
            let Some((mut job, remote_serial)) = self.schedule.pop_waiting(background) else {
                break;
            };
            let current = self.sync(&mut job, &self.store.load()).cloned();
            if !secondary_needs_transfer(&job, remote_serial) {
                self.complete(job, Ok(SecondaryXferOutcome::UpToDate));
                continue;
            }
            if let Err(error) =
                self.admission
                    .start(job, remote_serial, current, &self.tsig_keys, self.timeout)
            {
                let (job, error) = *error;
                self.complete(job, Err(error));
            }
        }
    }

    /// Hands received transfers to parser threads, keeping the last one for the priority lane.
    fn start_parsers(&mut self) {
        let max_active = secondary_refresh_parallelism(self.schedule.len());
        let background_limit = if max_active > 1 { max_active - 1 } else { 1 };
        while self.active.len() < max_active {
            let first = self
                .prepared
                .iter()
                .position(|transfer| self.schedule.goes_first(&transfer.job));
            let background = (self.active.len() < background_limit).then_some(0);
            let Some(transfer) = first
                .or(background)
                .and_then(|index| self.prepared.remove(index))
            else {
                break;
            };
            let mut job = transfer.job;
            let received_on = job.current_serial;
            self.sync(&mut job, &self.store.load());
            if job.current_serial != received_on {
                if secondary_needs_transfer(&job, transfer.remote_serial) {
                    self.schedule.wait(job, transfer.remote_serial);
                } else {
                    self.complete(job, Ok(SecondaryXferOutcome::UpToDate));
                }
                continue;
            }
            let task_entry = job.entry.clone();
            let task_keys = self.tsig_keys.clone();
            let handle = std::thread::Builder::new()
                .name("secondary-xfer".into())
                .stack_size(SECONDARY_XFER_STACK_BYTES)
                .spawn(move || {
                    run_prepared_secondary_transfer(
                        &task_entry,
                        transfer.current.as_ref(),
                        transfer.remote_serial,
                        &task_keys,
                        transfer.io,
                        transfer.reservation,
                    )
                });
            match handle {
                Ok(handle) => self.active.push(ActiveSecondaryXfer { job, handle }),
                Err(error) => {
                    let entry = job.entry.clone();
                    self.complete(
                        job,
                        Err(format!(
                            "Could not start the secondary DNS zone transfer task: {error}"
                        )),
                    );
                    onetdns_core::warn!(event = "authority.secondary_worker_spawn_failed", origin = %entry.name.to_ascii_lower(), %error, "Could not start the secondary zone transfer task");
                    break;
                }
            }
        }
    }

    /// Sleeps until NOTIFY or the next tick: 20 ms while anything is in flight, otherwise 1 s.
    /// Returns the zones NOTIFY kicked.
    fn wait_for_kicks(&self, kick: &native::NotifyKick) -> HashSet<Name> {
        let idle = self.active.is_empty()
            && self.admission.len() == 0
            && self.prepared.is_empty()
            && self.schedule.waiting() == 0
            && self.prober.len() == 0;
        let wait = if idle {
            Duration::from_secs(1)
        } else {
            Duration::from_millis(20)
        };
        kick.wait_take(wait)
    }

    /// Installs the result and schedules the next check. ZONEMD is checked as for zones read from
    /// files; otherwise a transferred secondary would be served tampered even with `zonemd_check`
    /// on.
    fn complete(
        &mut self,
        mut job: SecondaryRefreshJob,
        result: Result<SecondaryXferOutcome, String>,
    ) {
        if !self.schedule.is_current(&job) {
            return;
        }
        if let Ok(SecondaryXferOutcome::NeedsFullTransfer { remote_serial }) = &result {
            if !job.force_axfr {
                onetdns_core::info!(event = "authority.secondary_ixfr_notimp", origin = %job.entry.name.to_ascii_lower(), primary = %job.entry.primary, "Primary does not support IXFR; falling back to AXFR");
                job.force_axfr = true;
                self.schedule.wait(job, *remote_serial);
                return;
            }
        }
        let now = uptime().as_secs();
        let mut refresh = job.refresh;
        let checked = match result {
            Ok(SecondaryXferOutcome::UpToDate) => Checked::Unchanged,
            Ok(SecondaryXferOutcome::Zone(zone, _)) if !zonemd_ok(&zone, self.zonemd) => {
                onetdns_core::warn!(event = "authority.secondary_zonemd_rejected", origin = %job.entry.name.to_ascii_lower(), serial = zone.soa().serial, "Transferred secondary zone failed ZONEMD verification and was not applied; retrying next refresh");
                Checked::Failed
            }
            Ok(SecondaryXferOutcome::Zone(zone, kind)) => {
                refresh = u64::from(zone.soa().refresh);
                if self.install(&job, *zone, kind) {
                    Checked::Updated
                } else {
                    Checked::Failed
                }
            }
            Ok(SecondaryXferOutcome::Catalog { soa, members }) => {
                refresh = u64::from(soa.refresh);
                self.apply_catalog(&job, soa, members, now);
                Checked::Updated
            }
            Ok(SecondaryXferOutcome::NeedsFullTransfer { .. }) => {
                onetdns_core::warn!(event = "authority.secondary_axfr_refused", origin = %job.entry.name.to_ascii_lower(), primary = %job.entry.primary, "AXFR retry was also refused with NOTIMP; retrying next refresh");
                Checked::Failed
            }
            Err(error) => {
                let event = if job.entry.is_catalog() {
                    "authority.catalog_axfr_failed"
                } else {
                    "authority.secondary_transfer_failed"
                };
                onetdns_core::warn!(event = event, origin = %job.entry.name.to_ascii_lower(), primary = %job.entry.primary, %error, "Secondary zone transfer failed; retrying next refresh");
                Checked::Failed
            }
        };

        if checked != Checked::Failed {
            if let Some(path) = &job.entry.file {
                if let Err(error) = mark_secondary_refresh(path, unix_now()) {
                    onetdns_core::warn!(event = "authority.secondary_state_save_failed", origin = %job.entry.name.to_ascii_lower(), path = %path.display(), %error, "Could not save secondary zone refresh state");
                }
            }
        }
        let delay = if checked == Checked::Failed {
            retry_delay(job.retry)
        } else {
            refresh_delay(refresh)
        };
        let expire = held_expire(&self.store.load(), &job.entry);
        self.schedule.finish(&job, now, checked, delay, expire);
    }

    /// Saves the zone to its cache file, if it has one, then serves it. False when it could not be
    /// saved; the old data stays.
    fn install(&self, job: &SecondaryRefreshJob, zone: Zone, kind: SecondaryXferKind) -> bool {
        let entry = &job.entry;
        let serial = zone.soa().serial;
        if let Some(path) = &entry.file {
            if let Err(error) = atomic_write(path, zone.to_master_file().as_bytes()) {
                onetdns_core::warn!(event = "authority.secondary_cache_save_failed", origin = %entry.name.to_ascii_lower(), path = %path.display(), %error, "Could not save the secondary zone cache; not applying the new data");
                return false;
            }
        }
        match kind {
            SecondaryXferKind::Axfr => {
                onetdns_core::info!(event = "authority.secondary_axfr_done", origin = %entry.name.to_ascii_lower(), serial, primary = %entry.primary, "Applied full transfer of secondary zone")
            }
            SecondaryXferKind::Ixfr => {
                onetdns_core::info!(event = "authority.secondary_ixfr_applied", origin = %entry.name.to_ascii_lower(), serial, "Applied incremental update of secondary zone")
            }
            SecondaryXferKind::IxfrFull => {
                onetdns_core::info!(event = "authority.secondary_ixfr_fallback_axfr", origin = %entry.name.to_ascii_lower(), serial, "IXFR response was a full transfer; handled it as AXFR")
            }
        }
        let origin = zone.origin().clone();
        {
            let mut journals = self.journal.lock_recover();
            journals.remove(&origin.canonical_key());
            swap_zone(&self.store, &mut journals, zone);
        }
        self.notify.enqueue(&origin, serial);
        true
    }

    /// RFC 9432: a member leaves with the catalog that configured it, and one named like a zone
    /// configured elsewhere is ignored. The store is rebuilt whenever this task restarts, so a zone
    /// there without an entry is not ours.
    fn apply_catalog(
        &mut self,
        catalog: &SecondaryRefreshJob,
        soa: Box<Soa>,
        members: Vec<Name>,
        now: u64,
    ) {
        let owner = &catalog.entry.name;
        let gone = self.schedule.remove_members(owner, &members);
        if !gone.is_empty() {
            let names: Vec<Name> = gone.iter().map(|entry| entry.name.clone()).collect();
            remove_zones(&self.store, &mut self.journal.lock_recover(), &names);
            let schedule = &self.schedule;
            self.prober.retain(|job| schedule.is_current(job));
            self.admission.retain(|job| schedule.is_current(job));
            self.prepared
                .retain(|transfer| schedule.is_current(&transfer.job));
            onetdns_core::info!(event = "authority.catalog_zone_removed", catalog = %owner.to_ascii_lower(), member = %names[0].to_ascii_lower(), count = names.len(), "Removed DNS zones that left the catalog");
        }

        // A catalog can add or drop hundreds of thousands of members at once, so each change logs
        // one line with the count and the first name.
        let zones = self.store.load();
        let mut clashes = Vec::new();
        let mut added: Option<(Name, usize)> = None;
        for member in members {
            match self
                .schedule
                .zones
                .get(&member)
                .map(|zone| &zone.entry.role)
            {
                Some(XferRole::Member(other)) if other == owner => {}
                Some(_) => clashes.push(member),
                None if zones.zone_exact(&member).is_some() => clashes.push(member),
                None => {
                    match &mut added {
                        Some((_, count)) => *count += 1,
                        None => added = Some((member.clone(), 1)),
                    }
                    let entry = XferEntry {
                        name: member,
                        file: None,
                        primary: catalog.entry.primary,
                        port: catalog.entry.port,
                        tsig_key: catalog.entry.tsig_key.clone(),
                        role: XferRole::Member(owner.clone()),
                    };
                    self.schedule.add(Arc::new(entry), now, None);
                }
            }
        }
        if let Some((first, count)) = added {
            onetdns_core::info!(event = "authority.catalog_zone_added", catalog = %owner.to_ascii_lower(), member = %first.to_ascii_lower(), count = count, "Found new DNS zones in the catalog");
        }
        if let Some(first) = clashes.first() {
            onetdns_core::warn!(event = "authority.catalog_member_clash", catalog = %owner.to_ascii_lower(), member = %first.to_ascii_lower(), count = clashes.len(), "Ignored catalog members named like zones configured elsewhere");
        }
        if let Some(tracked) = self.schedule.zones.get_mut(owner) {
            tracked.catalog_soa = Some(soa);
        }
    }
}

fn spawn_secondary_refresh(
    cfg: &Config,
    tsig_keys: Vec<TsigKey>,
    store: Arc<SnapshotCell<ZoneStore>>,
    journal: ZoneJournals,
    kick: Arc<native::NotifyKick>,
    notify: NotifySender,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    spawn_secondary_refresh_with_timeout(
        cfg,
        tsig_keys,
        store,
        journal,
        kick,
        notify,
        shutdown,
        SOA_TIMEOUT,
    )
}

/// Stops the previous task, waiting for a transfer in progress, and starts one on the new config;
/// with no secondaries or catalogs, only stops.
pub(crate) fn refresh_restart(
    jobs: Arc<JobGroup>,
    zones: &ZoneState,
    kick: Arc<native::NotifyKick>,
) -> SecondaryRestart {
    let store = zones.store.clone();
    let journal = zones.journal.clone();
    let sender = zones.notify.clone();
    Arc::new(move |next: &Config| -> Result<(), String> {
        let stop = jobs.restart();
        if next.secondary.is_empty() && next.catalog.is_empty() {
            return Ok(());
        }
        let keys = tsig::keys(next)?;
        let thread = spawn_secondary_refresh(
            next,
            keys,
            store.clone(),
            journal.clone(),
            kick.clone(),
            sender.clone(),
            stop,
        )
        .map_err(|error| format!("Could not start the secondary zone refresh task: {error}"))?;
        jobs.keep("secondary-refresh", thread);
        Ok(())
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_secondary_refresh_with_timeout(
    cfg: &Config,
    tsig_keys: Vec<TsigKey>,
    store: Arc<SnapshotCell<ZoneStore>>,
    journal: ZoneJournals,
    kick: Arc<native::NotifyKick>,
    notify: NotifySender,
    shutdown: Arc<AtomicBool>,
    timeout: Duration,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    let entries = cfg
        .secondary
        .iter()
        .filter_map(|secondary| XferEntry::from_cfg(secondary, XferRole::Zone))
        .chain(
            cfg.catalog
                .iter()
                .filter_map(|catalog| XferEntry::from_cfg(catalog, XferRole::Catalog)),
        )
        .collect();
    let refresh = Refresh::new(
        entries,
        ZonemdPolicy::of(cfg),
        tsig_keys,
        store,
        journal,
        notify,
        timeout,
    )?;
    std::thread::Builder::new()
        .name("secondary-refresh".into())
        .spawn(move || refresh.run(&kick, &shutdown))
}

#[cfg(test)]
mod tests;
