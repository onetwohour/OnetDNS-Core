//! The refresh task: when each zone is checked, which transfers run, and how their results are
//! installed.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_authority::{Zone, ZoneStore};
use onetdns_config::Config;
use onetdns_core::{unix_now, MutexExt, SnapshotCell};
use onetdns_dnssec::tsig::TsigKey;

use super::admission::{
    PreparedSecondaryXfr, SecondaryXfrAdmission, XfrBufferReservation,
    SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT,
};
use super::axfr::axfr_fetch_prepared;
use super::cache::{mark_secondary_refresh, secondary_last_refresh};
use super::ixfr::{ixfr_fetch_prepared, IxfrFetchResult};
use super::probe::{SecondarySoaProbeResult, SecondarySoaProber};
use super::xfr::{xfr_error_is_notimp, PreparedXfrIo};
use super::{SecondaryRefreshJob, XferEntry, XferRole};
use crate::atomic_file::atomic_write;
use crate::config::SecondaryRestart;
use crate::threads::JobGroup;
use crate::zones::notify::NotifySender;
use crate::zones::{
    catalog_members, remove_zones, serial_gt, swap_zone, zonemd_ok, ZoneJournals, ZoneState,
    ZonemdPolicy,
};
use crate::{native, zones::tsig};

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
        serial: u32,
        /// Sorted, without duplicates.
        members: Vec<String>,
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
        return Ok(SecondaryXferOutcome::Catalog {
            serial: remote_serial,
            members: catalog_members(&records, &entry.origin),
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

/// Where a zone's refresh stands.
#[derive(Clone, Copy)]
enum Stage {
    /// Checked next at this time; listed in `Schedule::due`.
    Idle(u64),
    /// A transfer waits for a connection under this key in `Schedule::waiting`.
    Waiting(WaitKey),
    /// The job is with the prober, the admission, or a parser.
    Out,
}

/// NOTIFY'd transfers and zones not held yet go before the rest; within a lane, by arrival.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Lane {
    Priority,
    Background,
}

type WaitKey = (Lane, u64);

struct Tracked {
    entry: Arc<XferEntry>,
    /// Orders zones due at the same second by when they were added.
    arrival: u64,
    stage: Stage,
    last_ok: u64,
    /// NOTIFY arrived: the next job goes first, and the zone is checked again as soon as the job
    /// out returns.
    urgent: bool,
    /// Catalogs: the serial of the member list applied.
    catalog_serial: Option<u32>,
}

impl Tracked {
    /// A member that left and came back is a new entry, so a job made before it left does not
    /// count.
    fn owns(&self, job: &SecondaryRefreshJob) -> bool {
        Arc::ptr_eq(&self.entry, &job.entry)
    }
}

/// Every zone's stage. Idle zones are kept in check order and waiting transfers in lane order, so a
/// tick touches only the zones that are due, not every zone a catalog lists.
#[derive(Default)]
struct Schedule {
    zones: HashMap<String, Tracked>,
    due: BTreeMap<(u64, u64), Arc<XferEntry>>,
    waiting: BTreeMap<WaitKey, (SecondaryRefreshJob, u32)>,
    arrivals: u64,
}

impl Schedule {
    fn add(&mut self, entry: Arc<XferEntry>, next_check: u64, last_ok: u64) {
        self.arrivals += 1;
        let arrival = self.arrivals;
        self.due.insert((next_check, arrival), entry.clone());
        self.zones.insert(
            entry.origin.clone(),
            Tracked {
                entry,
                arrival,
                stage: Stage::Idle(next_check),
                last_ok,
                urgent: false,
                catalog_serial: None,
            },
        );
    }

    fn len(&self) -> usize {
        self.zones.len()
    }

    fn current(&self, job: &SecondaryRefreshJob) -> Option<&Tracked> {
        self.zones
            .get(&job.entry.origin)
            .filter(|zone| zone.owns(job))
    }

    fn is_current(&self, job: &SecondaryRefreshJob) -> bool {
        self.current(job).is_some()
    }

    /// It went first from the start, or NOTIFY arrived since.
    fn goes_first(&self, job: &SecondaryRefreshJob) -> bool {
        job.priority || self.current(job).is_some_and(|zone| zone.urgent)
    }

    /// The next zone due by `now`, handed out as a new job.
    fn pop_due(&mut self, now: u64) -> Option<SecondaryRefreshJob> {
        let (&(at, _), _) = self.due.first_key_value()?;
        if at > now {
            return None;
        }
        let (_, entry) = self.due.pop_first()?;
        let zone = self.zones.get_mut(&entry.origin)?;
        zone.stage = Stage::Out;
        Some(SecondaryRefreshJob::new(
            entry,
            std::mem::take(&mut zone.urgent),
        ))
    }

    fn wait(&mut self, mut job: SecondaryRefreshJob, remote_serial: u32) {
        let Some(zone) = self
            .zones
            .get_mut(&job.entry.origin)
            .filter(|zone| zone.owns(&job))
        else {
            return;
        };
        job.priority |= zone.urgent;
        let lane = if job.priority {
            Lane::Priority
        } else {
            Lane::Background
        };
        self.arrivals += 1;
        let key = (lane, self.arrivals);
        zone.stage = Stage::Waiting(key);
        self.waiting.insert(key, (job, remote_serial));
    }

    /// The first waiting transfer; one in the background lane only if `background` allows.
    fn pop_waiting(&mut self, background: bool) -> Option<(SecondaryRefreshJob, u32)> {
        let (&(lane, _), _) = self.waiting.first_key_value()?;
        if lane == Lane::Background && !background {
            return None;
        }
        let (_, waiting) = self.waiting.pop_first()?;
        self.zones.get_mut(&waiting.0.entry.origin)?.stage = Stage::Out;
        Some(waiting)
    }

    /// NOTIFY: an idle zone is checked now and a waiting transfer moves to the priority lane. A zone
    /// with a job out is checked again once the job returns.
    fn kick(&mut self, origin: &str, now: u64) {
        let Some(zone) = self.zones.get_mut(origin) else {
            return;
        };
        zone.urgent = true;
        match zone.stage {
            Stage::Idle(at) => {
                if let Some(entry) = self.due.remove(&(at, zone.arrival)) {
                    self.due.insert((now, zone.arrival), entry);
                }
                zone.stage = Stage::Idle(now);
            }
            Stage::Waiting(key) if key.0 == Lane::Background => {
                if let Some((mut job, remote_serial)) = self.waiting.remove(&key) {
                    job.priority = true;
                    self.arrivals += 1;
                    let key = (Lane::Priority, self.arrivals);
                    zone.stage = Stage::Waiting(key);
                    self.waiting.insert(key, (job, remote_serial));
                }
            }
            Stage::Waiting(_) | Stage::Out => {}
        }
    }

    /// Idle again: checked after `delay`, or at once if NOTIFY arrived while the job was out.
    fn finish(&mut self, job: &SecondaryRefreshJob, now: u64, ok: bool, delay: u64) {
        let Some(zone) = self
            .zones
            .get_mut(&job.entry.origin)
            .filter(|zone| zone.owns(job))
        else {
            return;
        };
        let next_check = if zone.urgent {
            now
        } else {
            now.saturating_add(delay)
        };
        if ok {
            zone.last_ok = now;
        }
        zone.stage = Stage::Idle(next_check);
        self.due
            .insert((next_check, zone.arrival), zone.entry.clone());
    }

    /// Drops the members `catalog` no longer lists, with their place in `due` or `waiting`.
    fn remove_members(&mut self, catalog: &str, members: &[String]) -> Vec<Arc<XferEntry>> {
        let leaving: Vec<String> = self
            .zones
            .iter()
            .filter(|(origin, zone)| {
                matches!(&zone.entry.role, XferRole::Member(owner) if owner == catalog)
                    && members.binary_search(*origin).is_err()
            })
            .map(|(origin, _)| origin.clone())
            .collect();
        leaving
            .into_iter()
            .filter_map(|origin| {
                let zone = self.zones.remove(&origin)?;
                match zone.stage {
                    Stage::Idle(at) => {
                        self.due.remove(&(at, zone.arrival));
                    }
                    Stage::Waiting(key) => {
                        self.waiting.remove(&key);
                    }
                    Stage::Out => {}
                }
                Some(zone.entry)
            })
            .collect()
    }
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
        let prober = SecondarySoaProber::new(&entries)?;
        let now = unix_now();
        let mut schedule = Schedule::default();
        for entry in entries {
            let last_ok = entry
                .file
                .as_deref()
                .and_then(secondary_last_refresh)
                .unwrap_or(now);
            schedule.add(Arc::new(entry), now, last_ok);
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
        while !shutdown.load(Ordering::Relaxed) {
            let mut done = Vec::new();
            self.collect_probes(&mut done);
            self.collect_admissions(&mut done);
            self.reap_parsers(&mut done);
            self.start_due_probes(&mut done);
            for (job, result) in done {
                self.complete(job, result);
            }
            self.admit_waiting();
            self.start_parsers();
            self.wait_for_kicks(kick);
        }
        for transfer in self.active {
            let _ = transfer.handle.join();
        }
    }

    /// Brings the job up to the zone held now: its serial, and its SOA timers once there is one.
    /// Returns that zone; a catalog is not held as a zone.
    fn sync<'s>(&self, job: &mut SecondaryRefreshJob, store: &'s ZoneStore) -> Option<&'s Zone> {
        if job.entry.is_catalog() {
            job.current_serial = self
                .schedule
                .current(job)
                .and_then(|catalog| catalog.catalog_serial);
            return None;
        }
        let held = store.zone_exact(&job.entry.name);
        job.current_serial = held.map(|zone| zone.soa().serial);
        job.had_zone = held.is_some();
        if let Some(zone) = held {
            let soa = zone.soa();
            job.refresh = soa.refresh as u64;
            job.retry = soa.retry as u64;
            job.expire = soa.expire as u64;
        }
        held
    }

    /// A newer serial queues a transfer; any other answer is done.
    fn collect_probes(&mut self, done: &mut Vec<Done>) {
        for SecondarySoaProbeResult { job, result } in self.prober.poll(&self.tsig_keys) {
            match result {
                Ok(remote_serial) if secondary_needs_transfer(&job, remote_serial) => {
                    self.schedule.wait(job, remote_serial)
                }
                Ok(_) => done.push((job, Ok(SecondaryXferOutcome::UpToDate))),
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

    fn start_due_probes(&mut self, done: &mut Vec<Done>) {
        let now = unix_now();
        let store = self.store.load();
        while let Some(mut job) = self.schedule.pop_due(now) {
            self.sync(&mut job, &store);
            job.priority |= job.current_serial.is_none();
            if let Err(error) = self.prober.start(job, &self.tsig_keys, self.timeout) {
                let (job, error) = *error;
                done.push((job, Err(error)));
            }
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
                    onetdns_core::warn!(event = "authority.secondary_worker_spawn_failed", origin = %entry.origin, %error, "Could not start the secondary zone transfer task");
                    break;
                }
            }
        }
    }

    /// Sleeps until NOTIFY or the next tick: 20 ms while anything is in flight, otherwise 1 s.
    fn wait_for_kicks(&mut self, kick: &native::NotifyKick) {
        let idle = self.active.is_empty()
            && self.admission.len() == 0
            && self.prepared.is_empty()
            && self.schedule.waiting.is_empty()
            && self.prober.len() == 0;
        let wait = if idle {
            Duration::from_secs(1)
        } else {
            Duration::from_millis(20)
        };
        let kicked = kick.wait_take(wait);
        let now = unix_now();
        for origin in kicked {
            self.schedule.kick(&origin, now);
        }
    }

    /// Installs the result and schedules the next check. ZONEMD is checked as for zones read from
    /// files; otherwise a transferred secondary would be served tampered even with `zonemd_check`
    /// on.
    fn complete(
        &mut self,
        mut job: SecondaryRefreshJob,
        result: Result<SecondaryXferOutcome, String>,
    ) {
        let Some(last_ok) = self.schedule.current(&job).map(|zone| zone.last_ok) else {
            return;
        };
        if let Ok(SecondaryXferOutcome::NeedsFullTransfer { remote_serial }) = &result {
            if !job.force_axfr {
                onetdns_core::info!(event = "authority.secondary_ixfr_notimp", origin = %job.entry.origin, primary = %job.entry.primary, "Primary does not support IXFR; falling back to AXFR");
                job.force_axfr = true;
                self.schedule.wait(job, *remote_serial);
                return;
            }
        }
        let now = unix_now();
        let mut refresh = job.refresh;
        let ok = match result {
            Ok(SecondaryXferOutcome::UpToDate) => true,
            Ok(SecondaryXferOutcome::Zone(zone, _)) if !zonemd_ok(&zone, self.zonemd) => {
                onetdns_core::warn!(event = "authority.secondary_zonemd_rejected", origin = %job.entry.origin, serial = zone.soa().serial, "Transferred secondary zone failed ZONEMD verification and was not applied; retrying next refresh");
                false
            }
            Ok(SecondaryXferOutcome::Zone(zone, kind)) => {
                refresh = zone.soa().refresh as u64;
                self.install(&job, *zone, kind)
            }
            Ok(SecondaryXferOutcome::Catalog { serial, members }) => {
                self.apply_catalog(&job, serial, members, now);
                true
            }
            Ok(SecondaryXferOutcome::NeedsFullTransfer { .. }) => {
                onetdns_core::warn!(event = "authority.secondary_axfr_refused", origin = %job.entry.origin, primary = %job.entry.primary, "AXFR retry was also refused with NOTIMP; retrying next refresh");
                false
            }
            Err(error) => {
                let event = if job.entry.is_catalog() {
                    "authority.catalog_axfr_failed"
                } else {
                    "authority.secondary_transfer_failed"
                };
                onetdns_core::warn!(event = event, origin = %job.entry.origin, %error, "Secondary zone transfer failed; retrying next refresh");
                false
            }
        };

        if ok {
            if let Some(path) = &job.entry.file {
                if let Err(error) = mark_secondary_refresh(path, now) {
                    onetdns_core::warn!(event = "authority.secondary_state_save_failed", origin = %job.entry.origin, path = %path.display(), %error, "Could not save secondary zone refresh state");
                }
            }
        } else if job.had_zone && now.saturating_sub(last_ok) > job.expire {
            remove_zones(
                &self.store,
                &mut self.journal.lock_recover(),
                std::slice::from_ref(&job.entry.name),
            );
            onetdns_core::warn!(event = "authority.secondary_expired", origin = %job.entry.origin, "Secondary zone expired; no longer answering for it");
        }
        let delay = if ok {
            refresh.clamp(15, 86_400)
        } else {
            job.retry.clamp(15, 3_600)
        };
        self.schedule.finish(&job, now, ok, delay);
    }

    /// Saves the zone to its cache file, if it has one, then serves it. False when it could not be
    /// saved; the old data stays.
    fn install(&self, job: &SecondaryRefreshJob, zone: Zone, kind: SecondaryXferKind) -> bool {
        let entry = &job.entry;
        let serial = zone.soa().serial;
        if let Some(path) = &entry.file {
            if let Err(error) = atomic_write(path, zone.to_master_file().as_bytes()) {
                onetdns_core::warn!(event = "authority.secondary_cache_save_failed", origin = %entry.origin, path = %path.display(), %error, "Could not save the secondary zone cache; not applying the new data");
                return false;
            }
        }
        match kind {
            SecondaryXferKind::Axfr => {
                onetdns_core::info!(event = "authority.secondary_axfr_done", origin = %entry.origin, serial, primary = %entry.primary, "Applied full transfer of secondary zone")
            }
            SecondaryXferKind::Ixfr => {
                onetdns_core::info!(event = "authority.secondary_ixfr_applied", origin = %entry.origin, serial, "Applied incremental update of secondary zone")
            }
            SecondaryXferKind::IxfrFull => {
                onetdns_core::info!(event = "authority.secondary_ixfr_fallback_axfr", origin = %entry.origin, serial, "IXFR response was a full transfer; handled it as AXFR")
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
        serial: u32,
        members: Vec<String>,
        now: u64,
    ) {
        let owner = &catalog.entry.origin;
        let gone = self.schedule.remove_members(owner, &members);
        if !gone.is_empty() {
            let names: Vec<onetdns_proto::Name> =
                gone.iter().map(|entry| entry.name.clone()).collect();
            remove_zones(&self.store, &mut self.journal.lock_recover(), &names);
            let schedule = &self.schedule;
            self.prober.retain(|job| schedule.is_current(job));
            self.admission.retain(|job| schedule.is_current(job));
            self.prepared
                .retain(|transfer| schedule.is_current(&transfer.job));
            for entry in &gone {
                onetdns_core::info!(event = "authority.catalog_zone_removed", catalog = %owner, member = %entry.origin, "Removed a DNS zone that left the catalog");
            }
        }

        let zones = self.store.load();
        let mut clashes = Vec::new();
        let mut unreadable = Vec::new();
        for member in members {
            match self
                .schedule
                .zones
                .get(&member)
                .map(|zone| &zone.entry.role)
            {
                Some(XferRole::Member(other)) if other == owner => {}
                Some(_) => clashes.push(member),
                None => match onetdns_proto::Name::from_str(&member) {
                    Err(_) => unreadable.push(member),
                    Ok(name) if zones.zone_exact(&name).is_some() => clashes.push(member),
                    Ok(name) => {
                        onetdns_core::info!(event = "authority.catalog_zone_added", catalog = %owner, member = %member, "Found a new DNS zone in the catalog");
                        let entry = XferEntry {
                            name,
                            origin: member,
                            file: None,
                            primary: catalog.entry.primary,
                            port: catalog.entry.port,
                            tsig_key: catalog.entry.tsig_key.clone(),
                            role: XferRole::Member(owner.clone()),
                        };
                        self.schedule.add(Arc::new(entry), now, now);
                    }
                },
            }
        }
        if let Some(first) = clashes.first() {
            onetdns_core::warn!(event = "authority.catalog_member_clash", catalog = %owner, member = %first, count = clashes.len(), "Ignored catalog members named like zones configured elsewhere");
        }
        if let Some(first) = unreadable.first() {
            onetdns_core::warn!(event = "authority.catalog_member_unreadable", catalog = %owner, member = %first, count = unreadable.len(), "Ignored catalog members whose names could not be read");
        }
        if let Some(tracked) = self.schedule.zones.get_mut(owner) {
            tracked.catalog_serial = Some(serial);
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
        Duration::from_secs(10),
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
