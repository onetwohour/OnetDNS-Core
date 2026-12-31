mod schedule;

use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_authority::{Zone, ZoneStore};
use onetdns_config::Config;
use onetdns_core::poll::{AsSocket, Interest, PollSet, Waker};
use onetdns_core::signal::{Signal, RESUME_LAG};
use onetdns_core::{unix_now, uptime, Clocks, MutexExt, SnapshotCell};
use onetdns_proto::{Name, RData, Soa};

use super::admission::{
    PreparedSecondaryXfr, SecondaryXfrAdmission, SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT,
};
use super::axfr::axfr_fetch_prepared;
use super::cache::{last_checked, mark_secondary_refresh, save_secondary_cache};
use super::ixfr::{ixfr_fetch_prepared, IxfrFetchResult};
use super::probe::{SecondarySoaProbeResult, SecondarySoaProber};
use super::xfr::{PreparedXfrIo, XfrError};
use super::{
    is_transferred, refresh_delay, retry_delay, served_for, SecondaryRefreshJob, XferEntry,
    XferRole, SOA_TIMEOUT,
};
use crate::native;
use crate::threads::ReadyThread;
use crate::zones::notify::NotifySender;
use crate::zones::tsig::TsigKeys;
use crate::zones::{
    catalog_members, remove_zones, serial_gt, swap_zone, zonemd_ok, SharedLedger, ZoneState,
    ZonemdPolicy,
};
use schedule::{Checked, Listed, Schedule};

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
        soa: Box<Soa>,
        members: Vec<Name>,
    },

    /// The primary does not send changes, or they do not fit the zone held.
    NeedsFullTransfer {
        remote_serial: Option<u32>,
        diverged: bool,
    },

    ServedElsewhere,
}

struct ActiveSecondaryXfer {
    job: SecondaryRefreshJob,
    handle: std::thread::JoinHandle<()>,
    /// Sent before the parser wakes the task.
    result: Receiver<Result<SecondaryXferOutcome, String>>,
}

const PARSER_PANICKED: &str = "The secondary zone transfer task panicked";

type Done = (SecondaryRefreshJob, Result<SecondaryXferOutcome, String>);

fn secondary_refresh_parallelism(entries: usize) -> usize {
    entries.clamp(1, SECONDARY_REFRESH_MAX_IN_FLIGHT)
}

fn held_expire(store: &ZoneStore, entry: &XferEntry) -> Option<u64> {
    if entry.is_catalog() {
        return None;
    }
    held(store, entry).map(|zone| served_for(zone.soa()))
}

/// Another source can serve that name after the entry took it.
fn held<'s>(store: &'s ZoneStore, entry: &XferEntry) -> Option<&'s Zone> {
    store
        .zone_exact(&entry.name)
        .filter(|zone| zone.source_name() == Some(&*entry.source))
}

fn served_elsewhere(store: &ZoneStore, entry: &XferEntry) -> bool {
    !entry.is_catalog() && store.zone_exact(&entry.name).is_some() && held(store, entry).is_none()
}

fn run_prepared_secondary_transfer(
    entry: &XferEntry,
    current: Option<&Zone>,
    remote_serial: Option<u32>,
    tsig_keys: &TsigKeys,
    prepared: PreparedXfrIo,
) -> Result<SecondaryXferOutcome, String> {
    let key = tsig_keys.find(entry.tsig_key.as_deref()).map(Arc::as_ref);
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
            Err(XfrError::Rcode(rcode)) if rcode == onetdns_proto::ResponseCode::NotImp.0 => {
                Ok(SecondaryXferOutcome::NeedsFullTransfer {
                    remote_serial,
                    diverged: false,
                })
            }
            Err(XfrError::Diverged) => Ok(SecondaryXferOutcome::NeedsFullTransfer {
                remote_serial,
                diverged: true,
            }),
            Err(error) => Err(error.into()),
        };
    }

    let records = axfr_fetch_prepared(&entry.name, key, prepared)?;
    let zone =
        Zone::from_transfer(records).map_err(|error| format!("Invalid AXFR zone data: {error}"))?;
    Ok(SecondaryXferOutcome::Zone(
        Box::new(zone),
        SecondaryXferKind::Axfr,
    ))
}

/// One whose serial is unknown is asked.
fn secondary_needs_transfer(job: &SecondaryRefreshJob, remote_serial: Option<u32>) -> bool {
    remote_serial.is_none_or(|remote| {
        job.current_serial
            .is_none_or(|serial| serial_gt(remote, serial))
    })
}

/// An older one is refused, so a primary that went back does not take the zone along.
fn not_newer(entry: &XferEntry, serial: u32, held: u32) -> Checked {
    if serial == held {
        return Checked::Unchanged;
    }
    onetdns_core::warn!(event = "authority.secondary_serial_older", origin = %entry.name.to_ascii_lower(), serial, held, "The transfer brought an older serial than the zone held; not applying it, retrying next refresh");
    Checked::Failed
}

/// So a zone both keep is checked and expires on the times it had.
#[derive(Default)]
pub(crate) struct ParkedRefresh(Mutex<Option<(Schedule, ZonemdPolicy, Clocks)>>);

fn save_refresh_state(entry: &XferEntry, wall: u64, serial: u32) {
    let Some(path) = &entry.file else {
        return;
    };
    if let Err(error) = mark_secondary_refresh(path, wall, serial) {
        onetdns_core::warn!(event = "authority.secondary_state_save_failed", origin = %entry.name.to_ascii_lower(), path = %path.display(), %error, "Could not save secondary zone refresh state");
    }
}

fn adopt(
    entries: Vec<XferEntry>,
    held: &ZoneStore,
    last: &mut Schedule,
    recheck: Option<ZonemdPolicy>,
) -> (Schedule, Vec<Name>, Vec<Zone>) {
    let mut members = Vec::new();
    let mut dropped = Vec::new();
    let mut moved = Vec::new();
    let mut adopted = HashMap::new();
    {
        let configured: HashMap<&Name, &XferEntry> =
            entries.iter().map(|entry| (&entry.name, entry)).collect();
        let catalogs: HashMap<&str, &XferEntry> = entries
            .iter()
            .filter(|entry| entry.is_catalog())
            .map(|entry| (&*entry.source, entry))
            .collect();
        for zone in held.zones().filter(|zone| is_transferred(zone)) {
            let origin = zone.origin().to_ascii_lower_name().into_owned();
            let owner = match configured.get(&origin) {
                // A catalog is followed, not served.
                Some(entry) => (!entry.is_catalog()).then_some(&entry.source),
                None => zone
                    .source_name()
                    .and_then(|source| catalogs.get(source))
                    .map(|catalog| {
                        members.push(catalog.member(origin.clone()));
                        &catalog.source
                    }),
            };
            // A zone a changed policy rejects keeps its entry and is transferred again.
            let Some(owner) =
                owner.filter(|_| recheck.is_none_or(|policy| zonemd_ok(zone, policy)))
            else {
                dropped.push(origin);
                continue;
            };
            // A member that became a secondary of its own is that secondary's now.
            if zone.source_name() != Some(&**owner) {
                moved.push(zone.clone().with_source_name(owner.clone()));
            }
            adopted.insert(origin, (served_for(zone.soa()), zone.soa().serial));
        }
    }
    let now = uptime().as_secs();
    let wall = unix_now();
    let mut schedule = Schedule::default();
    for entry in entries.into_iter().chain(members) {
        let kept = last.timers(&entry, now);
        let held_copy = adopted.get(&entry.name);
        // Only the wall clock outlives a restart.
        let refreshed = kept.and_then(|(.., refreshed)| refreshed).or_else(|| {
            let at = last_checked(entry.file.as_deref()?, held_copy?.1)?;
            Some(now as i64 - wall.saturating_sub(at) as i64)
        });
        let expires = held_copy.map(|&(expire, _)| match kept {
            Some((_, Some(at), _)) => at,
            _ => {
                let age = refreshed.map_or(0, |at| (now as i64 - at).max(0) as u64);
                now.saturating_add(expire.saturating_sub(age))
            }
        });
        // A zone not held is wanted at once, and so is a catalog, whose members are not kept.
        let due = kept
            .filter(|_| expires.is_some())
            .map_or(now, |(due, ..)| due);
        let listed = last
            .zones
            .get_mut(&entry.name)
            .filter(|_| entry.is_catalog())
            .and_then(|zone| zone.listed.take())
            .map(|listed| {
                Box::new(Listed {
                    soa: None,
                    ..*listed
                })
            });
        let zone = schedule.add(Arc::new(entry), due, expires);
        zone.refreshed = refreshed;
        zone.listed = listed;
    }
    (schedule, dropped, moved)
}

struct Refresh {
    store: Arc<SnapshotCell<ZoneStore>>,
    ledger: SharedLedger,
    notify: NotifySender,
    zonemd: ZonemdPolicy,
    tsig_keys: Arc<TsigKeys>,
    timeout: Duration,
    schedule: Schedule,
    state_clocks: Clocks,
    prober: SecondarySoaProber,
    admission: SecondaryXfrAdmission,
    /// Received through the closing SOA, waiting for a parser.
    prepared: VecDeque<PreparedSecondaryXfr>,
    active: Vec<ActiveSecondaryXfer>,
    parked: Arc<ParkedRefresh>,
    waker: Arc<Waker>,
    waiting: PollSet,
    wait_failures: u64,
    /// Zones whose file changed, with the uptime second of their last good check.
    relocated: Vec<(Name, i64)>,
}

/// Everything that can fail is done, so it can take over once a change is certain.
pub(crate) struct StagedRefresh {
    entries: Vec<XferEntry>,
    zonemd: ZonemdPolicy,
    tsig_keys: TsigKeys,
    timeout: Duration,
    prober: SecondarySoaProber,
    waker: Arc<Waker>,
    thread: ReadyThread,
}

impl StagedRefresh {
    pub(crate) fn new(cfg: &Config, tsig_keys: TsigKeys) -> std::io::Result<Self> {
        Self::for_entries(
            configured_entries(cfg),
            ZonemdPolicy::of(cfg),
            tsig_keys,
            SOA_TIMEOUT,
        )
    }

    fn for_entries(
        entries: Vec<XferEntry>,
        zonemd: ZonemdPolicy,
        tsig_keys: TsigKeys,
        timeout: Duration,
    ) -> std::io::Result<Self> {
        Ok(Self {
            prober: SecondarySoaProber::new(&entries, timeout)?,
            waker: Arc::new(Waker::new()?),
            thread: ReadyThread::spawn("secondary-refresh")?,
            entries,
            zonemd,
            tsig_keys,
            timeout,
        })
    }

    pub(crate) fn start(
        self,
        zones: &ZoneState,
        kick: Arc<native::NotifyKick>,
        stop: Arc<Signal>,
    ) -> Option<std::thread::JoinHandle<()>> {
        let (refresh, thread) = self.take_over(zones);
        (refresh.schedule.len() > 0).then(|| thread.start(move || refresh.run(&kick, &stop)))
    }

    fn take_over(self, zones: &ZoneState) -> (Refresh, ReadyThread) {
        let zonemd = self.zonemd;
        let last = zones.parked_refresh.0.lock_recover().take();
        // Zones that passed another policy are checked again under this one.
        let recheck = last
            .as_ref()
            .is_some_and(|(_, policy, _)| *policy != zonemd)
            .then_some(zonemd);
        let state_clocks = last
            .as_ref()
            .map_or_else(Clocks::now, |(.., clocks)| *clocks);
        let mut last = last.map(|(schedule, ..)| schedule).unwrap_or_default();
        let relocated = self
            .entries
            .iter()
            .filter_map(|entry| {
                let before = last.zones.get(&entry.name)?;
                let moved = entry.file.is_some() && before.entry.file != entry.file;
                Some((entry.name.clone(), before.refreshed?)).filter(|_| moved)
            })
            .collect();
        let schedule = {
            let mut ledger = zones.ledger.lock_recover();
            let (schedule, dropped, moved) =
                adopt(self.entries, &zones.store.load(), &mut last, recheck);
            if let Some(first) = dropped.first() {
                onetdns_core::info!(event = "authority.transferred_zones_dropped", origin = %first.to_ascii_lower(), count = dropped.len(), "Stopped serving transferred DNS zones the configuration no longer keeps");
                remove_zones(&zones.store, &mut ledger, &zones.notify, &dropped);
            }
            if !moved.is_empty() {
                zones
                    .store
                    .update(|current| current.with_changes(&[], moved));
            }
            schedule
        };
        let refresh = Refresh {
            store: zones.store.clone(),
            ledger: zones.ledger.clone(),
            notify: zones.notify.clone(),
            zonemd,
            tsig_keys: Arc::new(self.tsig_keys),
            timeout: self.timeout,
            schedule,
            state_clocks,
            prober: self.prober,
            admission: SecondaryXfrAdmission::default(),
            prepared: VecDeque::new(),
            active: Vec::new(),
            parked: zones.parked_refresh.clone(),
            waker: self.waker,
            waiting: PollSet::default(),
            wait_failures: 0,
            relocated,
        };
        (refresh, self.thread)
    }
}

fn configured_entries(cfg: &Config) -> Vec<XferEntry> {
    let zones = cfg
        .secondary
        .iter()
        .filter_map(|secondary| XferEntry::from_cfg(secondary, XferRole::Zone));
    let catalogs = cfg
        .catalog
        .iter()
        .filter_map(|catalog| XferEntry::from_cfg(catalog, XferRole::Catalog));
    zones.chain(catalogs).collect()
}

impl Refresh {
    fn run(mut self, kick: &native::NotifyKick, shutdown: &Signal) {
        onetdns_core::info!(
            event = "authority.secondary_refresh_started",
            zones = self.schedule.len(),
            parser_max_in_flight = secondary_refresh_parallelism(self.schedule.len()),
            admission_max_in_flight = SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT,
            "Started secondary zone refresh with bounded parallelism"
        );
        self.save_relocated();
        while !shutdown.is_raised() {
            self.round(kick);
            self.wait(shutdown);
        }
        for transfer in std::mem::take(&mut self.active) {
            let _ = transfer.handle.join();
        }
        self.park();
    }

    fn round(&mut self, kick: &native::NotifyKick) {
        // One time for the round: the kicks since the last, expiry, and due checks.
        let clocks = Clocks::now();
        self.follow_wall_clock(clocks);
        let now = clocks.uptime;
        for origin in kick.take(&self.waker) {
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
        // Parsers first, so the transfers they take make room for connections this round.
        self.start_parsers();
        self.admit_waiting();
    }

    /// A restart takes the zone's age from that file and the wall clock it finds.
    fn follow_wall_clock(&mut self, clocks: Clocks) {
        if !clocks.wall_moved_since(self.state_clocks) {
            return;
        }
        self.state_clocks = clocks;
        let store = self.store.load();
        for zone in self.schedule.zones.values() {
            let Some(at) = zone.refreshed.filter(|_| zone.entry.file.is_some()) else {
                continue;
            };
            if let Some(held) = held(&store, &zone.entry) {
                let wall = clocks.wall.saturating_add_signed(at - clocks.uptime as i64);
                save_refresh_state(&zone.entry, wall, held.soa().serial);
            }
        }
    }

    fn save_relocated(&mut self) {
        let clocks = Clocks::now();
        let store = self.store.load();
        for (name, at) in std::mem::take(&mut self.relocated) {
            let Some(entry) = self.schedule.zones.get(&name).map(|zone| &zone.entry) else {
                continue;
            };
            let (Some(path), Some(zone)) = (&entry.file, held(&store, entry)) else {
                continue;
            };
            let wall = clocks.wall.saturating_add_signed(at - clocks.uptime as i64);
            if let Err(error) = save_secondary_cache(path, zone, wall) {
                onetdns_core::warn!(event = "authority.secondary_cache_move_failed", origin = %name.to_ascii_lower(), path = %path.display(), %error, "Could not save the secondary zone to its new file");
            }
        }
    }

    fn park(self) {
        *self.parked.0.lock_recover() = Some((self.schedule, self.zonemd, self.state_clocks));
    }

    /// A job with nothing held goes first. A catalog is not held as a zone.
    fn sync<'s>(&self, job: &mut SecondaryRefreshJob, store: &'s ZoneStore) -> Option<&'s Zone> {
        let (held, soa) = if job.entry.is_catalog() {
            let listed = self
                .schedule
                .current(job)
                .and_then(|zone| zone.listed.as_ref());
            (None, listed.and_then(|listed| listed.soa.as_deref()))
        } else {
            let held = held(store, &job.entry);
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

    /// Whether or not their checks could finish.
    fn expire(&mut self, now: u64) {
        let mut expired = Vec::new();
        while let Some(entry) = self.schedule.pop_expired(now) {
            expired.push(entry);
        }
        let Some(first) = expired.first() else {
            return;
        };
        self.drop_held(&expired);
        onetdns_core::warn!(event = "authority.secondary_expired", origin = %first.name.to_ascii_lower(), count = expired.len(), "Secondary zones expired without a successful refresh; no longer answering for them");
    }

    /// Under the lock every store change takes, so another source's zone there stays.
    fn drop_held(&self, entries: &[Arc<XferEntry>]) {
        let mut ledger = self.ledger.lock_recover();
        let store = self.store.load();
        let names: Vec<Name> = entries
            .iter()
            .filter(|entry| held(&store, entry).is_some())
            .map(|entry| entry.name.clone())
            .collect();
        remove_zones(&self.store, &mut ledger, &self.notify, &names);
    }

    /// Reads the serial held again, as the zone may have expired meanwhile.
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
            let result = match self.active[index].result.try_recv() {
                Ok(result) => result,
                Err(TryRecvError::Empty) => continue,
                Err(TryRecvError::Disconnected) => Err(PARSER_PANICKED.to_string()),
            };
            let finished = self.active.swap_remove(index);
            // Past its result the parser only rings, so this returns at once.
            let _ = finished.handle.join();
            done.push((finished.job, result));
        }
    }

    fn start_due_probes(&mut self, now: u64) {
        let store = self.store.load();
        let mut elsewhere = Vec::new();
        while let Some(mut job) = self.schedule.pop_due(now) {
            if served_elsewhere(&store, &job.entry) {
                elsewhere.push(job);
                continue;
            }
            self.sync(&mut job, &store);
            self.prober.start(job);
        }
        drop(store);
        for job in elsewhere {
            self.complete(job, Ok(SecondaryXferOutcome::ServedElsewhere));
        }
    }

    /// The last one is for the priority lane, so stalled transfers cannot hold back a NOTIFY.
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

    /// The last one is kept for the priority lane.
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
            let waker = self.waker.clone();
            let (report, result) = mpsc::sync_channel(1);
            let handle = std::thread::Builder::new()
                .name("secondary-xfer".into())
                .stack_size(SECONDARY_XFER_STACK_BYTES)
                .spawn(move || {
                    let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run_prepared_secondary_transfer(
                            &task_entry,
                            transfer.current.as_ref(),
                            transfer.remote_serial,
                            &task_keys,
                            transfer.io,
                        )
                    }));
                    let _ = report.send(parsed.unwrap_or_else(|_| Err(PARSER_PANICKED.into())));
                    waker.wake();
                });
            match handle {
                Ok(handle) => self.active.push(ActiveSecondaryXfer {
                    job,
                    handle,
                    result,
                }),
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

    fn wait(&mut self, shutdown: &Signal) {
        let Ok(stop) = shutdown.socket() else {
            return;
        };
        let now = Instant::now();
        let since_boot = uptime();
        let timers = [self.prober.wake_at(), self.admission.wake_at()]
            .into_iter()
            .flatten()
            .map(|at| at.saturating_duration_since(now));
        let schedule = self
            .schedule
            .wake_at()
            .map(|at| Duration::from_secs(at).saturating_sub(since_boot));
        let timeout = timers.chain(schedule).fold(RESUME_LAG, Duration::min);
        let probes = self.prober.sockets().map(|socket| socket as &dyn AsSocket);
        let watched = [self.waker.socket() as &dyn AsSocket, stop]
            .into_iter()
            .chain(probes)
            .map(|socket| (socket, Interest::Read))
            .chain(self.admission.watched());
        match self.waiting.wait(watched, timeout) {
            Ok(()) if self.waiting.ready(0) => self.waker.clear(),
            Ok(()) => {}
            Err(error) => {
                self.wait_failures += 1;
                if self.wait_failures.is_power_of_two() {
                    onetdns_core::warn!(event = "authority.secondary_refresh_wait_failed", %error, failures = self.wait_failures, "Could not wait on the secondary zone refresh sockets; checking them on a timer instead");
                }
            }
        }
    }

    /// Without the ZONEMD check a tampered transfer would be served.
    fn complete(
        &mut self,
        mut job: SecondaryRefreshJob,
        result: Result<SecondaryXferOutcome, String>,
    ) {
        if !self.schedule.is_current(&job) {
            return;
        }
        let now = uptime().as_secs();
        let mut refresh = job.refresh;
        let checked = match result {
            Ok(SecondaryXferOutcome::NeedsFullTransfer {
                remote_serial,
                diverged,
            }) => {
                if diverged {
                    onetdns_core::warn!(event = "authority.secondary_ixfr_diverged", origin = %job.entry.name.to_ascii_lower(), primary = %job.entry.primary, "The IXFR changes do not fit the zone held; transferring the whole zone");
                } else {
                    onetdns_core::info!(event = "authority.secondary_ixfr_notimp", origin = %job.entry.name.to_ascii_lower(), primary = %job.entry.primary, "Primary does not support IXFR; falling back to AXFR");
                }
                job.force_axfr = true;
                self.schedule.wait(job, remote_serial);
                return;
            }
            Ok(SecondaryXferOutcome::UpToDate) => Checked::Unchanged,
            Ok(SecondaryXferOutcome::Zone(zone, _)) if !zonemd_ok(&zone, self.zonemd) => {
                onetdns_core::warn!(event = "authority.secondary_zonemd_rejected", origin = %job.entry.name.to_ascii_lower(), serial = zone.soa().serial, "Transferred secondary zone failed ZONEMD verification and was not applied; retrying next refresh");
                Checked::Failed
            }
            Ok(SecondaryXferOutcome::Zone(zone, kind)) => {
                let zone_refresh = u64::from(zone.soa().refresh);
                let checked = self.install(&job, *zone, kind);
                if checked == Checked::Updated {
                    refresh = zone_refresh;
                }
                checked
            }
            Ok(SecondaryXferOutcome::Catalog { soa, members }) => {
                let catalog_refresh = u64::from(soa.refresh);
                let checked = self.apply_catalog(&job, soa, members, now);
                if checked == Checked::Updated {
                    refresh = catalog_refresh;
                }
                checked
            }
            Ok(SecondaryXferOutcome::ServedElsewhere) => {
                onetdns_core::warn!(event = "authority.secondary_served_elsewhere", origin = %job.entry.name.to_ascii_lower(), "Another source serves this secondary zone's name, so it is not transferred; checking again next refresh");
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
            if let Some(zone) = held(&self.store.load(), &job.entry) {
                save_refresh_state(&job.entry, unix_now(), zone.soa().serial);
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

    /// Failed when it could not be saved or another source serves the name.
    fn install(&self, job: &SecondaryRefreshJob, zone: Zone, kind: SecondaryXferKind) -> Checked {
        let entry = &job.entry;
        let serial = zone.soa().serial;
        let zone = zone.with_source_name(entry.source.clone());
        let origin = zone.origin().clone();
        {
            // Under the lock, so another source's zone keeps its name and cache file.
            let mut ledger = self.ledger.lock_recover();
            let store = self.store.load();
            let elsewhere = served_elsewhere(&store, entry);
            let held_serial = held(&store, entry).map(|zone| zone.soa().serial);
            drop(store);
            if let Some(held_serial) = held_serial.filter(|&held| !serial_gt(serial, held)) {
                drop(ledger);
                return not_newer(entry, serial, held_serial);
            }
            if elsewhere {
                drop(ledger);
                onetdns_core::warn!(event = "authority.secondary_served_elsewhere", origin = %entry.name.to_ascii_lower(), serial, "Another source serves this secondary zone's name, so the transfer is not applied; checking again next refresh");
                return Checked::Failed;
            }
            if let Some(path) = &entry.file {
                if let Err(error) = save_secondary_cache(path, &zone, unix_now()) {
                    drop(ledger);
                    onetdns_core::warn!(event = "authority.secondary_cache_save_failed", origin = %entry.name.to_ascii_lower(), path = %path.display(), %error, "Could not save the secondary zone cache; not applying the new data");
                    return Checked::Failed;
                }
            }
            ledger.journals.remove(&origin.canonical_key());
            swap_zone(&self.store, &mut ledger.journals, zone);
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
        self.notify.enqueue(&origin, serial);
        Checked::Updated
    }

    /// RFC 9432: a member leaves with its catalog; one configured elsewhere is ignored.
    fn apply_catalog(
        &mut self,
        catalog: &SecondaryRefreshJob,
        soa: Box<Soa>,
        mut members: Vec<Name>,
        now: u64,
    ) -> Checked {
        let applied = self
            .schedule
            .current(catalog)
            .and_then(|tracked| tracked.listed.as_ref()?.soa.as_deref())
            .map(|applied| applied.serial);
        if let Some(applied) = applied.filter(|&applied| !serial_gt(soa.serial, applied)) {
            return not_newer(&catalog.entry, soa.serial, applied);
        }
        let owner = &catalog.entry.name;
        // A root member would answer for every name and take over this server's resolution.
        let listed = members.len();
        members.retain(|member| !member.is_root());
        if members.len() < listed {
            onetdns_core::warn!(event = "authority.catalog_root_refused", catalog = %owner.to_ascii_lower(), "Ignored the root zone the catalog lists, which would answer for every name");
        }
        if !self.schedule.pay_for_members(owner, &members) {
            onetdns_core::warn!(event = "authority.catalog_members_over_budget", catalog = %owner.to_ascii_lower(), members = members.len(), serial = soa.serial, "Not enough memory is left for zones to track all the catalog lists; keeping the previous list, retrying next refresh");
            return Checked::Failed;
        }
        let gone = self.schedule.remove_members(owner, &members);
        if let Some(first) = gone.first() {
            self.drop_held(&gone);
            let schedule = &self.schedule;
            self.prober.retain(|job| schedule.is_current(job));
            self.admission.retain(|job| schedule.is_current(job));
            self.prepared
                .retain(|transfer| schedule.is_current(&transfer.job));
            onetdns_core::info!(event = "authority.catalog_zone_removed", catalog = %owner.to_ascii_lower(), member = %first.name.to_ascii_lower(), count = gone.len(), "Removed DNS zones that left the catalog");
        }

        // Hundreds of thousands of members can change at once, so each change logs one line.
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
                    let entry = catalog.entry.member(member);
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
        let tracked = self.schedule.zones.get_mut(owner);
        if let Some(listed) = tracked.and_then(|tracked| tracked.listed.as_mut()) {
            listed.soa = Some(soa);
        }
        Checked::Updated
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/zones/secondary/refresh/mod.rs"]
mod tests;
