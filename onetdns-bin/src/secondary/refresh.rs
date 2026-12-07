//! The refresh task: when each zone is checked, which transfers run, and how their results are
//! installed.

use std::sync::Arc;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::{unix_now, MutexExt};

use super::admission::{
    PreparedSecondaryXfr, SecondaryXfrAdmission, XfrBufferReservation,
    SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT,
};
use super::axfr::axfr_fetch_prepared;
use super::cache::{mark_secondary_refresh, secondary_last_refresh};
use super::ixfr::{ixfr_fetch_prepared, IxfrFetchResult};
use super::probe::SecondarySoaProber;
use super::xfr::{xfr_error_is_notimp, PreparedXfrIo};
use super::{secondary_entry_is_current, SecondaryRefreshJob, XferEntry, XferRole};
use crate::atomic_file::atomic_write;
use crate::config_apply::SecondaryRestart;
use crate::notify::NotifySender;
use crate::threads::JobGroup;
use crate::zones::{
    catalog_members, remove_zone, serial_gt, swap_zone, zonemd_ok, ZoneJournals, ZoneState,
    ZonemdPolicy,
};
use crate::{native, tsig};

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
    Zone(Box<onetdns_authority::Zone>, SecondaryXferKind),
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

fn secondary_refresh_parallelism(entries: usize) -> usize {
    entries.clamp(1, SECONDARY_REFRESH_MAX_IN_FLIGHT)
}

fn run_prepared_secondary_transfer(
    entry: &XferEntry,
    current: Option<&onetdns_authority::Zone>,
    remote_serial: u32,
    tsig_keys: &[onetdns_dnssec::tsig::TsigKey],
    prepared: PreparedXfrIo,
    _reservation: XfrBufferReservation,
) -> Result<SecondaryXferOutcome, String> {
    let origin = onetdns_proto::Name::from_str(&entry.origin)
        .map_err(|_| "Invalid secondary DNS zone name".to_string())?;
    let key = tsig::find(tsig_keys, entry.tsig_key.as_deref());
    if entry.tsig_key.is_some() && key.is_none() {
        return Err("Could not find the TSIG key for the secondary zone".to_string());
    }
    if entry.is_catalog() {
        let records = axfr_fetch_prepared(&origin, key, prepared)?;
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

    let records = axfr_fetch_prepared(&origin, key, prepared)?;
    let zone = onetdns_authority::Zone::from_records(records)
        .map_err(|error| format!("Invalid AXFR zone data: {error}"))?;
    Ok(SecondaryXferOutcome::Zone(
        Box::new(zone),
        SecondaryXferKind::Axfr,
    ))
}

fn secondary_needs_transfer(job: &SecondaryRefreshJob, remote_serial: u32) -> bool {
    job.current_serial
        .is_none_or(|serial| serial_gt(remote_serial, serial))
}

#[allow(clippy::too_many_arguments)]
/// Installs the result and schedules the next refresh. ZONEMD is checked as for zones read from
/// files; otherwise a transferred secondary would be served tampered even with `zonemd_check` on.
fn complete_secondary_refresh(
    job: SecondaryRefreshJob,
    result: Result<SecondaryXferOutcome, String>,
    entries: &mut Vec<XferEntry>,
    sched: &mut std::collections::HashMap<String, (u64, u64)>,
    cat_state: &mut std::collections::HashMap<String, u32>,
    ready: &mut std::collections::VecDeque<(SecondaryRefreshJob, u32)>,
    xfr_origins: &mut std::collections::HashSet<String>,
    urgent: &mut std::collections::HashSet<String>,
    store: &onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>,
    journal: &ZoneJournals,
    notify: &NotifySender,
    cfg: &Config,
) {
    xfr_origins.remove(&job.entry.origin);
    if !secondary_entry_is_current(entries, &job) {
        return;
    }

    if let Ok(SecondaryXferOutcome::NeedsFullTransfer { remote_serial }) = &result {
        let remote_serial = *remote_serial;
        if !job.force_axfr {
            onetdns_core::info!(event = "authority.secondary_ixfr_notimp", origin = %job.entry.origin, primary = %job.entry.primary, "Primary does not support IXFR; falling back to AXFR");
            let mut job = job;
            job.force_axfr = true;
            xfr_origins.insert(job.entry.origin.clone());
            if job.priority {
                ready.push_front((job, remote_serial));
            } else {
                ready.push_back((job, remote_serial));
            }
            return;
        }
    }
    let completed = unix_now();
    let mut ok = false;
    let mut refresh = job.refresh;
    match result {
        Ok(SecondaryXferOutcome::UpToDate) => ok = true,
        Ok(SecondaryXferOutcome::Zone(zone, _)) if !zonemd_ok(&zone, ZonemdPolicy::of(cfg)) => {
            onetdns_core::warn!(event = "authority.secondary_zonemd_rejected", origin = %job.entry.origin, serial = zone.soa().serial, "Transferred secondary zone failed ZONEMD verification and was not applied; retrying next refresh");
        }
        Ok(SecondaryXferOutcome::Zone(zone, kind)) => {
            refresh = zone.soa().refresh as u64;
            let serial = zone.soa().serial;
            let zone_origin = zone.origin().clone();
            let persisted = job.entry.file.as_ref().is_none_or(|path| {
                match atomic_write(path, zone.to_master_file().as_bytes()) {
                    Ok(()) => true,
                    Err(error) => {
                        onetdns_core::warn!(event = "authority.secondary_cache_save_failed", origin = %job.entry.origin, path = %path.display(), %error, "Could not save the secondary zone cache; not applying the new data");
                        false
                    }
                }
            });
            if persisted {
                match kind {
                    SecondaryXferKind::Axfr => {
                        onetdns_core::info!(event = "authority.secondary_axfr_done", origin = %job.entry.origin, serial, primary = %job.entry.primary, "Applied full transfer of secondary zone")
                    }
                    SecondaryXferKind::Ixfr => {
                        onetdns_core::info!(event = "authority.secondary_ixfr_applied", origin = %job.entry.origin, serial, "Applied incremental update of secondary zone")
                    }
                    SecondaryXferKind::IxfrFull => {
                        onetdns_core::info!(event = "authority.secondary_ixfr_fallback_axfr", origin = %job.entry.origin, serial, "IXFR response was a full transfer; handled it as AXFR")
                    }
                }
                {
                    let mut journals = journal.lock_recover();
                    journals.remove(&zone_origin.canonical_key());
                    swap_zone(store, &mut journals, *zone);
                }
                notify.enqueue(&zone_origin, serial);
                ok = true;
            }
        }
        Ok(SecondaryXferOutcome::Catalog { serial, members }) => {
            let catalog = &job.entry.origin;
            let mut gone = std::collections::HashSet::new();
            entries.retain(|entry| {
                let leaves = matches!(&entry.role, XferRole::Member(owner) if owner == catalog)
                    && members.binary_search(&entry.origin).is_err();
                if leaves {
                    gone.insert(entry.origin.clone());
                }
                !leaves
            });
            ready.retain(|(ready_job, _)| !gone.contains(&ready_job.entry.origin));
            for origin in &gone {
                sched.remove(origin);
                urgent.remove(origin);
                xfr_origins.remove(origin);
                if let Ok(name) = onetdns_proto::Name::from_str(origin) {
                    remove_zone(store, &mut journal.lock_recover(), &name);
                }
                onetdns_core::info!(event = "authority.catalog_zone_removed", catalog = %catalog, member = %origin, "Removed a DNS zone that left the catalog");
            }
            // RFC 9432: a member named like a zone configured elsewhere is ignored. The store is
            // rebuilt whenever this task restarts, so a zone there without an entry is not ours.
            let roles: std::collections::HashMap<&str, &XferRole> = entries
                .iter()
                .map(|entry| (entry.origin.as_str(), &entry.role))
                .collect();
            let zones = store.load();
            let served = |origin: &str| {
                onetdns_proto::Name::from_str(origin)
                    .is_ok_and(|name| zones.zone_exact(&name).is_some())
            };
            let mut added = Vec::new();
            let mut clashes = Vec::new();
            for member in members {
                match roles.get(member.as_str()) {
                    Some(XferRole::Member(owner)) if owner == catalog => {}
                    Some(_) => clashes.push(member),
                    None if served(&member) => clashes.push(member),
                    None => added.push(member),
                }
            }
            if let Some(first) = clashes.first() {
                onetdns_core::warn!(event = "authority.catalog_member_clash", catalog = %catalog, member = %first, count = clashes.len(), "Ignored catalog members named like zones configured elsewhere");
            }
            for origin in added {
                onetdns_core::info!(event = "authority.catalog_zone_added", catalog = %catalog, member = %origin, "Found a new DNS zone in the catalog");
                sched.insert(origin.clone(), (completed, completed));
                entries.push(XferEntry {
                    origin,
                    file: None,
                    primary: job.entry.primary,
                    port: job.entry.port,
                    tsig_key: job.entry.tsig_key.clone(),
                    role: XferRole::Member(catalog.clone()),
                });
            }
            cat_state.insert(catalog.clone(), serial);
            ok = true;
        }
        Ok(SecondaryXferOutcome::NeedsFullTransfer { .. }) => {
            onetdns_core::warn!(event = "authority.secondary_axfr_refused", origin = %job.entry.origin, primary = %job.entry.primary, "AXFR retry was also refused with NOTIMP; retrying next refresh");
        }
        Err(error) => {
            let event = if job.entry.is_catalog() {
                "authority.catalog_axfr_failed"
            } else {
                "authority.secondary_transfer_failed"
            };
            onetdns_core::warn!(event = event, origin = %job.entry.origin, %error, "Secondary zone transfer failed; retrying next refresh");
        }
    }

    if ok {
        if let Some(path) = &job.entry.file {
            if let Err(error) = mark_secondary_refresh(path, completed) {
                onetdns_core::warn!(event = "authority.secondary_state_save_failed", origin = %job.entry.origin, path = %path.display(), %error, "Could not save secondary zone refresh state");
            }
        }
    } else if job.had_zone && completed.saturating_sub(job.last_ok) > job.expire {
        if let Ok(origin) = onetdns_proto::Name::from_str(&job.entry.origin) {
            remove_zone(store, &mut journal.lock_recover(), &origin);
        }
        onetdns_core::warn!(event = "authority.secondary_expired", origin = %job.entry.origin, "Secondary zone expired; no longer answering for it");
    }
    let next_check = if urgent.contains(&job.entry.origin) {
        completed
    } else {
        let delay = if ok {
            refresh.clamp(15, 86_400)
        } else {
            job.retry.clamp(15, 3_600)
        };
        completed.saturating_add(delay)
    };
    let last_ok = if ok { completed } else { job.last_ok };
    sched.insert(job.entry.origin, (next_check, last_ok));
}

fn spawn_secondary_refresh(
    cfg: Config,
    tsig_keys: Vec<onetdns_dnssec::tsig::TsigKey>,
    store: Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>,
    journal: ZoneJournals,
    kick: Arc<native::NotifyKick>,
    notify: NotifySender,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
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
            next.clone(),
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

/// Asks the serial first and transfers only when it is newer. Connect through the closing SOA runs
/// without threads, so a slow or stalled peer cannot hold a worker.
#[allow(clippy::too_many_arguments)]
fn spawn_secondary_refresh_with_timeout(
    cfg: Config,
    tsig_keys: Vec<onetdns_dnssec::tsig::TsigKey>,
    store: Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>,
    journal: ZoneJournals,
    kick: Arc<native::NotifyKick>,
    notify: NotifySender,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    timeout: Duration,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    let entries: Vec<XferEntry> = cfg
        .secondary
        .iter()
        .filter_map(|secondary| XferEntry::from_cfg(secondary, XferRole::Zone))
        .chain(
            cfg.catalog
                .iter()
                .filter_map(|catalog| XferEntry::from_cfg(catalog, XferRole::Catalog)),
        )
        .collect();
    let prober = SecondarySoaProber::new(&entries)?;
    std::thread::Builder::new()
        .name("secondary-refresh".into())
        .spawn(move || {
        use std::collections::{HashMap, HashSet};
        let mut entries = entries;
        let mut prober = prober;
        let mut sched: HashMap<String, (u64, u64)> = HashMap::new();
        let mut cat_state: HashMap<String, u32> = HashMap::new();
        let mut active: Vec<ActiveSecondaryXfer> = Vec::new();
        let mut admission = SecondaryXfrAdmission::default();
        let mut prepared = std::collections::VecDeque::<PreparedSecondaryXfr>::new();
        let mut ready: std::collections::VecDeque<(SecondaryRefreshJob, u32)> =
            std::collections::VecDeque::new();
        let mut xfr_origins: HashSet<String> = HashSet::new();
        let mut urgent: HashSet<String> = HashSet::new();
        let tsig_keys = Arc::new(tsig_keys);
        let now0 = unix_now();
        for e in &entries {
            let last_ok = e
                .file
                .as_ref()
                .and_then(|path| secondary_last_refresh(path))
                .unwrap_or(now0);
            sched.insert(e.origin.clone(), (now0, last_ok));
        }
        let max_in_flight = secondary_refresh_parallelism(entries.len());
        onetdns_core::info!(event = "authority.secondary_refresh_started", zones = entries.len(), parser_max_in_flight = max_in_flight, admission_max_in_flight = SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT, "Started secondary zone refresh with bounded parallelism");

        loop {
            if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }

            let mut completed = Vec::<(
                SecondaryRefreshJob,
                Result<SecondaryXferOutcome, String>,
            )>::new();
            for probe in prober.poll(&tsig_keys) {
                let mut job = probe.job;
                job.priority |= urgent.contains(&job.entry.origin);
                match probe.result {
                    Ok(remote_serial)
                        if secondary_entry_is_current(&entries, &job)
                            && secondary_needs_transfer(&job, remote_serial) =>
                    {
                        xfr_origins.insert(job.entry.origin.clone());
                        if job.priority {
                            ready.push_front((job, remote_serial));
                        } else {
                            ready.push_back((job, remote_serial));
                        }
                    }
                    Ok(_) => completed.push((job, Ok(SecondaryXferOutcome::UpToDate))),
                    Err(error) => completed.push((job, Err(error))),
                }
            }

            let (admitted, failed) = admission.poll();
            for transfer in admitted {
                if transfer.job.priority || urgent.contains(&transfer.job.entry.origin) {
                    prepared.push_front(transfer);
                } else {
                    prepared.push_back(transfer);
                }
            }
            completed.extend(
                failed
                    .into_iter()
                    .map(|(job, error)| (job, Err(error))),
            );

            let mut index = active.len();
            while index > 0 {
                index -= 1;
                if !active[index].handle.is_finished() {
                    continue;
                }
                let finished = active.swap_remove(index);
                let result = finished
                    .handle
                    .join()
                    .map_err(|_| "The secondary zone transfer task panicked".to_string())
                    .and_then(|result| result);
                completed.push((finished.job, result));
            }

            let now = unix_now();
            let current_store = store.load();
            for entry in entries.clone() {
                let due = sched
                    .get(&entry.origin)
                    .is_some_and(|(next_check, _)| *next_check <= now);
                let busy = prober.contains(&entry.origin)
                    || xfr_origins.contains(&entry.origin)
                    || active
                        .iter()
                        .any(|active| active.job.entry.origin == entry.origin);
                if !due || busy {
                    continue;
                }
                let Some((_, last_ok)) = sched.get(&entry.origin).copied() else {
                    continue;
                };
                let origin = match onetdns_proto::Name::from_str(&entry.origin) {
                    Ok(origin) => origin,
                    Err(_) => {
                        sched.insert(entry.origin.clone(), (now.saturating_add(3_600), last_ok));
                        continue;
                    }
                };
                let current = current_store.zone_exact(&origin);
                let (refresh, retry, expire) = current
                    .as_ref()
                    .map(|zone| {
                        (
                            zone.soa().refresh as u64,
                            zone.soa().retry as u64,
                            zone.soa().expire as u64,
                        )
                    })
                    .unwrap_or((300, 60, 86_400));
                let catalog_serial = cat_state.get(&entry.origin).copied();
                let current_serial = if entry.is_catalog() {
                    catalog_serial
                } else {
                    current.map(|zone| zone.soa().serial)
                };
                let initial = current_serial.is_none();
                let priority = urgent.remove(&entry.origin) || initial;
                let job = SecondaryRefreshJob {
                    entry,
                    current_serial,
                    had_zone: current.is_some(),
                    last_ok,
                    refresh,
                    retry,
                    expire,
                    priority,
                    force_axfr: false,
                };
                if let Err(error) = prober.start(job, &tsig_keys, timeout) {
                    let (job, error) = *error;
                    completed.push((job, Err(error)));
                }
            }
            drop(current_store);

            for (job, result) in completed {
                complete_secondary_refresh(
                    job,
                    result,
                    &mut entries,
                    &mut sched,
                    &mut cat_state,
                    &mut ready,
                    &mut xfr_origins,
                    &mut urgent,
                    &store,
                    &journal,
                    &notify,
                    &cfg,
                );
            }
            prober.retain_current(&entries);
            admission.retain_current(&entries);
            prepared.retain(|transfer| secondary_entry_is_current(&entries, &transfer.job));

            loop {
                let admission_load = admission.len().saturating_add(prepared.len());
                if admission_load >= SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT || ready.is_empty() {
                    break;
                }
                let background_limit = SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT - 1;
                let candidate = ready
                    .iter()
                    .position(|(job, _)| job.priority || urgent.contains(&job.entry.origin))
                    .or_else(|| (admission_load < background_limit).then_some(0));
                let Some(candidate) = candidate else { break };
                let Some((mut job, remote_serial)) = ready.remove(candidate) else {
                    continue;
                };
                if !secondary_entry_is_current(&entries, &job) {
                    xfr_origins.remove(&job.entry.origin);
                    continue;
                }
                job.priority |= urgent.contains(&job.entry.origin);
                let origin = match onetdns_proto::Name::from_str(&job.entry.origin) {
                    Ok(origin) => origin,
                    Err(_) => {
                        complete_secondary_refresh(
                            job,
                            Err("Invalid secondary DNS zone name".to_string()),
                            &mut entries,
                            &mut sched,
                            &mut cat_state,
                            &mut ready,
                            &mut xfr_origins,
                            &mut urgent,
                            &store,
                            &journal,
                            &notify,
                            &cfg,
                        );
                        continue;
                    }
                };
                let current = if job.entry.is_catalog() {
                    None
                } else {
                    store.load().zone_exact(&origin).cloned()
                };
                job.current_serial = if job.entry.is_catalog() {
                    cat_state.get(&job.entry.origin).copied()
                } else {
                    current.as_ref().map(|zone| zone.soa().serial)
                };
                job.had_zone = current.is_some();
                if let Some(zone) = &current {
                    job.refresh = zone.soa().refresh as u64;
                    job.retry = zone.soa().retry as u64;
                    job.expire = zone.soa().expire as u64;
                }
                if !secondary_needs_transfer(&job, remote_serial) {
                    complete_secondary_refresh(
                        job,
                        Ok(SecondaryXferOutcome::UpToDate),
                        &mut entries,
                        &mut sched,
                        &mut cat_state,
                        &mut ready,
                        &mut xfr_origins,
                        &mut urgent,
                        &store,
                        &journal,
                        &notify,
                        &cfg,
                    );
                    continue;
                }
                if let Err(error) =
                    admission.start(job, remote_serial, current, &tsig_keys, timeout)
                {
                    let (job, error) = *error;
                    complete_secondary_refresh(
                        job,
                        Err(error),
                        &mut entries,
                        &mut sched,
                        &mut cat_state,
                        &mut ready,
                        &mut xfr_origins,
                        &mut urgent,
                        &store,
                        &journal,
                        &notify,
                        &cfg,
                    );
                }
            }

            let max_active = secondary_refresh_parallelism(entries.len());
            loop {
                if active.len() >= max_active || prepared.is_empty() {
                    break;
                }
                let background_limit = if max_active > 1 { max_active - 1 } else { 1 };
                let candidate = prepared
                    .iter()
                    .position(|transfer| {
                        transfer.job.priority || urgent.contains(&transfer.job.entry.origin)
                    })
                    .or_else(|| (active.len() < background_limit).then_some(0));
                let Some(candidate) = candidate else { break };
                let Some(transfer) = prepared.remove(candidate) else {
                    continue;
                };
                let mut job = transfer.job;
                if !secondary_entry_is_current(&entries, &job) {
                    xfr_origins.remove(&job.entry.origin);
                    continue;
                }
                job.priority |= urgent.contains(&job.entry.origin);
                let origin = match onetdns_proto::Name::from_str(&job.entry.origin) {
                    Ok(origin) => origin,
                    Err(_) => {
                        complete_secondary_refresh(
                            job,
                            Err("Invalid secondary DNS zone name".to_string()),
                            &mut entries,
                            &mut sched,
                            &mut cat_state,
                            &mut ready,
                            &mut xfr_origins,
                            &mut urgent,
                            &store,
                            &journal,
                            &notify,
                            &cfg,
                        );
                        continue;
                    }
                };
                let latest_current = if job.entry.is_catalog() {
                    None
                } else {
                    store.load().zone_exact(&origin).cloned()
                };
                let latest_serial = if job.entry.is_catalog() {
                    cat_state.get(&job.entry.origin).copied()
                } else {
                    latest_current.as_ref().map(|zone| zone.soa().serial)
                };
                if latest_serial != job.current_serial {
                    job.current_serial = latest_serial;
                    job.had_zone = latest_current.is_some();
                    if let Some(zone) = &latest_current {
                        job.refresh = zone.soa().refresh as u64;
                        job.retry = zone.soa().retry as u64;
                        job.expire = zone.soa().expire as u64;
                    }
                    if secondary_needs_transfer(&job, transfer.remote_serial) {
                        if job.priority {
                            ready.push_front((job, transfer.remote_serial));
                        } else {
                            ready.push_back((job, transfer.remote_serial));
                        }
                    } else {
                        complete_secondary_refresh(
                            job,
                            Ok(SecondaryXferOutcome::UpToDate),
                            &mut entries,
                            &mut sched,
                            &mut cat_state,
                            &mut ready,
                            &mut xfr_origins,
                            &mut urgent,
                            &store,
                            &journal,
                            &notify,
                            &cfg,
                        );
                    }
                    continue;
                }
                let task_entry = job.entry.clone();
                let task_keys = tsig_keys.clone();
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
                    Ok(handle) => {
                        active.push(ActiveSecondaryXfer { job, handle });
                    }
                    Err(error) => {
                        let origin = job.entry.origin.clone();
                        complete_secondary_refresh(
                            job,
                            Err(format!("Could not start the secondary DNS zone transfer task: {error}")),
                            &mut entries,
                            &mut sched,
                            &mut cat_state,
                            &mut ready,
                            &mut xfr_origins,
                            &mut urgent,
                            &store,
                            &journal,
                            &notify,
                            &cfg,
                        );
                        onetdns_core::warn!(event = "authority.secondary_worker_spawn_failed", origin = %origin, %error, "Could not start the secondary zone transfer task");
                        break;
                    }
                }
            }

            let wait = if active.is_empty()
                && admission.len() == 0
                && prepared.is_empty()
                && ready.is_empty()
                && prober.len() == 0
            {
                Duration::from_secs(1)
            } else {
                Duration::from_millis(20)
            };
            let now = unix_now();
            for origin in kick.wait_take(wait) {
                if let Some(schedule) = sched.get_mut(&origin) {
                    schedule.0 = now;
                    urgent.insert(origin);
                }
            }
        }

        for transfer in active {
            let _ = transfer.handle.join();
        }
        })
}

#[cfg(test)]
mod tests;
