//! Loads or creates signing keys for authoritative zones, rolls ZSKs and renews signatures.

/// Signing key rollover.
mod rollover;

use std::sync::Arc;

use onetdns_config::Config;
use onetdns_core::fs::{read_regular_text, read_text_limited};
use onetdns_core::MutexExt;
use onetdns_dnssec::sign::SignAlgorithm;
use zeroize::Zeroizing;

use super::{zone_records_without_closing_soa, StoreReload, ZoneState};
use crate::atomic_file::{atomic_write_private, replace_file, FileBackup};
use crate::config::{config_write_lock, RestartHook};
use crate::threads::{sleep_or_shutdown, JobGroup};
use crate::LOCAL_STATE_MAX_BYTES;

pub(crate) fn zsk_path_for(zc: &onetdns_config::ZoneConfig) -> std::path::PathBuf {
    zc.dnssec_key.clone().unwrap_or_else(|| {
        let base = zc.file.clone().unwrap_or_default();
        std::path::PathBuf::from(format!("{}.key", base.display()))
    })
}

/// KSK and ZSK as separate keys.
pub(crate) fn zone_is_split_key(zc: &onetdns_config::ZoneConfig) -> bool {
    if zc.dnssec_ksk.is_some() {
        return true;
    }
    let base = zc.file.clone().unwrap_or_default();
    std::path::PathBuf::from(format!("{}.ksk", base.display())).exists()
}

/// The algorithm of the zone's new keys; an existing key file carries its own.
fn key_algorithm(zc: &onetdns_config::ZoneConfig) -> Result<SignAlgorithm, String> {
    if zc.dnssec_algorithm.is_empty() {
        return Ok(SignAlgorithm::default());
    }
    SignAlgorithm::from_str(&zc.dnssec_algorithm).ok_or_else(|| {
        format!(
            "DNS zone '{}' has an unknown `dnssec_algorithm`: {}",
            zc.origin, zc.dnssec_algorithm
        )
    })
}

pub(crate) fn spawn_zsk_rollover(
    zones: Vec<(onetdns_proto::Name, std::path::PathBuf, SignAlgorithm)>,
    interval: u64,
    store: ZoneStoreHandle,
    reload: StoreReload,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<Option<std::thread::JoinHandle<()>>> {
    if interval == 0 || zones.is_empty() {
        return Ok(None);
    }
    let check = (interval / 100).clamp(1, 3600);
    std::thread::Builder::new()
        .name("zsk-rollover".into())
        .spawn(move || loop {
            if sleep_or_shutdown(check, &shutdown) {
                break;
            }
            // The step runs under the config write lock, since a config apply rebuilding the zones
            // reads these key files. A config apply that restarts this job holds the lock while it
            // waits for the job, so the job gives up its wait once told to stop.
            let Some(held) = config_write_lock().lock_unless(&shutdown) else {
                break;
            };
            if shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            let now = onetdns_core::unix_now();
            // A step the zones do not serve must not start the wait for the next one, so a reload
            // that fails undoes the steps saved here and the next check takes them again.
            let stepped: Vec<_> = zones
                .iter()
                .filter_map(|(origin, zsk, algorithm)| {
                    let (sp, state, key_backup) =
                        take_roll_step(origin, zsk, *algorithm, interval, now, &store)?;
                    Some((origin, zsk, sp, state, key_backup))
                })
                .collect();
            if stepped.is_empty() {
                continue;
            }
            match reload(&held) {
                Ok(()) => onetdns_core::info!(event = "dnssec.zsk_step_applied", zones = stepped.len(), "Advanced the ZSK rollover step and reloaded only the signing keys and DNS zones"),
                Err(error) => {
                    onetdns_core::error!(event = "dnssec.zsk_reload_failed", %error, "Could not serve the DNS zones with the new ZSK rollover step; undid the step to take it again at the next check");
                    for (origin, zsk, sp, state, key_backup) in stepped {
                        let undone = key_backup
                            .restore(zsk)
                            .and_then(|()| atomic_write_private(&sp, state.serialize().as_bytes()));
                        if let Err(e) = undone {
                            onetdns_core::error!(event = "dnssec.zsk_undo_failed", zone = %origin.to_ascii_lower(), error = %e, "Could not undo a ZSK rollover step the DNS zones do not serve");
                        }
                    }
                }
            }
        })
        .map(Some)
}

/// Saves the zone's next rollover step to its key and state files if one is due, and returns what
/// undoes it: the state file, the step before, and the key files before.
fn take_roll_step(
    origin: &onetdns_proto::Name,
    zsk: &std::path::Path,
    algorithm: SignAlgorithm,
    interval: u64,
    now: u64,
    store: &ZoneStoreHandle,
) -> Option<(std::path::PathBuf, rollover::RollState, RollKeyBackup)> {
    let sp = rollover::state_path(zsk);
    let stored = match read_text_limited(&sp, LOCAL_STATE_MAX_BYTES) {
        Ok(text) => match rollover::RollState::parse(&text) {
            Some(state) => Some(state),
            None => {
                onetdns_core::warn!(event = "dnssec.zsk_state_corrupt", zone = %origin.to_ascii_lower(), path = %sp.display(), "ZSK rollover state file is malformed; starting over from the first step");
                None
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            onetdns_core::warn!(event = "dnssec.zsk_state_read_failed", zone = %origin.to_ascii_lower(), path = %sp.display(), error = %e, "Could not read the ZSK rollover state file; starting over from the first step");
            None
        }
    };
    let state = match stored {
        Some(state) => state,
        None => {
            let state = rollover::RollState::stable(now);
            if let Err(e) = atomic_write_private(&sp, state.serialize().as_bytes()) {
                onetdns_core::error!(event = "dnssec.zsk_init_save_failed", zone = %origin.to_ascii_lower(), error = %e, "Could not save the initial ZSK rollover state; not starting the rollover");
                return None;
            }
            state
        }
    };
    // Only the wait before removing the old key depends on the zone's TTLs.
    let max_ttl = if state.phase == rollover::Phase::Activate {
        store
            .load()
            .zone_exact(origin)
            .and_then(|zone| zone.all_records().map(|record| record.ttl).max())
            .unwrap_or(0)
    } else {
        0
    };
    let timing = rollover::RollTiming::new(interval, onetdns_dnssec::sign::DNSKEY_TTL, max_ttl);
    let next_state = rollover::advance(state, now, timing)?;
    let key_backup = match RollKeyBackup::capture(zsk) {
        Ok(backup) => backup,
        Err(e) => {
            onetdns_core::error!(event = "dnssec.zsk_backup_failed", zone = %origin.to_ascii_lower(), error = %e, "Could not back up the ZSK file; postponing the rollover");
            return None;
        }
    };
    if !apply_roll_transition(origin, zsk, algorithm, state.phase, next_state.phase) {
        if let Err(rollback_err) = key_backup.restore(zsk) {
            onetdns_core::error!(event = "dnssec.zsk_restore_failed", zone = %origin.to_ascii_lower(), error = %rollback_err, "Could not restore the key files after a failed ZSK rollover");
        }
        return None;
    }
    if let Err(e) = atomic_write_private(&sp, next_state.serialize().as_bytes()) {
        if let Err(rollback_err) = key_backup.restore(zsk) {
            onetdns_core::error!(event = "dnssec.zsk_save_and_restore_failed", zone = %origin.to_ascii_lower(), error = %e, rollback_error = %rollback_err, "Saving ZSK state and restoring the keys both failed");
        } else {
            onetdns_core::error!(event = "dnssec.zsk_rolled_back", zone = %origin.to_ascii_lower(), error = %e, "Could not save ZSK rollover state; reverted the key change");
        }
        return None;
    }
    Some((sp, state, key_backup))
}

/// Only split-key signed zones roll. A changed zone list or period stops and joins the old job, then
/// starts a new one.
pub(crate) fn rollover_restart(
    jobs: Arc<JobGroup>,
    store: ZoneStoreHandle,
    reload: StoreReload,
) -> RestartHook {
    Arc::new(move |next: &Config| -> Result<(), String> {
        // A config apply calls this holding the config write lock, which the job may be waiting
        // for; told to stop and woken, it gives that wait up, so it can be joined.
        jobs.replace_all(None);
        config_write_lock().wake();
        let stop = jobs.restart();
        let zones = next
            .zones
            .iter()
            .filter(|zone| zone.dnssec_sign && zone_is_split_key(zone))
            .map(|zone| {
                let origin = onetdns_proto::Name::from_str(&zone.origin)
                    .map_err(|_| format!("Invalid DNS zone name: {}", zone.origin))?;
                Ok((origin, zsk_path_for(zone), key_algorithm(zone)?))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let thread = spawn_zsk_rollover(
            zones,
            next.dnssec_roll_interval_secs,
            store.clone(),
            reload.clone(),
            stop,
        )
        .map_err(|error| format!("Could not start the DNSSEC ZSK rollover thread: {error}"))?;
        if let Some(thread) = thread {
            jobs.keep("zsk-rollover", thread);
        }
        Ok(())
    })
}

/// Renews the signatures due in the signed zones once a day, before they expire.
pub(crate) fn spawn_resign_timer(
    zones: ZoneState,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("dnssec-resign".into())
        .spawn(move || {
            while !sleep_or_shutdown(86_400, &shutdown) {
                resign_zones(&zones);
            }
        })
}

/// Signs each signed zone that has signatures due again, under a new serial and reusing the others,
/// and saves it. A zone with none due stays under the serial its secondaries hold.
fn resign_zones(zones: &ZoneState) {
    let origins: Vec<onetdns_proto::Name> = zones
        .signers
        .load()
        .iter()
        .map(|(origin, _)| origin.clone())
        .collect();
    for origin in origins {
        // The zone and its keys are read under one lock. Read before it, the old content signed
        // again would overwrite a dynamic update, and old keys could sign a zone a config apply
        // replaced.
        let mut journals = zones.journal.lock_recover();
        let store = zones.store.load();
        let Some(zone) = store.zone_exact(&origin) else {
            continue;
        };
        let Some(ctx) = zones.signer_of(zone) else {
            continue;
        };
        let records = zone_records_without_closing_soa(zone);
        if ctx.sign_reusing(&records, &records).new_signatures == 0 {
            continue;
        }
        let resigned = zones.apply(&mut journals, zone, "dnssec resign");
        drop(journals);
        if let Err(error) = resigned {
            onetdns_core::error!(event = "dnssec.resign_failed", zone = %origin.to_ascii_lower(), %error, "DNSSEC re-signing failed; keeping the existing signatures");
        } else {
            onetdns_core::info!(event = "dnssec.resigned", zone = %origin.to_ascii_lower(), "Re-signed RRSIGs and bumped the zone serial");
        }
    }
}

/// Signed zones and their keys. Key rolls and config changes swap this one handle.
pub(crate) type SharedZoneSigners =
    Arc<onetdns_core::SnapshotCell<Vec<(onetdns_proto::Name, ZoneSigningCtx)>>>;

pub(crate) type ZoneStoreHandle = Arc<onetdns_core::SnapshotCell<onetdns_authority::ZoneStore>>;

/// Keys before the roll, restored on failure.
struct RollKeyBackup {
    active: FileBackup,
    next: FileBackup,
    prev: FileBackup,
}

impl RollKeyBackup {
    fn capture(zsk: &std::path::Path) -> std::io::Result<Self> {
        Ok(Self {
            active: FileBackup::capture(zsk, true)?,
            next: FileBackup::capture(&rollover::next_path(zsk), true)?,
            prev: FileBackup::capture(&rollover::prev_path(zsk), true)?,
        })
    }

    fn restore(&self, zsk: &std::path::Path) -> std::io::Result<()> {
        let next_path = rollover::next_path(zsk);
        let prev_path = rollover::prev_path(zsk);
        let paths = [
            (zsk, &self.active),
            (next_path.as_path(), &self.next),
            (prev_path.as_path(), &self.prev),
        ];
        let mut errors = Vec::new();
        for (path, backup) in paths {
            if let Err(e) = backup.restore(path) {
                errors.push(format!("{}: {e}", path.display()));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(std::io::Error::other(errors.join("; ")))
        }
    }
}

/// Advances a key roll one step. The new key must be published and waited on long enough before the
/// switch, or validation breaks. The new key keeps the zone's algorithm: a key of another algorithm
/// fails the load that would activate it.
fn apply_roll_transition(
    origin: &onetdns_proto::Name,
    zsk: &std::path::Path,
    algorithm: SignAlgorithm,
    from: rollover::Phase,
    to: rollover::Phase,
) -> bool {
    use rollover::Phase;
    let next = rollover::next_path(zsk);
    let prev = rollover::prev_path(zsk);
    match (from, to) {
        (Phase::Stable, Phase::Publish) => {
            match onetdns_dnssec::sign::ZoneSigner::generate_with(
                origin.clone(),
                random_seed(),
                algorithm,
            )
            .to_pkcs8_pem()
            {
                Some(pem) => match atomic_write_private(&next, pem.as_bytes()) {
                    Ok(()) => {
                        onetdns_core::info!(event = "dnssec.zsk_next_published", zone = %origin.to_ascii_lower(), "Pre-published the next ZSK");
                        true
                    }
                    Err(e) => {
                        onetdns_core::error!(event = "dnssec.zsk_next_save_failed", zone = %origin.to_ascii_lower(), error = %e, "Could not save the next ZSK; postponing the rollover");
                        false
                    }
                },
                None => {
                    onetdns_core::error!(event = "dnssec.zsk_next_encode_failed", zone = %origin.to_ascii_lower(), "Could not convert the new ZSK to PKCS#8; postponing the rollover");
                    false
                }
            }
        }
        (Phase::Publish, Phase::Activate) => {
            // Both keys moved before a stop kept the state from being saved.
            if !next.exists() && prev.exists() {
                onetdns_core::info!(event = "dnssec.zsk_activated", zone = %origin.to_ascii_lower(), "The new ZSK was already active; saving the rollover state");
                return true;
            }
            if !next.exists() {
                onetdns_core::warn!(event = "dnssec.zsk_promote_no_next", zone = %origin.to_ascii_lower(), "No .next key; postponing ZSK promotion");
                return false;
            }
            if let Err(e) = replace_file(zsk, &prev) {
                onetdns_core::error!(event = "dnssec.zsk_prev_move_failed", error = %e, "Could not move the current ZSK to the .prev file");
                return false;
            }
            if let Err(e) = replace_file(&next, zsk) {
                onetdns_core::error!(event = "dnssec.zsk_promote_failed", error = %e, "Could not promote the .next key to the active ZSK; keeping the previous key");
                if let Err(rollback_err) = replace_file(&prev, zsk) {
                    onetdns_core::error!(event = "dnssec.zsk_revert_failed", error = %rollback_err, "Could not immediately restore the current ZSK");
                }
                return false;
            }
            onetdns_core::info!(event = "dnssec.zsk_activated", zone = %origin.to_ascii_lower(), "Activated the new ZSK");
            true
        }
        (Phase::Activate, Phase::Stable) => {
            if let Err(e) = std::fs::remove_file(&prev) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    onetdns_core::error!(event = "dnssec.zsk_retire_failed", error = %e, "Could not retire the previous ZSK; postponing the move to steady state");
                    return false;
                }
            }
            onetdns_core::info!(event = "dnssec.zsk_retired", zone = %origin.to_ascii_lower(), "Retired the previous ZSK; rollover reached steady state");
            true
        }
        _ => {
            onetdns_core::error!(event = "dnssec.zsk_phase_unexpected", zone = %origin.to_ascii_lower(), from = ?from, to = ?to, "ZSK rollover step is out of order; skipping this transition");
            false
        }
    }
}

#[derive(Clone)]
pub(crate) struct ZoneSigningCtx {
    pub(crate) signer: Arc<onetdns_dnssec::sign::ZoneSigner>,
    mode: onetdns_dnssec::sign::DenialMode,
}

impl ZoneSigningCtx {
    /// Whether `other` signs as this does: the same keys published, the same one in use and the
    /// same denial.
    pub(crate) fn signs_like(&self, other: &Self) -> bool {
        self.mode == other.mode && self.signer.dnskeys() == other.signer.dnskeys()
    }

    /// Logs the DS the parent zone needs for a zone these keys sign.
    pub(crate) fn log_signed(&self) {
        let Some(ds) = self.signer.ds() else {
            return;
        };
        let zone = self.signer.owner.to_ascii_lower();
        let kind = if self.signer.is_split() {
            "separate KSK/ZSK"
        } else {
            "CSK"
        };
        onetdns_core::info!(
            event = "dnssec.zone_signed",
            zone = %zone,
            ds = %ds_record_text(&zone, &ds),
            mode = kind,
            "DNSSEC signing finished; register the DS record shown here with the parent zone"
        );
    }

    /// Reuses signatures from `previous`, which must be records this server signed; signatures from
    /// elsewhere would go out unverified.
    pub(crate) fn sign_reusing(
        &self,
        records: &[onetdns_proto::Record],
        previous: &[onetdns_proto::Record],
    ) -> onetdns_dnssec::sign::Signed {
        onetdns_dnssec::sign::sign_zone_reusing(
            records,
            &self.signer,
            onetdns_core::unix_now(),
            &self.mode,
            previous,
        )
    }

    #[cfg(test)]
    /// NSEC denial with a generated key.
    pub(crate) fn nsec(signer: onetdns_dnssec::sign::ZoneSigner) -> Self {
        Self {
            signer: Arc::new(signer),
            mode: onetdns_dnssec::sign::DenialMode::Nsec,
        }
    }
}

fn random_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    onetdns_tls::sys::fill_random(&mut s);
    s
}

/// `algorithm` applies only to a new key; an existing file carries its own.
fn load_or_create_key_pem(
    path: &std::path::Path,
    label: &str,
    algorithm: SignAlgorithm,
) -> Result<Zeroizing<String>, String> {
    match read_regular_text(path) {
        Ok(pem) => return Ok(Zeroizing::new(pem)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "Could not read {label} DNSSEC key '{}': {error}",
                path.display()
            ));
        }
    }
    let s = onetdns_dnssec::sign::ZoneSigner::generate_with(
        onetdns_proto::Name::root(),
        random_seed(),
        algorithm,
    );
    let pem = s
        .to_pkcs8_pem()
        .ok_or_else(|| format!("Could not convert the {label} DNSSEC key to PKCS#8"))?;
    if let Err(e) = atomic_write_private(path, pem.as_bytes()) {
        return Err(format!(
            "Could not save {label} DNSSEC key '{}': {e}",
            path.display()
        ));
    }
    onetdns_core::info!(event = "dnssec.key_created", key_role = label, path = %path.display(), key_algorithm = algorithm.number(), "Generated and saved DNSSEC signing keys");
    Ok(pem)
}

/// The active ZSK at `path`, a new one only for a zone that has no ZSK yet. A promotion stopped
/// between its moves is put back first ([`rollover::recover_promotion`]); any other missing active
/// key beside a rollover key is refused: a new key would sign with what no validator has seen, and
/// the old one would hide that the active key was lost.
fn load_active_zsk(
    path: &std::path::Path,
    algorithm: SignAlgorithm,
) -> Result<Zeroizing<String>, String> {
    if rollover::recover_promotion(path).map_err(|e| {
        format!(
            "Could not put back the active ZSK '{}' that a stopped rollover moved: {e}",
            path.display()
        )
    })? {
        onetdns_core::warn!(event = "dnssec.zsk_promotion_recovered", path = %path.display(), "Put back the active ZSK that a stopped rollover had moved aside; the rollover resumes from the published key");
    }
    let rolling = [rollover::next_path(path), rollover::prev_path(path)];
    if !path.exists() && rolling.iter().any(|slot| slot.exists()) {
        return Err(format!(
            "The active ZSK '{}' is missing while its rollover keys exist; restore the active key rather than start with a new one",
            path.display()
        ));
    }
    load_or_create_key_pem(path, "ZSK", algorithm)
}

/// Whether `key` is not yet in the DNSKEY set of `active` and `published`. Different keys can share
/// a key tag, so only the same key is already there.
fn is_new_key(
    key: &onetdns_dnssec::Dnskey,
    active: &onetdns_dnssec::Dnskey,
    published: &[onetdns_dnssec::Dnskey],
) -> bool {
    key != active && !published.contains(key)
}

pub(crate) fn load_zone_signer(zc: &onetdns_config::ZoneConfig) -> Result<ZoneSigningCtx, String> {
    use onetdns_dnssec::sign::{DenialMode, Nsec3Params, ZoneSigner};
    let origin = onetdns_proto::Name::from_str(&zc.origin)
        .map_err(|_| format!("Invalid DNS zone name: {}", zc.origin))?;
    let base = zc.file.clone().unwrap_or_default();
    let zsk_path = zc
        .dnssec_key
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from(format!("{}.key", base.display())));
    let algorithm = key_algorithm(zc)?;
    let zsk_pem = load_active_zsk(&zsk_path, algorithm)?;

    let ksk_path = zc
        .dnssec_ksk
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from(format!("{}.ksk", base.display())));
    let split = zc.dnssec_ksk.is_some() || ksk_path.exists();
    let signer = if split {
        let ksk_pem = load_or_create_key_pem(&ksk_path, "KSK", algorithm)?;
        ZoneSigner::from_pkcs8_pems(zsk_pem.as_str(), Some(ksk_pem.as_str()), origin.clone())
            .ok_or_else(|| format!("DNS zone '{}' has a malformed ZSK or KSK", zc.origin))?
    } else {
        ZoneSigner::from_pkcs8_pem(zsk_pem.as_str(), origin.clone())
            .ok_or_else(|| format!("DNS zone '{}' has a malformed ZSK", zc.origin))?
    };

    if signer.algorithm() != algorithm {
        return Err(format!(
            "The stored key for DNS zone '{}' uses algorithm {}, but `dnssec_algorithm` is {}. Move the key files or change the setting to match",
            zc.origin,
            signer.algorithm().number(),
            algorithm.number()
        ));
    }

    let mut published: Vec<onetdns_dnssec::Dnskey> = Vec::new();
    let active = signer.dnskey();
    let mut add = |pem: &str, label: &str| -> Result<(), String> {
        if let Some(dk) = onetdns_dnssec::sign::zsk_dnskey_from_pkcs8_pem(pem) {
            if is_new_key(&dk, &active, &published) {
                onetdns_core::info!(event = "dnssec.additional_zsk_published", zone = %zc.origin, key_tag = dk.key_tag(), key_source = label, "Published an additional ZSK in DNSKEY responses");
                published.push(dk);
            }
            Ok(())
        } else {
            Err(format!(
                "DNS zone '{}' has a malformed additional ZSK: {label}",
                zc.origin
            ))
        }
    };
    if let Some(next_path) = &zc.dnssec_key_next {
        let pem = Zeroizing::new(read_regular_text(next_path).map_err(|error| {
            format!(
                "Could not read the next ZSK '{}': {error}",
                next_path.display()
            )
        })?);
        add(pem.as_str(), "pre-published next ZSK (dnssec_key_next)")?;
    }
    for slot in [
        rollover::next_path(&zsk_path),
        rollover::prev_path(&zsk_path),
    ] {
        match read_regular_text(&slot) {
            Ok(pem) => {
                let pem = Zeroizing::new(pem);
                add(pem.as_str(), "rollover slot key published in DNSKEY")?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "Could not read the rollover ZSK '{}': {error}",
                    slot.display()
                ));
            }
        }
    }
    let signer = if published.is_empty() {
        signer
    } else {
        signer.with_published_keys(published)
    };
    let mode = if zc.dnssec_nsec3 {
        DenialMode::Nsec3(Nsec3Params {
            iterations: zc.dnssec_nsec3_iterations,
            salt: Vec::new(),
        })
    } else {
        DenialMode::Nsec
    };
    Ok(ZoneSigningCtx {
        signer: Arc::new(signer),
        mode,
    })
}

/// The DS as a zone file line, as the parent zone takes it.
pub(super) fn ds_record_text(zone: &str, ds: &onetdns_dnssec::Ds) -> String {
    format!(
        "{zone} IN DS {} {} {} {}",
        ds.key_tag,
        ds.algorithm,
        ds.digest_type,
        onetdns_core::to_hex(&ds.digest).to_uppercase()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;

    #[test]
    /// A step the zones never served would still start the wait for the next one, so the old key
    /// would leave the DNSKEY set before validators saw the new one sign.
    fn a_rollover_step_the_zones_could_not_serve_is_undone_and_taken_again() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let dir = ScratchDir::new();
        let origin = onetdns_proto::Name::from_str("undo.test").unwrap();
        let zsk = dir.join("undo.test.zone.key");
        let key = |seed| {
            onetdns_dnssec::sign::ZoneSigner::generate(origin.clone(), [seed; 32])
                .to_pkcs8_pem()
                .unwrap()
        };
        let (active, next) = (key(3), key(4));
        std::fs::write(&zsk, active.as_bytes()).unwrap();
        std::fs::write(rollover::next_path(&zsk), next.as_bytes()).unwrap();
        // Published long enough ago that the first check makes the next key the active one.
        let state = rollover::state_path(&zsk);
        let published = rollover::RollState {
            phase: rollover::Phase::Publish,
            since: 0,
        };
        std::fs::write(&state, published.serialize()).unwrap();

        // What each reload is asked to serve: the active key, the retired one and the step.
        let (seen, reloads) = std::sync::mpsc::channel();
        let attempts = Arc::new(AtomicUsize::new(0));
        let reload: StoreReload = {
            let (zsk, state, attempts) = (zsk.clone(), state.clone(), attempts.clone());
            Arc::new(move |_held: &crate::config::ConfigWriteGuard<'_>| {
                let step = std::fs::read_to_string(&state)
                    .ok()
                    .and_then(|text| rollover::RollState::parse(&text));
                let _ = seen.send((
                    std::fs::read(&zsk).ok(),
                    std::fs::read(rollover::prev_path(&zsk)).ok(),
                    step.map(|step| step.phase),
                ));
                if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err("시험용 실패".to_string())
                } else {
                    Ok(())
                }
            })
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread = spawn_zsk_rollover(
            vec![(origin, zsk.clone(), SignAlgorithm::default())],
            100,
            Arc::new(onetdns_core::SnapshotCell::new(Arc::new(
                onetdns_authority::ZoneStore::default(),
            ))),
            reload,
            shutdown.clone(),
        )
        .unwrap()
        .unwrap();
        let wait = std::time::Duration::from_secs(30);
        let failed = reloads.recv_timeout(wait).unwrap();
        let served = reloads
            .recv_timeout(wait)
            .expect("재적재에 실패한 단계를 다시 하지 않았습니다");
        crate::threads::raise(&shutdown);
        thread.join().unwrap();

        let activated = (
            Some(next.as_bytes().to_vec()),
            Some(active.as_bytes().to_vec()),
            Some(rollover::Phase::Activate),
        );
        assert_eq!(failed, activated);
        assert_eq!(
            served, activated,
            "실패한 단계를 되돌리지 않고 이어 갔습니다"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[test]
    /// A config apply restarts this job while it holds the config write lock, and waits for the
    /// old job to end. A generation ending under a config apply stops the job without waking it.
    fn a_rollover_told_to_stop_while_waiting_for_the_config_lock_ends_without_a_step() {
        use std::time::{Duration, Instant};

        let dir = ScratchDir::new();
        let origin = onetdns_proto::Name::from_str("held.test").unwrap();
        let zsk = dir.join("held.test.zone.key");
        let key = |seed| {
            onetdns_dnssec::sign::ZoneSigner::generate(origin.clone(), [seed; 32])
                .to_pkcs8_pem()
                .unwrap()
        };
        let (active, next) = (key(5), key(6));
        std::fs::write(&zsk, active.as_bytes()).unwrap();
        std::fs::write(rollover::next_path(&zsk), next.as_bytes()).unwrap();
        let published = rollover::RollState {
            phase: rollover::Phase::Publish,
            since: 0,
        };
        std::fs::write(rollover::state_path(&zsk), published.serialize()).unwrap();
        let cfg = Config {
            zones: vec![onetdns_config::ZoneConfig {
                origin: "held.test".to_string(),
                file: Some(dir.join("held.test.zone")),
                dnssec_sign: true,
                dnssec_ksk: Some(dir.join("held.test.zone.ksk")),
                ..Default::default()
            }],
            dnssec_roll_interval_secs: 100,
            ..Config::default()
        };
        let jobs = Arc::new(JobGroup::default());
        let reload: StoreReload = Arc::new(|_held: &crate::config::ConfigWriteGuard<'_>| Ok(()));
        let restart = rollover_restart(
            jobs.clone(),
            Arc::new(onetdns_core::SnapshotCell::new(Arc::new(
                onetdns_authority::ZoneStore::default(),
            ))),
            reload,
        );
        restart(&cfg).unwrap();

        let held = config_write_lock().lock();
        // The job checks after a second, then waits for the lock.
        std::thread::sleep(Duration::from_millis(1500));
        let applying = {
            let (restart, cfg) = (restart.clone(), cfg.clone());
            std::thread::spawn(move || restart(&cfg))
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !applying.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let restarted = applying.is_finished();
        let untouched_while_held = std::fs::read(&zsk).unwrap() == active.as_bytes();
        // The job the restart started waits for the lock in turn.
        std::thread::sleep(Duration::from_millis(1500));
        jobs.replace_all(None);
        drop(held);
        jobs.retire_all();
        applying.join().unwrap().unwrap();
        assert!(
            restarted,
            "설정 쓰기 잠금을 쥔 설정 적용이 그 잠금을 기다리는 교체 작업을 기다렸습니다"
        );
        assert!(
            untouched_while_held,
            "다른 쪽이 설정 쓰기 잠금을 쥔 동안 교체 작업이 키를 바꿨습니다"
        );
        assert_eq!(
            std::fs::read(&zsk).unwrap(),
            active.as_bytes(),
            "멈추라는 신호를 받은 교체 작업이 잠금을 얻은 뒤 단계를 밟았습니다"
        );
    }

    #[test]
    /// A next key of another algorithm would fail the load that activates it.
    fn the_next_zsk_keeps_the_zone_algorithm() {
        let dir = ScratchDir::new();
        let origin = onetdns_proto::Name::from_str("alg.test").unwrap();
        let zsk = dir.join("alg.test.zone.key");
        for algorithm in [
            SignAlgorithm::EcdsaP256,
            SignAlgorithm::Ed25519,
            SignAlgorithm::MlDsa44,
        ] {
            assert!(apply_roll_transition(
                &origin,
                &zsk,
                algorithm,
                rollover::Phase::Stable,
                rollover::Phase::Publish,
            ));
            let pem = std::fs::read_to_string(rollover::next_path(&zsk)).unwrap();
            let next =
                onetdns_dnssec::sign::ZoneSigner::from_pkcs8_pem(&pem, origin.clone()).unwrap();
            assert_eq!(
                next.algorithm(),
                algorithm,
                "다음 ZSK 의 알고리즘이 영역과 달라졌습니다"
            );
        }
    }

    #[test]
    /// A zone a rebuild keeps must be what these keys would sign now.
    fn signing_alike_needs_the_same_keys_in_the_same_roles_and_the_same_denial() {
        use onetdns_dnssec::sign::{DenialMode, ZoneSigner};

        let origin = onetdns_proto::Name::from_str("alike.test").unwrap();
        let ctx = |active: u8, published: u8, mode| {
            let extra = ZoneSigner::generate(origin.clone(), [published; 32]).dnskey();
            let signer = ZoneSigner::generate(origin.clone(), [active; 32]);
            ZoneSigningCtx {
                signer: Arc::new(signer.with_published_keys(vec![extra])),
                mode,
            }
        };
        let usual = ctx(1, 2, DenialMode::Nsec);
        assert!(usual.signs_like(&ctx(1, 2, DenialMode::Nsec)));
        assert!(
            !usual.signs_like(&ctx(2, 1, DenialMode::Nsec)),
            "서명에 쓰는 키가 바뀐 것을 보지 못했습니다"
        );
        assert!(
            !usual.signs_like(&ctx(1, 3, DenialMode::Nsec)),
            "공개한 키가 바뀐 것을 보지 못했습니다"
        );
        assert!(
            !usual.signs_like(&ctx(1, 2, DenialMode::Nsec3(Default::default()))),
            "부재 증명이 바뀐 것을 보지 못했습니다"
        );
    }

    #[test]
    /// A new serial has every secondary transfer the zone, so one goes out only when signatures are
    /// due. It is saved to the zone's own file: in memory only, a restart would go back.
    fn resigning_renews_and_saves_only_a_zone_with_signatures_due() {
        let dir = ScratchDir::new();
        let signed = |origin: &str, seconds_ago: u64| {
            let file = dir.join(format!("{origin}.zone"));
            let text = crate::zones::testing::tiny_zone_text(origin, 1);
            std::fs::write(&file, &text).unwrap();
            let name = onetdns_proto::Name::from_str(origin).unwrap();
            let signer = onetdns_dnssec::sign::ZoneSigner::generate(name.clone(), [5; 32]);
            let records = onetdns_dnssec::sign::sign_zone_with(
                &zone_records_without_closing_soa(
                    &onetdns_authority::parse_zone(&text, origin).unwrap(),
                ),
                &signer,
                onetdns_core::unix_now() - seconds_ago,
                &onetdns_dnssec::sign::DenialMode::Nsec,
            );
            let zone = crate::zones::testing::kept_in(
                onetdns_authority::Zone::from_records(records).unwrap(),
                &file,
            )
            .with_source_digest(onetdns_authority::source::SourceDigest::of(text.as_bytes()));
            (zone, (name, ZoneSigningCtx::nsec(signer)), file)
        };
        // A signature is valid 14 days and renewed in its last quarter.
        let (due, due_keys, due_file) = signed("due.test", 13 * 86_400);
        let (fresh, fresh_keys, fresh_file) = signed("fresh.test", 86_400);
        let zones = crate::zones::testing::serving(
            onetdns_authority::ZoneStore::from_iter([due, fresh]),
            crate::zones::CatalogSerials::beside(None),
        );
        zones.signers.store(Arc::new(vec![due_keys, fresh_keys]));

        resign_zones(&zones);
        let serial = |origin: &str, file: &std::path::Path| {
            let saved = std::fs::read_to_string(file).unwrap();
            let saved = onetdns_authority::parse_zone(&saved, origin).unwrap();
            let store = zones.store.load();
            let served = store.zone_exact(saved.origin()).unwrap();
            (served.soa().serial, saved.soa().serial)
        };
        assert_eq!(serial("due.test", &due_file), (2, 2));
        assert_eq!(serial("fresh.test", &fresh_file), (1, 1));
        assert_eq!(zones.notify.queued(), [("due.test".to_string(), 2)]);
    }

    #[test]
    /// The keys are those of the zone the config names, and a config apply may have replaced it
    /// with one from a source.
    fn resigning_leaves_a_zone_the_keys_are_not_for() {
        let origin = onetdns_proto::Name::from_str("taken.test").unwrap();
        let zones = crate::zones::testing::serving(
            onetdns_authority::ZoneStore::from_iter([crate::zones::testing::tiny_zone(
                "taken.test",
                1,
            )
            .with_source_name("dir:zones".into())]),
            crate::zones::CatalogSerials::beside(None),
        );
        let signer = onetdns_dnssec::sign::ZoneSigner::generate(origin.clone(), [5; 32]);
        zones.signers.store(Arc::new(vec![(
            origin.clone(),
            ZoneSigningCtx::nsec(signer),
        )]));
        resign_zones(&zones);
        let store = zones.store.load();
        let zone = store.zone_exact(&origin).unwrap();
        assert_eq!(zone.soa().serial, 1);
        assert!(!crate::zones::has_apex_dnskey(&zone.axfr_records()));
    }

    #[test]
    /// The parent rejects a DS whose algorithm is not the key's, and the zone then fails validation.
    fn the_logged_ds_names_the_algorithm_of_the_key() {
        let origin = onetdns_proto::Name::from_str("example.test").unwrap();
        for algorithm in [
            SignAlgorithm::EcdsaP256,
            SignAlgorithm::Ed25519,
            SignAlgorithm::MlDsa44,
        ] {
            let signer = onetdns_dnssec::sign::ZoneSigner::generate_with(
                origin.clone(),
                random_seed(),
                algorithm,
            );
            let ds = signer.ds().unwrap();
            let fields: Vec<String> = ds_record_text("example.test", &ds)
                .split(' ')
                .map(str::to_string)
                .collect();
            assert_eq!(
                fields[..6],
                [
                    "example.test".to_string(),
                    "IN".to_string(),
                    "DS".to_string(),
                    ds.key_tag.to_string(),
                    algorithm.number().to_string(),
                    "2".to_string()
                ],
                "DS 의 알고리즘 번호가 키와 달라졌습니다"
            );
            assert_eq!(fields[6], onetdns_core::to_hex(&ds.digest).to_uppercase());
        }
    }

    #[test]
    /// A new key would change every signature.
    fn unreadable_dnssec_key_is_not_silently_replaced() {
        let dir = ScratchDir::new();
        let path = dir.join("binary-key");
        std::fs::write(&path, [0xff; 64]).unwrap();

        assert!(load_or_create_key_pem(&path, "test key", Default::default()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), [0xff; 64]);
    }

    /// A signed zone in `dir`, with the path of its active ZSK.
    fn rolled_zone(dir: &ScratchDir) -> (onetdns_config::ZoneConfig, std::path::PathBuf) {
        let file = dir.join("roll.test.zone");
        let zsk = dir.join("roll.test.zone.key");
        let config = onetdns_config::ZoneConfig {
            origin: "roll.test".to_string(),
            file: Some(file),
            dnssec_sign: true,
            ..Default::default()
        };
        (config, zsk)
    }

    fn key_pem(seed: u8, algorithm: SignAlgorithm) -> String {
        let signer = onetdns_dnssec::sign::ZoneSigner::generate_with(
            onetdns_proto::Name::root(),
            [seed; 32],
            algorithm,
        );
        signer.to_pkcs8_pem().unwrap().to_string()
    }

    fn save_phase(zsk: &std::path::Path, phase: rollover::Phase) {
        let state = rollover::RollState { phase, since: 0 };
        std::fs::write(rollover::state_path(zsk), state.serialize()).unwrap();
    }

    #[test]
    fn a_promotion_stopped_between_its_moves_resumes_with_the_key_it_had() {
        let dir = ScratchDir::new();
        let (config, zsk) = rolled_zone(&dir);
        let algorithm = key_algorithm(&config).unwrap();
        let active = key_pem(1, algorithm);
        // The active key moved aside, the next one not yet moved in.
        std::fs::write(rollover::prev_path(&zsk), &active).unwrap();
        std::fs::write(rollover::next_path(&zsk), key_pem(2, algorithm)).unwrap();
        save_phase(&zsk, rollover::Phase::Publish);
        load_zone_signer(&config).unwrap();
        assert_eq!(
            std::fs::read_to_string(&zsk).unwrap(),
            active,
            "승격이 멈춘 뒤 시작하면서 활성 ZSK 를 되돌리지 않고 새 키를 만들었습니다"
        );
    }

    #[test]
    /// A finished promotion leaves the old key in `.prev` too; putting it back for a lost active
    /// key would sign with it again and use up the copy the operator restores from.
    fn a_lost_active_zsk_is_refused_unless_a_promotion_stopped_between_its_moves() {
        let cases = [
            (false, Some(rollover::Phase::Activate)),
            (false, Some(rollover::Phase::Publish)),
            (true, Some(rollover::Phase::Activate)),
            (true, None),
        ];
        for (next, phase) in cases {
            let dir = ScratchDir::new();
            let (config, zsk) = rolled_zone(&dir);
            let algorithm = key_algorithm(&config).unwrap();
            let old = key_pem(1, algorithm);
            std::fs::write(rollover::prev_path(&zsk), &old).unwrap();
            if next {
                std::fs::write(rollover::next_path(&zsk), key_pem(2, algorithm)).unwrap();
            }
            if let Some(phase) = phase {
                save_phase(&zsk, phase);
            }
            assert!(
                load_active_zsk(&zsk, algorithm).is_err(),
                "활성 ZSK 를 잃은 영역을 그대로 시작했습니다: .next {next}, 단계 {phase:?}"
            );
            assert!(
                !zsk.exists(),
                "끝난 승격의 이전 키를 활성 ZSK 로 되돌렸습니다: .next {next}, 단계 {phase:?}"
            );
            assert_eq!(
                std::fs::read_to_string(rollover::prev_path(&zsk)).unwrap(),
                old
            );
        }
    }

    #[test]
    fn a_missing_active_zsk_beside_a_rollover_key_is_not_replaced() {
        let dir = ScratchDir::new();
        let (config, zsk) = rolled_zone(&dir);
        let algorithm = key_algorithm(&config).unwrap();
        std::fs::write(rollover::next_path(&zsk), key_pem(2, algorithm)).unwrap();
        assert!(load_zone_signer(&config).is_err());
        assert!(
            !zsk.exists(),
            "교체 중인 영역에 활성 ZSK 를 새로 만들었습니다"
        );
    }

    #[test]
    fn a_promotion_stopped_before_saving_its_state_still_activates() {
        let dir = ScratchDir::new();
        let origin = onetdns_proto::Name::from_str("roll.test").unwrap();
        let zsk = dir.join("roll.test.zone.key");
        let algorithm = SignAlgorithm::default();
        // Both keys moved: the new one is active and the old one waits in `.prev`.
        std::fs::write(&zsk, key_pem(2, algorithm)).unwrap();
        std::fs::write(rollover::prev_path(&zsk), key_pem(1, algorithm)).unwrap();
        assert!(
            apply_roll_transition(
                &origin,
                &zsk,
                algorithm,
                rollover::Phase::Publish,
                rollover::Phase::Activate,
            ),
            "두 키를 옮긴 뒤 멈춘 승격이 다음 단계로 넘어가지 못합니다"
        );
    }

    #[test]
    fn different_keys_that_share_a_tag_are_both_published() {
        let key = |public_key: Vec<u8>| onetdns_dnssec::Dnskey {
            flags: 256,
            protocol: 3,
            algorithm: 13,
            public_key,
        };
        let (active, next) = (key(vec![1, 0, 0, 0]), key(vec![0, 0, 1, 0]));
        assert_eq!(active.key_tag(), next.key_tag());
        assert!(
            is_new_key(&next, &active, &[]),
            "키 태그만 같은 다른 키를 이미 게시한 키로 보았습니다"
        );
        assert!(!is_new_key(&active.clone(), &active, &[]));
    }
}
