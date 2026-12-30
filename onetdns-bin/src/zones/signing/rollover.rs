//! ZSK rollover: the next key is published so validators see it, the zone is signed with it, and
//! the old key is dropped, with a wait after each. Skipping a wait fails validation in between: a
//! validator with only the old key cached cannot check the new signatures.
//!
//! A step changes the key files, the zones are served with them, and the state is saved last. One
//! that stops or fails on the way is found in the key files and finished at the next check: the
//! wait before it is over, so serving it early does no harm.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use onetdns_config::Config;
use onetdns_core::fs::{read_regular_text, read_text_limited};
use onetdns_core::unix_now;
use onetdns_dnssec::sign::{SignAlgorithm, ZoneSigner};
use onetdns_proto::Name;
use zeroize::Zeroizing;

use super::{key_algorithm, new_key_pem, zone_is_split_key, zsk_path_for, ZoneStoreHandle};
use crate::atomic_file::{atomic_write_private, replace_file};
use crate::config::{config_write_lock, StagedRestart, Start};
use crate::threads::{sleep_or_shutdown, JobGroup, ReadyThread};
use crate::zones::StoreReload;
use crate::LOCAL_STATE_MAX_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Stable,
    /// The next key is published; waiting for it to reach validators.
    Publish,
    /// Signing with the new key; the old one stays published.
    Activate,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Phase::Stable => "stable",
            Phase::Publish => "publish",
            Phase::Activate => "activate",
        }
    }

    fn from_str(s: &str) -> Option<Phase> {
        match s {
            "stable" => Some(Phase::Stable),
            "publish" => Some(Phase::Publish),
            "activate" => Some(Phase::Activate),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RollState {
    pub(super) phase: Phase,
    /// When the zones were first served in this phase.
    pub(super) since: u64,
    /// The zone's longest TTL when this phase or an earlier one of the roll began. What the old
    /// key signed may stay cached that long, however low the TTLs are by now.
    pub(super) ttl: u32,
}

impl RollState {
    /// A `name value` line each. A reader skips names it does not know, so a release adds values
    /// without changing what earlier ones read.
    pub(super) fn serialize(&self) -> String {
        format!(
            "phase {}\nsince {}\nttl {}\n",
            self.phase.as_str(),
            self.since,
            self.ttl
        )
    }

    /// None when a known value is missing, repeated, or does not read.
    fn parse(s: &str) -> Option<RollState> {
        let (mut phase, mut since, mut ttl) = (None, None, None);
        for line in s.lines() {
            let (name, value) = line.split_once(' ')?;
            let repeated = match name {
                "phase" => phase.replace(Phase::from_str(value)?).is_some(),
                "since" => since.replace(number(value)?).is_some(),
                "ttl" => ttl.replace(number(value)?).is_some(),
                _ => false,
            };
            if repeated {
                return None;
            }
        }
        Some(RollState {
            phase: phase?,
            since: since?,
            ttl: ttl?,
        })
    }

    /// How long this phase lasts. However short the interval, the new key stays published for as
    /// long as a DNSKEY set without it may be cached, and the old one for as long as what it
    /// signed may be.
    fn wait(&self, interval: u64) -> u64 {
        match self.phase {
            Phase::Stable => interval,
            Phase::Publish => (interval / 24).max(u64::from(self.ttl)),
            Phase::Activate => (interval / 12).max(u64::from(self.ttl)),
        }
    }
}

/// Digits only; `parse` alone also takes a sign.
fn number<T: std::str::FromStr>(value: &str) -> Option<T> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub(super) fn next_path(active: &Path) -> PathBuf {
    with_ext(active, "next")
}

/// Holds the old key while it must stay published.
pub(super) fn prev_path(active: &Path) -> PathBuf {
    with_ext(active, "prev")
}

pub(super) fn state_path(active: &Path) -> PathBuf {
    with_ext(active, "roll")
}

fn with_ext(p: &Path, ext: &str) -> PathBuf {
    let mut s = p.as_os_str().to_os_string();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

/// Puts the active key back when a promotion stopped between its two moves: the active key in the
/// `.prev` slot, the `.next` one not yet moved in, and the saved state still at publish, so the
/// roll resumes from there. True when it put the key back.
pub(super) fn recover_promotion(active: &Path) -> std::io::Result<bool> {
    let missing = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    };
    let prev = prev_path(active);
    if !missing(active)? || missing(&prev)? || missing(&next_path(active))? {
        return Ok(false);
    }
    let saved = match read_text_limited(&state_path(active), LOCAL_STATE_MAX_BYTES) {
        Ok(text) => RollState::parse(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if saved.map(|state| state.phase) != Some(Phase::Publish) {
        return Ok(false);
    }
    replace_file(&prev, active)?;
    Ok(true)
}

/// A zone whose ZSK rolls.
struct RollingZone {
    origin: Name,
    /// The active key. The next and old ones and the state are kept beside it.
    zsk: PathBuf,
    /// The zone's: a key of another algorithm would fail the load that signs with it.
    algorithm: SignAlgorithm,
}

impl RollingZone {
    /// The phase to serve now, with the TTL to save for it, if the wait before it is over. The key
    /// files then hold that phase.
    fn take_step(
        &self,
        interval: u64,
        store: &ZoneStoreHandle,
    ) -> Result<Option<(Phase, u32)>, String> {
        let now = unix_now();
        let Some(state) = self.saved_state()? else {
            self.save(RollState {
                phase: Phase::Stable,
                since: now,
                ttl: self.longest_ttl(store),
            })?;
            return Ok(None);
        };
        if now.saturating_sub(state.since) < state.wait(interval) {
            return Ok(None);
        }
        let phase = match state.phase {
            Phase::Stable => self.publish(),
            Phase::Publish => self.activate(),
            Phase::Activate => self.retire(),
        }?;
        let ttl = self.longest_ttl(store);
        // From stable on, every signature is by the key the next roll replaces.
        let earlier = if phase == Phase::Stable { 0 } else { state.ttl };
        Ok(Some((phase, ttl.max(earlier))))
    }

    /// Puts a new key in the `.next` slot unless it already holds one the zone can sign with.
    fn publish(&self) -> Result<Phase, String> {
        let next = next_path(&self.zsk);
        if !self.holds_key(&next)? {
            let pem = new_key_pem(self.algorithm)?;
            atomic_write_private(&next, pem.as_bytes())
                .map_err(|e| format!("Could not save the next ZSK '{}': {e}", next.display()))?;
        }
        Ok(Phase::Publish)
    }

    /// Moves the active key to the `.prev` slot and the next one in its place.
    fn activate(&self) -> Result<Phase, String> {
        let (next, prev) = (next_path(&self.zsk), prev_path(&self.zsk));
        recover_promotion(&self.zsk)
            .map_err(|e| format!("Could not put back the active ZSK: {e}"))?;
        // An earlier check moved both.
        if !next.exists() && prev.exists() {
            return Ok(Phase::Activate);
        }
        // Lost since it was published. Another key needs the whole wait.
        if !self.holds_key(&next)? {
            return self.publish();
        }
        let moved = replace_file(&self.zsk, &prev).and_then(|()| replace_file(&next, &self.zsk));
        moved.map_err(|e| match recover_promotion(&self.zsk) {
            Ok(_) => format!("Could not move the next ZSK into use: {e}"),
            Err(back) => format!(
                "Could not move the next ZSK into use: {e}; putting the active one back also failed: {back}"
            ),
        })?;
        Ok(Phase::Activate)
    }

    fn retire(&self) -> Result<Phase, String> {
        match std::fs::remove_file(prev_path(&self.zsk)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("Could not remove the old ZSK: {e}"))
            }
            _ => Ok(Phase::Stable),
        }
    }

    /// Whether `slot` holds a key the zone can sign with.
    fn holds_key(&self, slot: &Path) -> Result<bool, String> {
        match read_regular_text(slot) {
            Ok(pem) => {
                let key = ZoneSigner::from_pkcs8_pem(&Zeroizing::new(pem), self.origin.clone());
                Ok(key.is_some_and(|key| key.algorithm() == self.algorithm))
            }
            Err(e) if unusable(&e) => Ok(false),
            Err(e) => Err(format!("Could not read the ZSK '{}': {e}", slot.display())),
        }
    }

    /// None when the roll starts over from stable: no state was saved, or it is malformed. Any
    /// other failure to read it leaves the file for the next check.
    fn saved_state(&self) -> Result<Option<RollState>, String> {
        let path = state_path(&self.zsk);
        let saved = match read_text_limited(&path, LOCAL_STATE_MAX_BYTES) {
            Ok(text) => RollState::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if unusable(&e) => None,
            Err(e) => {
                return Err(format!(
                    "Could not read the rollover state '{}': {e}",
                    path.display()
                ));
            }
        };
        if saved.is_none() {
            onetdns_core::warn!(event = "dnssec.zsk_state_corrupt", zone = %self.origin.to_ascii_lower(), path = %path.display(), "ZSK rollover state file is malformed; starting over from the first step");
        }
        Ok(saved)
    }

    fn save(&self, state: RollState) -> Result<(), String> {
        let path = state_path(&self.zsk);
        atomic_write_private(&path, state.serialize().as_bytes()).map_err(|e| {
            format!(
                "Could not save the rollover state '{}': {e}",
                path.display()
            )
        })
    }

    fn longest_ttl(&self, store: &ZoneStoreHandle) -> u32 {
        store
            .load()
            .zone_exact(&self.origin)
            .and_then(|zone| zone.all_records().map(|record| record.ttl).max())
            .unwrap_or(0)
    }

    fn log_served(&self, phase: Phase) {
        let zone = self.origin.to_ascii_lower();
        match phase {
            Phase::Publish => {
                onetdns_core::info!(event = "dnssec.zsk_next_published", zone = %zone, "Pre-published the next ZSK")
            }
            Phase::Activate => {
                onetdns_core::info!(event = "dnssec.zsk_activated", zone = %zone, "Activated the new ZSK")
            }
            Phase::Stable => {
                onetdns_core::info!(event = "dnssec.zsk_retired", zone = %zone, "Retired the previous ZSK; rollover reached steady state")
            }
        }
    }

    fn log_failed(&self, error: &str) {
        onetdns_core::error!(event = "dnssec.zsk_step_failed", zone = %self.origin.to_ascii_lower(), %error, "Could not finish a ZSK rollover step; trying again at the next check");
    }
}

/// Missing or not text: there is nothing in the file to keep.
fn unusable(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::InvalidData
            | std::io::ErrorKind::FileTooLarge
    )
}

/// Takes the steps due and serves them together. A wait counts from when its phase was served, so
/// the state is saved after that.
fn roll_due(
    zones: &[RollingZone],
    interval: u64,
    store: &ZoneStoreHandle,
    reload: impl FnOnce() -> Result<(), String>,
) {
    let mut taken = Vec::new();
    for zone in zones {
        match zone.take_step(interval, store) {
            Ok(None) => {}
            Ok(Some((phase, ttl))) => taken.push((zone, phase, ttl)),
            Err(error) => zone.log_failed(&error),
        }
    }
    if taken.is_empty() {
        return;
    }
    if let Err(error) = reload() {
        onetdns_core::error!(event = "dnssec.zsk_reload_failed", %error, "Could not serve the DNS zones with the new ZSK rollover step; trying again at the next check");
        return;
    }
    let since = unix_now();
    for (zone, phase, ttl) in taken {
        match zone.save(RollState { phase, since, ttl }) {
            Ok(()) => zone.log_served(phase),
            Err(error) => zone.log_failed(&error),
        }
    }
}

fn roll_zsks(
    zones: &[RollingZone],
    interval: u64,
    store: &ZoneStoreHandle,
    reload: &StoreReload,
    stop: &AtomicBool,
) {
    let check = (interval / 100).clamp(1, 3600);
    while !sleep_or_shutdown(check, stop) {
        // The step runs under the config write lock, since a config apply rebuilding the zones
        // reads these key files. A config apply that restarts this job holds the lock while it
        // waits for the job, so the job gives up its wait once told to stop.
        let Some(held) = config_write_lock().lock_unless(stop) else {
            break;
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        roll_due(zones, interval, store, || reload(&held));
    }
}

/// Only split-key signed zones roll. The start stops and joins the running job first.
pub(crate) fn rollover_restart(
    jobs: Arc<JobGroup>,
    store: ZoneStoreHandle,
    reload: StoreReload,
) -> StagedRestart {
    Arc::new(move |next: &Config| -> Result<Start, String> {
        let zones = next
            .zones
            .iter()
            .filter(|zone| zone.dnssec_sign && zone_is_split_key(zone))
            .map(|zone| {
                Ok(RollingZone {
                    origin: Name::from_str(&zone.origin)
                        .map_err(|_| format!("Invalid DNS zone name: {}", zone.origin))?,
                    zsk: zsk_path_for(zone),
                    algorithm: key_algorithm(zone)?,
                })
            })
            .collect::<Result<Vec<RollingZone>, String>>()?;
        let interval = next.dnssec_roll_interval_secs;
        let thread = (interval > 0 && !zones.is_empty())
            .then(|| ReadyThread::spawn("zsk-rollover"))
            .transpose()
            .map_err(|error| format!("Could not start the DNSSEC ZSK rollover thread: {error}"))?;
        let (jobs, store, reload) = (jobs.clone(), store.clone(), reload.clone());
        Ok(Box::new(move || {
            // A config apply starts this holding the config write lock, which the running job may
            // be waiting for; told to stop and woken, it gives that wait up, so it can be joined.
            jobs.replace_all(None);
            config_write_lock().wake();
            let stop = jobs.restart();
            if let Some(thread) = thread {
                let roll = move || roll_zsks(&zones, interval, &store, &reload, &stop);
                jobs.keep("zsk-rollover", thread.start(roll));
            }
        }))
    })
}

#[cfg(test)]
#[path = "../../../tests/unit/zones/signing/rollover.rs"]
mod tests;
