use std::fs::File;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::install::{self, Install, LockError, UpdateLock};
use super::record::{Record, StartupAction, State};
use super::VERSION;

/// Exceeds the preflight timeouts combined, as an apply holds the lock during its own.
pub(super) const STARTUP_LOCK_WAIT: Duration = Duration::from_secs(120);
/// A Windows service passes each on, so its wait hint must outlast this.
pub(crate) const WAIT_REPORT_INTERVAL: Duration = Duration::from_secs(5);

/// Exceeds a start from cached large blocklists on the slowest supported device.
pub(crate) const TRIAL_DEADLINE: Duration = Duration::from_secs(300);

/// No number in it: the dashboard translates this sentence by key.
const DEADLINE_REASON: &str = "The new version did not become ready before the trial deadline";

pub(crate) enum Startup {
    Normal,
    Trial(Trial),
    /// This process does not go on, but starts the restored executable.
    Reverted,
}

/// Holds the lock until committed or reverted.
pub(crate) struct Trial {
    install: &'static Install,
    lock: UpdateLock,
    record: Box<Record>,
    /// Opened at trial start: the commit comes after privileges are dropped.
    handle: File,
    started: Instant,
}

pub(crate) fn on_start(waiting: &mut dyn FnMut()) -> Startup {
    match install::current() {
        Ok(install) => process(install, waiting),
        Err(_) => Startup::Normal,
    }
}

/// Not even a lock file is created, so runs from a source build leave nothing behind.
fn process(install: &'static Install, waiting: &mut dyn FnMut()) -> Startup {
    if !install.has_update_files() {
        return Startup::Normal;
    }
    let lock = match lock_waiting(install, waiting) {
        Ok(lock) => lock,
        Err(error) => {
            onetdns_core::warn!(event = "update.startup_lock_failed", %error, "Could not take the update lock; starting without processing the update record");
            return Startup::Normal;
        }
    };
    install.remove_leftovers(&lock);
    let record = match install.read_record() {
        Ok(Some(text)) => Record::parse(&text),
        Ok(None) => return Startup::Normal,
        Err(error) => {
            onetdns_core::warn!(event = "update.record_read_failed", path = %install.record_path().display(), %error, "Could not read the update record; starting without processing it");
            return Startup::Normal;
        }
    };
    let Some(record) = record else {
        discard(
            install,
            &lock,
            "The update record does not match the format this version writes",
        );
        return Startup::Normal;
    };
    let installed = match install::sha256_file(install.path()) {
        Ok(hash) => hash,
        Err(error) => {
            onetdns_core::warn!(event = "update.installed_hash_failed", path = %install.path().display(), %error, "Could not read the installed executable; starting without processing the update record");
            return Startup::Normal;
        }
    };
    match record.startup_action(VERSION, &installed) {
        StartupAction::StartTrial => begin(install, lock, record),
        StartupAction::Revert => {
            if revert(
                install,
                &lock,
                &record,
                "The new version stopped before it became ready",
            ) {
                Startup::Reverted
            } else {
                Startup::Normal
            }
        }
        StartupAction::ReportReverted => {
            onetdns_core::warn!(
                event = "update.reverted_earlier",
                version = %record.to,
                running = %record.from,
                reason = %record.reason.as_deref().unwrap_or_default(),
                "An update was reverted; running the previous version"
            );
            Startup::Normal
        }
        StartupAction::AwaitActivation | StartupAction::Keep => Startup::Normal,
        StartupAction::Discard => {
            discard(
                install,
                &lock,
                "The update record does not match the installed executable",
            );
            Startup::Normal
        }
    }
}

/// Does not wait for the lock: the apply that swapped it in has released it.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) fn for_successor(version: &str) -> Result<Trial, String> {
    successor_trial(install::current()?, Some(version))
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) fn for_installed() -> Result<Trial, String> {
    successor_trial(install::current()?, None)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn successor_trial(install: &'static Install, version: Option<&str>) -> Result<Trial, String> {
    let lock = install
        .lock(Duration::ZERO)
        .map_err(|error| error.to_string())?;
    let record = install
        .read_record()
        .map_err(|error| format!("Could not read the update record: {error}"))?
        .and_then(|text| Record::parse(&text))
        .ok_or("No update is waiting to start")?;
    let installed = install::sha256_file(install.path())
        .map_err(|error| format!("Could not read the installed executable: {error}"))?;
    let version = version.unwrap_or(record.to.as_str());
    if record.startup_action(version, &installed) != StartupAction::StartTrial {
        return Err(format!(
            "The update record does not say that version {version} was installed and waits to start"
        ));
    }
    match begin(install, lock, record) {
        Startup::Trial(trial) => Ok(trial),
        _ => Err("Could not mark the new version as being tried out".to_string()),
    }
}

fn lock_waiting(install: &Install, waiting: &mut dyn FnMut()) -> Result<UpdateLock, LockError> {
    let deadline = Instant::now() + STARTUP_LOCK_WAIT;
    let mut reported = false;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match install.lock(left.min(WAIT_REPORT_INTERVAL)) {
            Err(LockError::Busy) if !left.is_zero() => {
                if !reported {
                    reported = true;
                    onetdns_core::info!(
                        event = "update.startup_lock_wait",
                        "Waiting for another process to finish applying or trying out an update"
                    );
                }
                waiting();
            }
            other => return other,
        }
    }
}

fn discard(install: &Install, lock: &UpdateLock, why: &str) {
    match install.remove_record(lock) {
        Ok(()) => onetdns_core::info!(
            event = "update.record_discarded",
            reason = %why,
            "Removed an update record that no longer applies"
        ),
        Err(error) => {
            onetdns_core::warn!(event = "update.record_discard_failed", path = %install.record_path().display(), %error, "Could not remove an update record that no longer applies")
        }
    }
}

/// Opened before trial is written, or a failure would leave a trial nothing runs.
fn begin(install: &'static Install, lock: UpdateLock, record: Record) -> Startup {
    let record = Record {
        state: State::Trial,
        ..record
    };
    let opened = install
        .open_record_for_update(&lock)
        .and_then(|mut handle| install::overwrite(&mut handle, &record.encode()).map(|()| handle));
    match opened {
        Ok(handle) => {
            onetdns_core::info!(
                event = "update.trial_started",
                version = %record.to,
                previous = %record.from,
                deadline_s = TRIAL_DEADLINE.as_secs(),
                "Trying out the new version; it is reverted unless it becomes ready in time"
            );
            Startup::Trial(Trial {
                install,
                lock,
                record: Box::new(record),
                handle,
                started: Instant::now(),
            })
        }
        Err(error) => {
            onetdns_core::error!(event = "update.trial_start_failed", path = %install.record_path().display(), %error, "Could not mark the new version as being tried out; it runs without the automatic revert");
            Startup::Normal
        }
    }
}

/// False keeps the current version running, since stopping would leave no DNS at all.
pub(super) fn revert(install: &Install, lock: &UpdateLock, record: &Record, reason: &str) -> bool {
    let restored = restore(install, lock, record);
    if restored {
        record_reverted(install, lock, record, reason);
    }
    restored
}

fn restore(install: &Install, lock: &UpdateLock, record: &Record) -> bool {
    let restored = install.restore_previous(lock, &record.from_sha256);
    if let Err(error) = &restored {
        onetdns_core::error!(event = "update.revert_failed", version = %record.to, %error, "Could not revert the update; its record keeps it on trial");
    }
    restored.is_ok()
}

fn record_reverted(install: &Install, lock: &UpdateLock, record: &Record, reason: &str) {
    let reverted = Record {
        state: State::Reverted,
        reason: Some(reason.to_string()),
        ..record.clone()
    };
    if let Err(error) = install.write_record(lock, &reverted) {
        onetdns_core::warn!(event = "update.revert_record_failed", path = %install.record_path().display(), %error, "Reverted the update but could not record why");
    }
    onetdns_core::error!(
        event = "update.reverted",
        version = %record.to,
        previous = %record.from,
        %reason,
        "Reverted the update to the previous version"
    );
}

impl Trial {
    pub(crate) fn deadline(&self) -> Instant {
        self.started + TRIAL_DEADLINE
    }

    pub(crate) fn expired(&self) -> bool {
        Instant::now() >= self.deadline()
    }

    /// The trial comes back on failure, as its record still says it is on trial.
    pub(crate) fn commit(mut self) -> Result<(), (Trial, std::io::Error)> {
        let committed = Record {
            state: State::Committed,
            ..Record::clone(&self.record)
        };
        if let Err(error) = install::overwrite(&mut self.handle, &committed.encode()) {
            return Err((self, error));
        }
        onetdns_core::info!(
            event = "update.committed",
            version = %committed.to,
            "The new version became ready; the update is confirmed"
        );
        Ok(())
    }

    pub(crate) fn commit_or_leave(self) {
        if let Err((trial, error)) = self.commit() {
            onetdns_core::error!(event = "update.commit_failed", version = %trial.record.to, %error, "Could not record that the new version became ready; the next start reverts it");
        }
    }

    /// On failure the trial comes back with its deadline counted from now.
    pub(crate) fn revert(self, reason: &str) -> Result<(), Trial> {
        if !restore(self.install, &self.lock, &self.record) {
            return Err(Trial {
                started: Instant::now(),
                ..self
            });
        }
        let Trial {
            install,
            lock,
            record,
            handle,
            ..
        } = self;
        drop(handle);
        record_reverted(install, &lock, &record, reason);
        Ok(())
    }

    pub(crate) fn revert_expired(self) -> Result<(), Trial> {
        self.revert(DEADLINE_REASON)
    }
}

/// Whichever takes it first handles it; the supervisor parent never uses this slot.
static ACTIVE: Mutex<Option<Trial>> = Mutex::new(None);

fn take_active() -> Option<Trial> {
    ACTIVE.lock().unwrap_or_else(PoisonError::into_inner).take()
}

pub(crate) fn hold(trial: Trial) {
    *ACTIVE.lock().unwrap_or_else(PoisonError::into_inner) = Some(trial);
}

/// Call after privileges drop, or a restored version could not bind low ports.
pub(crate) fn start_deadline_timer() {
    if ACTIVE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_none()
    {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("update-trial".to_string())
        .spawn(|| loop {
            let mut active = ACTIVE.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(deadline) = active.as_ref().map(Trial::deadline) else {
                return;
            };
            let left = deadline.saturating_duration_since(Instant::now());
            if !left.is_zero() {
                drop(active);
                std::thread::sleep(left);
                continue;
            }
            // Under the lock, so a ready notice meanwhile commits a trial that stays.
            match active.take().map(Trial::revert_expired) {
                Some(Ok(())) => {
                    drop(active);
                    super::launch::start_reverted();
                }
                Some(Err(trial)) => *active = Some(trial),
                None => return,
            }
        });
    if let Err(error) = spawned {
        onetdns_core::error!(event = "update.trial_timer_failed", %error, "Could not start the trial deadline timer; the new version is not reverted if it never becomes ready");
    }
}

pub(crate) fn commit_active() {
    if let Some(trial) = take_active() {
        trial.commit_or_leave();
    }
}

/// True when reverted; the caller then starts the restored executable.
pub(crate) fn revert_after_error(error: &dyn std::fmt::Display) -> bool {
    take_active().is_some_and(|trial| {
        trial
            .revert(&format!(
                "The new version stopped with an error before it became ready: {error}"
            ))
            .is_ok()
    })
}

#[cfg(test)]
#[path = "../../tests/unit/update/trial/testing.rs"]
pub(crate) mod testing;

#[cfg(test)]
#[path = "../../tests/unit/update/trial.rs"]
mod tests;
