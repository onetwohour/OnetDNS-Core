use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use super::launch::start_reverted;
use super::trial::Trial;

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
                    start_reverted();
                }
                Some(Err(trial)) => *active = Some(trial),
                None => return,
            }
        });
    if let Err(error) = spawned {
        onetdns_core::error!(event = "update.trial_timer_failed", %error, "Could not start the trial deadline timer; the new version is not reverted if it never becomes ready");
    }
}

pub(crate) fn commit() {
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
#[path = "../../tests/unit/update/own_trial.rs"]
mod tests;
