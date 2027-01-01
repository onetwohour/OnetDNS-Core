use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use onetdns_config::restart::{RestartHook, StagedRestart};
use onetdns_config::Config;
use onetdns_core::{MutexExt, SnapshotCell};

use super::GenerationJobs;

pub(crate) fn runtime_config_update_lock() -> &'static Mutex<()> {
    static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Hot apply is built before the tasks, so the slots start empty.
#[derive(Clone, Default)]
pub(crate) struct RestartHooks {
    pub(crate) chain: Arc<Mutex<Option<Arc<onetdns_resolver::ChainBuilder>>>>,
    pub(crate) control: Arc<Mutex<Option<RestartHook>>>,
    pub(crate) zone_transfer: Arc<Mutex<Option<StagedRestart>>>,
    pub(crate) lease_sync: Arc<Mutex<Option<RestartHook>>>,
    pub(crate) raft: Arc<Mutex<Option<RestartHook>>>,
    pub(crate) zsk_rollover: Arc<Mutex<Option<StagedRestart>>>,
    pub(crate) singletons: Arc<Mutex<Option<RestartHook>>>,
    pub(crate) listeners: Arc<Mutex<Option<RestartHook>>>,
}

/// The slot stays locked meanwhile, so hot apply cannot restart the task too.
pub(crate) fn install_restart(
    slot: &Mutex<Option<RestartHook>>,
    hook: RestartHook,
    cfg: &Config,
) -> Result<(), String> {
    let mut installed = slot.lock_recover();
    installed.insert(hook)(cfg)
}

pub(super) type RestartSlot = Arc<Mutex<Option<RestartHook>>>;

/// A successor installs all of these first and runs them once released.
pub(crate) struct Exclusive {
    slots: Vec<RestartSlot>,
    deferred: bool,
    pub(super) jobs: GenerationJobs,
    stalled: Mutex<Option<Stalled>>,
}

const FIRST_RETRY: Duration = Duration::from_millis(500);

struct Stalled {
    parts: Vec<RestartSlot>,
    due: Instant,
    wait: Duration,
}

impl Exclusive {
    pub(crate) fn new(jobs: GenerationJobs, deferred: bool) -> Self {
        Self {
            slots: Vec::new(),
            deferred,
            jobs,
            stalled: Mutex::new(None),
        }
    }

    pub(crate) fn deferred(&self) -> bool {
        self.deferred
    }

    pub(crate) fn install(
        &mut self,
        slot: &RestartSlot,
        hook: RestartHook,
        cfg: &Config,
    ) -> Result<(), String> {
        self.slots.push(slot.clone());
        if self.deferred {
            *slot.lock_recover() = Some(hook);
            return Ok(());
        }
        install_restart(slot, hook, cfg)
    }

    pub(crate) fn install_staged(
        &mut self,
        slot: &Arc<Mutex<Option<StagedRestart>>>,
        restart: StagedRestart,
        cfg: &Config,
    ) -> Result<(), String> {
        *slot.lock_recover() = Some(restart);
        let slot = slot.clone();
        let run: RestartHook = Arc::new(move |cfg| {
            if let Some(restart) = slot.lock_recover().as_ref() {
                restart(cfg)?();
            }
            Ok(())
        });
        self.install(&Arc::default(), run, cfg)
    }

    /// Returns whether the caller starts the part now.
    pub(crate) fn install_restart_only(&mut self, slot: &RestartSlot, hook: RestartHook) -> bool {
        self.slots.push(slot.clone());
        *slot.lock_recover() = Some(hook);
        !self.deferred
    }

    pub(super) fn start(&self, cfg: &Config) -> Result<(), String> {
        for slot in &self.slots {
            run_restart(slot, cfg)?;
        }
        Ok(())
    }

    /// Each on its own, so one that fails keeps no other down.
    pub(super) fn restart(&self, cfg: &Config) {
        let parts: Vec<RestartSlot> = self
            .slots
            .iter()
            .filter(|slot| !restarted(slot, cfg))
            .cloned()
            .collect();
        let wait = FIRST_RETRY;
        *self.stalled.lock_recover() = (!parts.is_empty()).then(|| Stalled {
            parts,
            due: Instant::now() + wait,
            wait,
        });
    }

    /// The wait doubles, so it stays about as long as they have been down.
    pub(crate) fn retry(&self, runtime: &SnapshotCell<Config>) -> Option<Instant> {
        let mut stalled = self.stalled.lock_recover();
        let waiting = stalled.as_mut()?;
        if waiting.due > Instant::now() {
            return Some(waiting.due);
        }
        let applying = match runtime_config_update_lock().try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        };
        if applying.is_some() {
            let cfg = runtime.load();
            waiting.parts.retain(|slot| !restarted(slot, &cfg));
            waiting.wait = waiting.wait.saturating_mul(2);
        }
        if !waiting.parts.is_empty() {
            waiting.due = Instant::now() + waiting.wait;
            return Some(waiting.due);
        }
        *stalled = None;
        onetdns_core::info!(
            event = "handoff.services_restored",
            "Restarted the services the failed handoff had left stopped"
        );
        None
    }

    pub(super) fn release(&self, cfg: &Config) {
        for group in [
            &self.jobs.edge,
            &self.jobs.lease_sync,
            &self.jobs.zone_transfer,
            &self.jobs.zsk_rollover,
            &self.jobs.singletons,
        ] {
            group.retire_all();
        }
        self.jobs.control.release();
        // The successor process opens the same Raft address and state file.
        if cfg.cluster_raft {
            crate::cluster::stop_raft();
        }
    }
}

pub(super) fn run_restart(slot: &RestartSlot, cfg: &Config) -> Result<(), String> {
    let hook = slot.lock_recover();
    hook.as_ref().map_or(Ok(()), |hook| hook(cfg))
}

fn restarted(slot: &RestartSlot, cfg: &Config) -> bool {
    let started = run_restart(slot, cfg);
    if let Err(error) = &started {
        onetdns_core::error!(event = "handoff.services_not_restored", %error, "Could not restart a service after the handoff failed; trying it again later");
    }
    started.is_ok()
}

#[cfg(test)]
#[path = "../../tests/unit/generation/restart.rs"]
mod tests;
