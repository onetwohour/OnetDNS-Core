//! The filter engine of one generation, and the job that keeps its lists current.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use onetdns_config::Config;
use onetdns_core::signal::Signal;
use onetdns_core::{MutexExt, SnapshotCell};
use onetdns_filter::{BlockEngine, SharedFilter};

use super::build::{build_filter, service_blocking_paused, BuiltFilter};
use super::builds::FilterBuilds;
use super::service_catalog::{self, CatalogRefresh};
use super::sources::{self, Claim, SourceStore};
use super::worker::{DeferredRebuild, PACE};
use crate::error::{BoxResult, Context};
use crate::native::config::map_block;
use crate::threads::ServiceCleanup;

/// Holds the downloaded lists and the service catalog; `None` without a config file.
pub(crate) fn blocklist_cache_dir(config_path: Option<&Path>) -> Option<PathBuf> {
    config_path
        .and_then(Path::parent)
        .map(|dir| dir.join("blocklist-cache"))
}

/// How often the refresh job looks for lists that are due: a list added to the config is fetched up
/// to this late.
const REFRESH_TICK: Duration = Duration::from_secs(5);

/// Every field is a shared handle, so clones see one state. The lists, rules and switches
/// themselves are read from the running config.
#[derive(Clone)]
pub(crate) struct FilterState {
    pub(crate) filter: Arc<SharedFilter>,
    /// The `safe_search` setting, read per query.
    pub(crate) safe_search: Arc<AtomicBool>,
    pub(crate) sources: Arc<SourceStore>,
    pub(crate) builds: Arc<FilterBuilds>,
    pub(crate) deferred_rebuild: Arc<DeferredRebuild>,
    /// Whether the running engine was built inside a `service_schedule` window.
    services_paused: Arc<AtomicBool>,
    runtime_cfg: Arc<SnapshotCell<Config>>,
    catalog: Arc<Mutex<CatalogRefresh>>,
    /// The stop signal `spawn_refresh` last got; the generation's until then.
    refresh_stop: Arc<Mutex<Arc<Signal>>>,
}

impl FilterState {
    /// Builds the first engine from the lists saved on disk and starts the rebuild worker.
    /// `spawn_refresh` starts the downloads.
    pub(crate) fn start(
        runtime_cfg: &Arc<SnapshotCell<Config>>,
        config_path: Option<&Path>,
        resolver: &onetdns_http::HostResolver,
        shutdown: &Arc<Signal>,
        service_cleanup: &ServiceCleanup,
    ) -> BoxResult<Self> {
        let dir = blocklist_cache_dir(config_path);
        service_catalog::load_cache(dir.as_deref());
        let cfg = runtime_cfg.load();
        let state = Self {
            filter: Arc::new(SharedFilter::from_pointee(BlockEngine::empty(map_block(
                &cfg,
            )))),
            safe_search: Arc::new(AtomicBool::new(cfg.safe_search)),
            sources: SourceStore::new(dir, resolver.clone()),
            builds: Arc::default(),
            deferred_rebuild: Arc::default(),
            services_paused: Arc::default(),
            runtime_cfg: runtime_cfg.clone(),
            catalog: Arc::default(),
            refresh_stop: Arc::new(Mutex::new(shutdown.clone())),
        };
        state.rebuild().map_err(|error| {
            crate::anyhow!(format!("Could not apply the filter policy: {error}"))
        })?;
        let worker = {
            let state = state.clone();
            let shutdown = shutdown.clone();
            std::thread::Builder::new()
                .name("filter-rebuild".into())
                .spawn(move || {
                    let rebuild = || state.rebuild();
                    let stale = || state.behind_schedule();
                    state
                        .deferred_rebuild
                        .run(&rebuild, &stale, &shutdown, &PACE);
                })
                .with_context(|| "Could not start the filter rebuild thread")?
        };
        service_cleanup.track(worker);
        Ok(state)
    }

    /// Whether a `service_schedule` window opened or closed since the running engine was built.
    fn behind_schedule(&self) -> bool {
        let paused = service_blocking_paused(&self.runtime_cfg.load(), SystemTime::now());
        paused != self.services_paused.load(Ordering::Relaxed)
    }

    /// Builds the engine from the running config and the saved lists and swaps it in. Returns the
    /// block and allow rule counts.
    pub(crate) fn rebuild(&self) -> Result<(usize, usize), String> {
        let request = self.builds.request();
        loop {
            let Some(turn) = self.builds.rebuild_turn(request) else {
                return Ok(self.counts());
            };
            let built = build_filter(&self.runtime_cfg.load(), &self.sources, &|| {
                turn.superseded()
            });
            match built {
                Ok(built) => {
                    self.install(built);
                    turn.installed();
                    return Ok(self.counts());
                }
                // The newer build decides; if it installs nothing, this one runs again.
                Err(_) if turn.superseded() => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// The block and allow rules of the running engine.
    pub(crate) fn counts(&self) -> (usize, usize) {
        let engine = self.filter.load();
        (engine.block_count(), engine.allow_count())
    }

    pub(crate) fn install(&self, built: BuiltFilter) {
        self.sources.leave_out(built.left_out);
        self.services_paused
            .store(built.services_paused, Ordering::Relaxed);
        self.filter.store(Arc::new(built.engine));
        self.deferred_rebuild.clear_failure();
        let (block, allow) = self.counts();
        onetdns_core::info!(
            event = "filter.applied",
            block,
            allow,
            services_paused = built.services_paused,
            "Applied the filter rules"
        );
    }

    /// Starts the job that fetches the lists and the service catalog when they are due. `stop` ends
    /// it, along with a download in progress. The caller joins the old job before starting a new
    /// one, which goes on from where the old one left off.
    pub(crate) fn spawn_refresh(
        &self,
        stop: &Arc<Signal>,
    ) -> BoxResult<std::thread::JoinHandle<()>> {
        *self.refresh_stop.lock_recover() = stop.clone();
        let state = self.clone();
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("filter-refresh".into())
            .spawn(move || loop {
                state.refresh_due(&stop);
                if stop.sleep(REFRESH_TICK) {
                    break;
                }
            })
            .with_context(|| "Could not start the filter list refresh thread")
    }

    fn refresh_due(&self, stop: &Arc<Signal>) {
        self.sources
            .drop_unconfigured(&self.builds, &self.runtime_cfg);
        let cfg = self.runtime_cfg.load();
        let active = sources::active(&cfg);
        self.sources.adopt(&active);
        let period =
            (cfg.list_refresh_secs > 0).then(|| Duration::from_secs(cfg.list_refresh_secs));
        let mut changed = false;
        for source in self.sources.due(&active, period) {
            if stop.is_raised() {
                break;
            }
            // A list that another job is fetching needs no second download.
            if let Some(claim) = self.sources.claim(&source) {
                changed |= claim.refresh(&self.builds, stop) == Ok(true);
            }
        }
        // Nodes that block no service make no request.
        if service_catalog::in_use(&cfg) && !stop.is_raised() {
            changed |= self.catalog.lock_recover().run_if_due(
                self.sources.resolver(),
                self.sources.dir(),
                stop,
            );
        }
        if changed {
            self.deferred_rebuild.request();
        }
    }

    /// Fetches the claimed lists outside the refresh job, which it stops with, and applies what
    /// changed before it returns.
    pub(crate) fn refresh(&self, claims: Vec<Claim>) -> Result<(), String> {
        let stop = self.refresh_stop();
        let total = claims.len();
        let mut errors = Vec::new();
        let mut changed = false;
        for claim in claims {
            match claim.refresh(&self.builds, &stop) {
                Ok(new_rules) => changed |= new_rules,
                Err(error) => errors.push(error),
            }
        }
        if changed {
            // After a failure the worker tries again.
            self.rebuild()
                .inspect_err(|_| self.deferred_rebuild.request())?;
        }
        match errors.len() {
            0 => Ok(()),
            1 if total == 1 => Err(errors.remove(0)),
            failed => Err(format!("Lists that could not be updated: {failed}/{total}")),
        }
    }

    /// The stop signal of the refresh job, for a download started outside it.
    pub(crate) fn refresh_stop(&self) -> Arc<Signal> {
        self.refresh_stop.lock_recover().clone()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/filters/runtime.rs"]
mod tests;
