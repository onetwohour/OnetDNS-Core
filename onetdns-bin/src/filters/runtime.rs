use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, SystemTime};

use onetdns_config::Config;
use onetdns_core::memory::{self, Share};
use onetdns_core::signal::Signal;
use onetdns_core::workers::{Closures, Pool};
use onetdns_core::{MutexExt, SnapshotCell, Uptime};
use onetdns_filter::BlockEngine;

use super::build::{build_filter, service_blocking_paused, BuiltFilter};
use super::builds::FilterBuilds;
use super::service_catalog::{self, CatalogRefresh};
use super::sources::{self, Claim, SourceStore};
use super::worker::{DeferredRebuild, PACE};
use crate::error::{BoxResult, Context};
use crate::native::config::map_block;
use crate::threads::ServiceCleanup;

pub(crate) fn blocklist_cache_dir(config_path: Option<&Path>) -> Option<PathBuf> {
    config_path
        .and_then(Path::parent)
        .map(|dir| dir.join("blocklist-cache"))
}

/// A list added to the config is fetched up to this late.
const REFRESH_TICK: Duration = Duration::from_secs(5);

fn fetch_threads() -> Arc<Pool<Closures>> {
    Pool::new("filter-fetch", Closures, usize::MAX)
}

fn run_on(threads: &Arc<Pool<Closures>>, fetch: impl FnOnce() + Send + 'static) {
    if let Err(refused) = threads.submit(Box::new(fetch)) {
        refused.into_inner()();
    }
}

/// A download is not worth finishing once the next copy is due.
fn refresh_period(cfg: &Config) -> Option<Duration> {
    (cfg.list_refresh_secs > 0).then(|| Duration::from_secs(cfg.list_refresh_secs))
}

#[derive(Clone)]
pub(crate) struct FilterState {
    pub(crate) filter: Arc<SnapshotCell<BlockEngine>>,
    pub(crate) safe_search: Arc<AtomicBool>,
    pub(crate) sources: Arc<SourceStore>,
    pub(crate) builds: Arc<FilterBuilds>,
    pub(crate) deferred_rebuild: Arc<DeferredRebuild>,
    services_paused: Arc<AtomicBool>,
    runtime_cfg: Arc<SnapshotCell<Config>>,
    catalog: Arc<Mutex<CatalogRefresh>>,
    refresh_stop: Arc<Mutex<Arc<Signal>>>,
}

impl FilterState {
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
            filter: Arc::new(SnapshotCell::from_pointee(BlockEngine::empty(map_block(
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

    fn behind_schedule(&self) -> bool {
        let paused = service_blocking_paused(&self.runtime_cfg.load(), SystemTime::now());
        paused != self.services_paused.load(Ordering::Relaxed)
    }

    pub(crate) fn rebuild(&self) -> Result<(usize, usize), String> {
        let request = self.builds.request();
        loop {
            let Some(turn) = self.builds.rebuild_turn(request) else {
                return Ok(self.counts());
            };
            match self.build(&self.runtime_cfg.load(), &|| turn.superseded()) {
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

    pub(crate) fn build(
        &self,
        config: &Config,
        stop: &dyn Fn() -> bool,
    ) -> Result<BuiltFilter, String> {
        let room = Share::beside(memory::settings().clone(), self.filter.load().paid());
        build_filter(config, &self.sources, room, stop)
    }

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

    /// The caller joins the old job before starting a new one.
    pub(crate) fn spawn_refresh(
        &self,
        stop: &Arc<Signal>,
    ) -> BoxResult<std::thread::JoinHandle<()>> {
        *self.refresh_stop.lock_recover() = stop.clone();
        let state = self.clone();
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("filter-refresh".into())
            .spawn(move || {
                let threads = fetch_threads();
                loop {
                    state.refresh_due(&threads, &stop);
                    if stop.sleep(REFRESH_TICK) {
                        break;
                    }
                }
                threads.close(None);
            })
            .with_context(|| "Could not start the filter list refresh thread")
    }

    fn refresh_due(&self, threads: &Arc<Pool<Closures>>, stop: &Arc<Signal>) {
        self.sources
            .drop_unconfigured(&self.builds, &self.runtime_cfg);
        let cfg = self.runtime_cfg.load();
        let active = sources::active(&cfg);
        self.sources.adopt(&active);
        for source in self.sources.due(&active, refresh_period(&cfg)) {
            // A list that another job is fetching needs no second download.
            let Some(claim) = self.sources.claim(&source) else {
                continue;
            };
            let (state, stop) = (self.clone(), stop.clone());
            run_on(threads, move || {
                if state.fetch(&claim, &stop) == Ok(true) {
                    state.deferred_rebuild.request();
                }
            });
        }
        // Nodes that block no service make no request.
        if service_catalog::in_use(&cfg) && self.catalog_due() {
            let (state, stop) = (self.clone(), stop.clone());
            run_on(threads, move || {
                let mut catalog = state.catalog.lock_recover();
                if catalog.run_if_due(state.sources.resolver(), state.sources.dir(), &stop) {
                    state.deferred_rebuild.request();
                }
            });
        }
    }

    fn catalog_due(&self) -> bool {
        match self.catalog.try_lock() {
            Ok(catalog) => catalog.due(Uptime::now()),
            Err(TryLockError::Poisoned(catalog)) => catalog.get_ref().due(Uptime::now()),
            Err(TryLockError::WouldBlock) => false,
        }
    }

    pub(crate) fn fetch(&self, claim: &Claim, stop: &Arc<Signal>) -> Result<bool, String> {
        let within = refresh_period(&self.runtime_cfg.load());
        claim.refresh(&self.builds, within, stop)
    }

    pub(crate) fn refresh(&self, claims: Vec<Claim>) -> Result<(), String> {
        let total = claims.len();
        let threads = fetch_threads();
        let (done, results) = std::sync::mpsc::channel();
        for claim in claims {
            let (state, stop, done) = (self.clone(), self.refresh_stop(), done.clone());
            run_on(&threads, move || {
                let _ = done.send(state.fetch(&claim, &stop));
            });
        }
        drop(done);
        let fetched = self.collect(&results);
        threads.close(None);
        if fetched.contains(&Ok(true)) {
            // After a failure the worker tries again.
            self.rebuild()
                .inspect_err(|_| self.deferred_rebuild.request())?;
        }
        let failed = total - fetched.iter().filter(|result| result.is_ok()).count();
        match fetched.into_iter().next() {
            _ if failed == 0 => Ok(()),
            Some(only) if total == 1 => only.map(drop),
            _ => Err(format!("Lists that could not be updated: {failed}/{total}")),
        }
    }

    fn collect(&self, results: &Receiver<Result<bool, String>>) -> Vec<Result<bool, String>> {
        let mut fetched = Vec::new();
        let mut unapplied = false;
        loop {
            let next = if unapplied {
                results.recv_timeout(PACE.settle)
            } else {
                results.recv().map_err(RecvTimeoutError::from)
            };
            match next {
                Ok(result) => {
                    unapplied |= result == Ok(true);
                    fetched.push(result);
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.deferred_rebuild.request();
                    unapplied = false;
                }
                Err(RecvTimeoutError::Disconnected) => return fetched,
            }
        }
    }

    pub(crate) fn refresh_stop(&self) -> Arc<Signal> {
        self.refresh_stop.lock_recover().clone()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/filters/runtime.rs"]
mod tests;
