//! The filter engine and its inputs for one generation, and the jobs that refresh and rebuild it.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::{MutexExt, SnapshotCell, Uptime};
use onetdns_filter::{BlockEngine, SharedFilter};

use super::service_catalog;
use crate::atomic_file::with_rollback_result;
use crate::error::{BoxResult, Context};
use crate::filters::{
    active_subscription_urls, build_filter_engine_for_config, fetch_blocklists_meta,
    fetch_rpz_texts, load_blocklist_cache, load_rpz_cache, preset_list_urls,
    release_subscription_lines, rpz_texts_by_url, service_blocking_paused, try_list_refresh_lock,
    FilterBuildInputs, SubMeta, LIST_REFRESH_BUSY, LIST_REFRESH_STOPPED, LIST_REFRESH_TICK_SECS,
    SERVICE_SCHEDULE_TICK_SECS,
};
use crate::native::config::map_block;
use crate::threads::{sleep_or_shutdown, ServiceCleanup};

/// Holds the downloaded lists and the service catalog; `None` without a config file.
pub(crate) fn blocklist_cache_dir(config_path: Option<&Path>) -> Option<PathBuf> {
    config_path
        .and_then(Path::parent)
        .map(|dir| dir.join("blocklist-cache"))
}

/// How long a requested rebuild waits for more changes, so a burst costs one build.
const DEFERRED_REBUILD_SETTLE: Duration = Duration::from_millis(250);

#[derive(Default)]
struct DeferredState {
    running: bool,
    /// Why the latest build failed; the running filter stays as it was.
    error: Option<String>,
}

/// Rebuilds the filter after a change was saved and answered. Requests made while a build runs
/// merge into one later build, which reads the newest inputs.
#[derive(Default)]
pub(crate) struct DeferredRebuild {
    /// A signal for `threads::raise`. A build clears it under `state` as it starts, so the status
    /// never reads idle in between.
    queued: AtomicBool,
    state: Mutex<DeferredState>,
}

impl DeferredRebuild {
    pub(crate) fn request(&self) {
        crate::threads::raise(&self.queued);
    }

    pub(crate) fn status_json(&self) -> String {
        let state = self.state.lock_recover();
        let pending = state.running || self.queued.load(Ordering::Acquire);
        let error = state
            .error
            .as_deref()
            .map_or_else(|| "null".to_string(), onetdns_core::json::escape);
        format!("{{\"pending\":{pending},\"error\":{error}}}")
    }

    /// False once `shutdown` is set. A request still waiting then is dropped: the next generation
    /// builds its filter from the config.
    fn wait_for_request(&self, shutdown: &AtomicBool, settle: Duration) -> bool {
        crate::threads::wait_for_any(&[shutdown, &self.queued]);
        !crate::threads::sleep_or(settle, &[shutdown])
    }

    fn run(
        &self,
        rebuild: &dyn Fn() -> Result<(usize, usize), String>,
        shutdown: &AtomicBool,
        settle: Duration,
    ) {
        while self.wait_for_request(shutdown, settle) {
            {
                let mut state = self.state.lock_recover();
                state.running = true;
                self.queued.store(false, Ordering::Relaxed);
            }
            // A panic must not leave `running` set, or the dashboard waits forever.
            let result = catch_unwind(AssertUnwindSafe(rebuild))
                .unwrap_or_else(|_| Err("The filter build stopped unexpectedly".to_string()));
            if let Err(error) = &result {
                onetdns_core::warn!(
                    event = "filter.deferred_rebuild_failed",
                    %error,
                    "Could not apply saved filter changes; keeping the previous filter"
                );
            }
            let mut state = self.state.lock_recover();
            state.running = false;
            state.error = result.err();
        }
    }
}

#[derive(Default)]
struct BuildQueue {
    running: bool,
    /// Configuration changes waiting for the turn. They go before rebuilds, and a running rebuild
    /// stops for them.
    changes_waiting: usize,
    /// Rebuild requests so far. A build reflects every request made before it started.
    requests: u64,
    /// The requests the installed engine reflects.
    covered: u64,
}

/// Runs one filter build at a time, so a build that started earlier cannot replace a newer engine.
/// A rebuild stops at its next checkpoint once a newer request or a configuration change waits:
/// that build reads newer inputs, and its engine would replace this one anyway.
#[derive(Default)]
pub(crate) struct FilterBuilds {
    queue: Mutex<BuildQueue>,
    free: Condvar,
}

/// The right to build. Dropping it lets the next build run.
pub(crate) struct BuildTurn<'a> {
    builds: &'a FilterBuilds,
    /// The requests made before this build started.
    reflects: u64,
}

impl FilterBuilds {
    fn request(&self) -> u64 {
        let mut queue = self.queue.lock_recover();
        queue.requests += 1;
        queue.requests
    }

    /// `None` once an installed engine reflects `request`.
    fn rebuild_turn(&self, request: u64) -> Option<BuildTurn<'_>> {
        let mut queue = self.queue.lock_recover();
        while queue.running || queue.changes_waiting > 0 {
            queue = self
                .free
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if queue.covered >= request {
            return None;
        }
        queue.running = true;
        Some(BuildTurn {
            builds: self,
            reflects: queue.requests,
        })
    }

    /// For a configuration change, which goes ahead of waiting rebuilds and stops a running one.
    pub(crate) fn change_turn(&self) -> BuildTurn<'_> {
        let mut queue = self.queue.lock_recover();
        queue.changes_waiting += 1;
        while queue.running {
            queue = self
                .free
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
        queue.changes_waiting -= 1;
        queue.running = true;
        BuildTurn {
            builds: self,
            reflects: queue.requests,
        }
    }
}

impl BuildTurn<'_> {
    fn superseded(&self) -> bool {
        let queue = self.builds.queue.lock_recover();
        queue.requests > self.reflects || queue.changes_waiting > 0
    }

    /// Records that the engine this turn built is the one running.
    pub(crate) fn installed(&self) {
        let mut queue = self.builds.queue.lock_recover();
        queue.covered = queue.covered.max(self.reflects);
    }
}

impl Drop for BuildTurn<'_> {
    fn drop(&mut self) {
        self.builds.queue.lock_recover().running = false;
        self.builds.free.notify_all();
    }
}

/// The filter engine and its inputs. Every field is a shared handle, so clones see one state.
#[derive(Clone)]
pub(crate) struct FilterState {
    pub(crate) filter: Arc<SharedFilter>,
    /// Block and allow rules added through the management API.
    pub(crate) overlay: Arc<Mutex<(Vec<String>, Vec<String>)>>,
    pub(crate) service_set: Arc<Mutex<Vec<String>>>,
    pub(crate) refused_domains: Arc<Mutex<Vec<String>>>,
    pub(crate) safe_search: Arc<AtomicBool>,
    pub(crate) sub_urls: Arc<Mutex<Vec<String>>>,
    /// Same length as `sub_urls`.
    pub(crate) sub_titles: Arc<Mutex<Vec<String>>>,
    pub(crate) sub_disabled: Arc<Mutex<Vec<String>>>,
    pub(crate) sub_meta: Arc<Mutex<Vec<SubMeta>>>,
    pub(crate) preset_urls: Arc<Mutex<Vec<String>>>,
    pub(crate) rpz_urls: Arc<Mutex<Vec<String>>>,
    pub(crate) rpz_texts: Arc<Mutex<Vec<String>>>,
    /// `None` without a config file.
    pub(crate) compiled_filter_cache: Option<PathBuf>,
    /// `None` without a config file.
    pub(crate) subscription_cache_dir: Option<PathBuf>,
    pub(crate) list_refresh_secs: Arc<AtomicU64>,
    /// Bumped when the lists change, so the refresh jobs fetch without waiting for their period.
    pub(crate) list_generation: Arc<AtomicU64>,
    /// Lets one job at a time change the downloaded lists.
    pub(crate) list_refresh_lock: Arc<Mutex<()>>,
    pub(crate) builds: Arc<FilterBuilds>,
    pub(crate) deferred_rebuild: Arc<DeferredRebuild>,
    blocklist_resolver: onetdns_http::HostResolver,
    runtime_cfg: Arc<SnapshotCell<Config>>,
    /// When the service catalog is next fetched.
    services_due: Arc<Mutex<Uptime>>,
    lists_progress: Arc<Mutex<RefreshProgress>>,
    rpz_progress: Arc<Mutex<RefreshProgress>>,
    /// The stop signal `spawn_refresh` last got; the generation's until then.
    refresh_stop: Arc<Mutex<Arc<AtomicBool>>>,
}

impl FilterState {
    /// Installs the first engine from the cached lists and starts the background jobs other than
    /// the list refresh, which `spawn_refresh` starts.
    pub(crate) fn start(
        cfg: &Config,
        runtime_cfg: &Arc<SnapshotCell<Config>>,
        config_path: Option<&Path>,
        blocklist_resolver: &onetdns_http::HostResolver,
        shutdown: &Arc<AtomicBool>,
        service_cleanup: &ServiceCleanup,
    ) -> BoxResult<Self> {
        let state = Self::from_cache(cfg, runtime_cfg, config_path, blocklist_resolver, shutdown);
        let cached = !state.sub_meta.lock_recover().is_empty();
        let complete = state.lists_progress.lock_recover().fetched_at.is_some();
        let (block, allow) = state.rebuild().map_err(|error| {
            crate::anyhow!(format!("Could not apply the filter policy: {error}"))
        })?;
        if cached {
            onetdns_core::info!(
                event = "filter.cache_applied",
                block,
                allow,
                complete,
                "Applied blocklists"
            );
        } else {
            onetdns_core::info!(
                event = "filter.lists_loaded",
                block,
                allow,
                services = cfg.blocked_services.len(),
                "Loaded blocklists"
            );
        }
        service_cleanup.track(state.spawn_service_schedule(cfg, shutdown)?);
        let rebuilder = {
            let state = state.clone();
            let shutdown = shutdown.clone();
            std::thread::Builder::new()
                .name("filter-rebuild".into())
                .spawn(move || {
                    let rebuild = || state.rebuild();
                    state
                        .deferred_rebuild
                        .run(&rebuild, &shutdown, DEFERRED_REBUILD_SETTLE);
                })
                .with_context(|| "Could not start the filter rebuild thread")?
        };
        service_cleanup.track(rebuilder);
        Ok(state)
    }

    /// The state `cfg` and the cached lists and feeds give, with an empty engine.
    fn from_cache(
        cfg: &Config,
        runtime_cfg: &Arc<SnapshotCell<Config>>,
        config_path: Option<&Path>,
        blocklist_resolver: &onetdns_http::HostResolver,
        shutdown: &Arc<AtomicBool>,
    ) -> Self {
        let cache_dir = blocklist_cache_dir(config_path);
        service_catalog::load_cache(cache_dir.as_deref());
        let rpz_texts = load_rpz_cache(&cfg.rpz_urls, cache_dir.as_deref());
        let all_rpz_cached = !cfg.rpz_urls.is_empty()
            && rpz_texts.len() == cfg.rpz_urls.len()
            && rpz_texts.iter().all(|text| !text.is_empty());
        let mut titles = cfg.blocklist_titles.clone();
        titles.resize(cfg.blocklist_urls.len(), String::new());
        let disabled: Vec<String> = cfg
            .disabled_blocklist_urls
            .iter()
            .filter(|url| cfg.blocklist_urls.contains(url))
            .cloned()
            .collect();
        let presets = preset_list_urls(cfg);
        let active = active_subscription_urls(&cfg.blocklist_urls, &disabled, &presets);
        let cached = load_blocklist_cache(&active, cache_dir.as_deref());
        // With every active list cached, or none remote, there is nothing to fetch at start.
        let lists_settled = cached.len() == active.len();
        Self {
            filter: Arc::new(SharedFilter::from_pointee(BlockEngine::empty(map_block(
                cfg,
            )))),
            overlay: Arc::new(Mutex::new((
                cfg.block_rules.clone(),
                cfg.allow_rules.clone(),
            ))),
            service_set: Arc::new(Mutex::new(cfg.blocked_services.clone())),
            refused_domains: Arc::new(Mutex::new(cfg.refused_domains.clone())),
            safe_search: Arc::new(AtomicBool::new(cfg.safe_search)),
            sub_urls: Arc::new(Mutex::new(cfg.blocklist_urls.clone())),
            sub_titles: Arc::new(Mutex::new(titles)),
            sub_disabled: Arc::new(Mutex::new(disabled)),
            sub_meta: Arc::new(Mutex::new(cached)),
            preset_urls: Arc::new(Mutex::new(presets)),
            rpz_urls: Arc::new(Mutex::new(cfg.rpz_urls.clone())),
            rpz_texts: Arc::new(Mutex::new(rpz_texts)),
            compiled_filter_cache: cache_dir
                .as_ref()
                .map(|dir| dir.join("compiled-filter.bin")),
            subscription_cache_dir: cache_dir,
            list_refresh_secs: Arc::new(AtomicU64::new(cfg.list_refresh_secs)),
            list_generation: Arc::default(),
            list_refresh_lock: Arc::default(),
            builds: Arc::default(),
            deferred_rebuild: Arc::default(),
            blocklist_resolver: blocklist_resolver.clone(),
            runtime_cfg: runtime_cfg.clone(),
            services_due: Arc::new(Mutex::new(Uptime::now())),
            lists_progress: Arc::new(Mutex::new(RefreshProgress {
                fetched_at: lists_settled.then(Uptime::now),
                ..RefreshProgress::default()
            })),
            rpz_progress: Arc::new(Mutex::new(RefreshProgress {
                fetched_at: all_rpz_cached.then(Uptime::now),
                urls: cfg.rpz_urls.clone(),
                ..RefreshProgress::default()
            })),
            refresh_stop: Arc::new(Mutex::new(shutdown.clone())),
        }
    }

    /// Rebuilds when the service blocking schedule pauses or resumes blocking.
    fn spawn_service_schedule(
        &self,
        cfg: &Config,
        shutdown: &Arc<AtomicBool>,
    ) -> BoxResult<std::thread::JoinHandle<()>> {
        let state = self.clone();
        let shutdown = shutdown.clone();
        let mut applied = service_blocking_paused(cfg, std::time::SystemTime::now());
        std::thread::Builder::new()
            .name("service-schedule".into())
            .spawn(move || loop {
                if sleep_or_shutdown(SERVICE_SCHEDULE_TICK_SECS, &shutdown) {
                    break;
                }
                let paused = service_blocking_paused(
                    &state.runtime_cfg.load(),
                    std::time::SystemTime::now(),
                );
                if paused == applied {
                    continue;
                }
                match state.rebuild() {
                    Ok(_) => {
                        applied = paused;
                        onetdns_core::info!(
                            event = "filter.service_schedule_applied",
                            paused,
                            "Reapplied service blocking rules on schedule"
                        );
                    }
                    Err(error) => onetdns_core::warn!(
                        event = "filter.service_schedule_failed",
                        %error,
                        "Could not apply the service blocking schedule; retrying next check"
                    ),
                }
            })
            .with_context(|| "Could not start the service blocking schedule thread")
    }

    /// Rebuilds the block engine from the current config and lists, and swaps it in. Returns the
    /// block and allow rule counts.
    pub(crate) fn rebuild(&self) -> Result<(usize, usize), String> {
        let request = self.builds.request();
        loop {
            let Some(turn) = self.builds.rebuild_turn(request) else {
                let engine = self.filter.load();
                return Ok((engine.block_count(), engine.allow_count()));
            };
            let current = self.runtime_cfg.load();
            let subscriptions = self.sub_meta.lock_recover().clone();
            let (overlay_block, overlay_allow) = self.overlay.lock_recover().clone();
            let blocked_services = self.service_set.lock_recover().clone();
            let refused_domains = self.refused_domains.lock_recover().clone();
            let rpz_texts = self.rpz_texts.lock_recover().clone();
            let built = build_filter_engine_for_config(
                &current,
                &FilterBuildInputs {
                    blocked_services: &blocked_services,
                    subscriptions: &subscriptions,
                    overlay_block: &overlay_block,
                    overlay_allow: &overlay_allow,
                    refused_domains: &refused_domains,
                    rpz_texts: &rpz_texts,
                    compiled_filter_cache: self.compiled_filter_cache.as_deref(),
                    subscription_cache_dir: self.subscription_cache_dir.as_deref(),
                    stop: &|| turn.superseded(),
                },
            );
            let engine = match built {
                Ok(engine) => engine,
                // The newer build decides; if it installs nothing, this one runs again.
                Err(_) if turn.superseded() => continue,
                Err(error) => return Err(error),
            };
            if let Some(dir) = self.subscription_cache_dir.as_deref() {
                release_subscription_lines(&self.sub_meta, dir);
            }
            let counts = (engine.block_count(), engine.allow_count());
            self.filter.store(Arc::new(engine));
            turn.installed();
            return Ok(counts);
        }
    }

    /// Downloads the subscribed lists and rebuilds; returns the block and allow rule counts. Setting
    /// `stop` ends the downloads. When the rebuild fails, the previous lists go back.
    pub(crate) fn refresh_url_lists(
        &self,
        stop: &Arc<AtomicBool>,
    ) -> Result<(usize, usize), String> {
        let _guard = try_list_refresh_lock(&self.list_refresh_lock)?;
        let urls = self.sub_urls.lock_recover().clone();
        let disabled = self.sub_disabled.lock_recover().clone();
        let presets = self.preset_urls.lock_recover().clone();
        let active = active_subscription_urls(&urls, &disabled, &presets);
        let previous = self.sub_meta.lock_recover().clone();
        let meta = fetch_blocklists_meta(
            &active,
            &self.blocklist_resolver,
            &previous,
            self.subscription_cache_dir.as_deref(),
            stop,
        )
        .ok_or(LIST_REFRESH_STOPPED)?;
        *self.sub_meta.lock_recover() = meta;
        self.rebuild().map_err(|error| {
            *self.sub_meta.lock_recover() = previous;
            with_rollback_result(
                error,
                "Could not restore the previous runtime state of URL blocklists",
                self.rebuild().map(|_| ()),
            )
        })
    }

    /// Starts the jobs that fetch the URL blocklists, the RPZ feeds, and the service catalog on
    /// their schedule; they end when `stop` is set, and downloads in progress end with them.
    /// Started again, they go on from where the last ones left off. The caller joins the old jobs
    /// before starting new ones.
    pub(crate) fn spawn_refresh(
        &self,
        stop: &Arc<AtomicBool>,
    ) -> BoxResult<Vec<(&'static str, std::thread::JoinHandle<()>)>> {
        *self.refresh_stop.lock_recover() = stop.clone();
        let state = self.clone();
        let lists = self.spawn_list_refresh(stop, move |stop| state.refresh_url_lists(stop))?;
        Ok(vec![
            ("blocklist-refresh", lists),
            ("rpz-refresh", self.spawn_rpz_refresh(stop)?),
            ("service-catalog", self.spawn_service_catalog(stop)?),
        ])
    }

    /// Starts the job that runs `refresh` whenever the URL blocklists are due.
    fn spawn_list_refresh(
        &self,
        stop: &Arc<AtomicBool>,
        refresh: impl Fn(&Arc<AtomicBool>) -> Result<(usize, usize), String> + Send + 'static,
    ) -> BoxResult<std::thread::JoinHandle<()>> {
        let interval = self.list_refresh_secs.clone();
        let generation = self.list_generation.clone();
        let progress = self.lists_progress.clone();
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("blocklist-refresh".into())
            .spawn(move || loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let now_generation = generation.load(Ordering::Acquire);
                if progress
                    .lock_recover()
                    .due(now_generation, interval.load(Ordering::Acquire))
                {
                    match refresh(&stop) {
                        Ok((block, _)) => {
                            onetdns_core::info!(event = "filter.subscription_applied", block, "Applied downloaded blocklists")
                        }
                        Err(error) if error == LIST_REFRESH_STOPPED => break,
                        Err(error) if error == LIST_REFRESH_BUSY => {
                            onetdns_core::info!(event = "filter.subscription_refresh_inflight", "A blocklist update is already running")
                        }
                        Err(error) => {
                            onetdns_core::warn!(event = "filter.subscription_refresh_failed", %error, "Could not update remote blocklists")
                        }
                    }
                    progress.lock_recover().fetched(now_generation);
                }
                if sleep_or_shutdown(LIST_REFRESH_TICK_SECS, &stop) {
                    break;
                }
            })
            .with_context(|| "Could not start the URL blocklist refresh thread")
    }

    /// Starts the job that fetches the RPZ feeds whenever they are due.
    fn spawn_rpz_refresh(&self, stop: &Arc<AtomicBool>) -> BoxResult<std::thread::JoinHandle<()>> {
        let state = self.clone();
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("rpz-refresh".into())
            .spawn(move || loop {
                if stop.load(Ordering::Relaxed)
                    || !state.refresh_rpz(&stop)
                    || sleep_or_shutdown(LIST_REFRESH_TICK_SECS, &stop)
                {
                    break;
                }
            })
            .with_context(|| "Could not start the RPZ refresh thread")
    }

    /// Fetches the RPZ feeds if they are due and rebuilds, keeping the previous texts when the
    /// rebuild fails. False when `stop` ended the download.
    fn refresh_rpz(&self, stop: &Arc<AtomicBool>) -> bool {
        let generation = self.list_generation.load(Ordering::Acquire);
        let urls = self.rpz_urls.lock_recover().clone();
        let (due, fetched_urls) = {
            let progress = self.rpz_progress.lock_recover();
            let period = self.list_refresh_secs.load(Ordering::Acquire);
            (progress.due(generation, period), progress.urls.clone())
        };
        if !due || (urls.is_empty() && fetched_urls.is_empty()) {
            self.rpz_progress.lock_recover().generation = generation;
            return true;
        }
        let previous = self.rpz_texts.lock_recover().clone();
        let kept = rpz_texts_by_url(&fetched_urls, &previous, &urls);
        let Some(fetched) = fetch_rpz_texts(
            &urls,
            &self.blocklist_resolver,
            &kept,
            self.subscription_cache_dir.as_deref(),
            stop,
        ) else {
            return false;
        };
        *self.rpz_texts.lock_recover() = fetched;
        let applied = match self.rebuild() {
            Ok((block, _)) => {
                onetdns_core::info!(
                    event = "filter.rpz_applied",
                    block,
                    "Applied downloaded RPZ rules"
                );
                urls
            }
            Err(error) => {
                *self.rpz_texts.lock_recover() = previous;
                let error = with_rollback_result(
                    error,
                    "Could not restore the previous RPZ runtime state",
                    self.rebuild().map(|_| ()),
                );
                onetdns_core::warn!(event = "filter.rpz_rebuild_failed", %error, "Could not rebuild RPZ rules; keeping the previous rules");
                fetched_urls
            }
        };
        let mut progress = self.rpz_progress.lock_recover();
        progress.fetched(generation);
        progress.urls = applied;
        true
    }

    /// Starts the job that fetches the service catalog while a node blocks a service.
    fn spawn_service_catalog(
        &self,
        stop: &Arc<AtomicBool>,
    ) -> BoxResult<std::thread::JoinHandle<()>> {
        let state = self.clone();
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("service-catalog".into())
            .spawn(move || loop {
                if sleep_or_shutdown(service_catalog::TICK_SECS, &stop) {
                    break;
                }
                // Nodes that block no service make no request.
                let in_use = !state.service_set.lock_recover().is_empty()
                    || state
                        .runtime_cfg
                        .load()
                        .clients
                        .iter()
                        .any(|client| !client.blocked_services.is_empty());
                if !in_use || Uptime::now() < *state.services_due.lock_recover() {
                    continue;
                }
                let result = service_catalog::refresh(
                    &state.blocklist_resolver,
                    state.subscription_cache_dir.as_deref(),
                    &stop,
                );
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let wait = match &result {
                    Ok(_) => service_catalog::CHECK_INTERVAL,
                    Err(_) => service_catalog::RETRY_INTERVAL,
                };
                *state.services_due.lock_recover() = Uptime::now() + wait;
                match result {
                    Ok(false) => {}
                    Ok(true) => {
                        if let Err(error) = state.rebuild() {
                            onetdns_core::warn!(
                                event = "filter.services_rebuild_failed",
                                %error,
                                "Could not apply the updated service catalog; keeping the previous filter"
                            );
                        }
                    }
                    Err(error) => onetdns_core::warn!(
                        event = "filter.services_fetch_failed",
                        %error,
                        "Could not update the service catalog; retrying in an hour"
                    ),
                }
            })
            .with_context(|| "Could not start the service catalog thread")
    }

    /// The stop signal of the running refresh jobs, for a refresh started outside them.
    pub(crate) fn refresh_stop(&self) -> Arc<AtomicBool> {
        self.refresh_stop.lock_recover().clone()
    }
}

/// Where a refresh job left off, so a restarted one neither fetches again nor skips a due fetch.
#[derive(Debug, Default)]
struct RefreshProgress {
    /// When the lists were last fetched, or found complete in the cache; until then a fetch is due.
    fetched_at: Option<Uptime>,
    /// `list_generation` the last fetch saw.
    generation: u64,
    /// RPZ only: the URLs whose texts `rpz_texts` holds.
    urls: Vec<String>,
}

impl RefreshProgress {
    fn due(&self, generation: u64, period: u64) -> bool {
        self.fetched_at.is_none_or(|at| {
            generation != self.generation
                || (period > 0 && at.elapsed() >= Duration::from_secs(period))
        })
    }

    fn fetched(&mut self, generation: u64) {
        self.fetched_at = Some(Uptime::now());
        self.generation = generation;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    const NO_SETTLE: Duration = Duration::ZERO;

    /// The worker on its own thread. A failing test leaves it behind rather than waiting on it.
    struct Worker {
        shutdown: Arc<AtomicBool>,
        thread: std::thread::JoinHandle<()>,
    }

    impl Worker {
        /// Returns once the worker sleeps, so what wakes it is what the test does next.
        fn spawn(
            deferred: &Arc<DeferredRebuild>,
            settle: Duration,
            rebuild: impl Fn() -> Result<(usize, usize), String> + Send + 'static,
        ) -> Self {
            let shutdown = Arc::new(AtomicBool::new(false));
            let thread = {
                let (deferred, shutdown) = (deferred.clone(), shutdown.clone());
                std::thread::spawn(move || deferred.run(&rebuild, &shutdown, settle))
            };
            std::thread::sleep(Duration::from_millis(100));
            Self { shutdown, thread }
        }

        /// Stops the worker once `done` holds.
        fn stop_when(self, done: impl Fn() -> bool) {
            crate::testing::wait_until("작업자가 요청을 처리하지 못했습니다", done);
            self.stop();
        }

        /// How long the worker takes to end once stopped.
        fn stop(self) -> Duration {
            let stopping = std::time::Instant::now();
            crate::threads::raise(&self.shutdown);
            crate::testing::wait_until(
                "멈추라는 신호가 작업자를 깨우지 않았습니다",
                || self.thread.is_finished(),
            );
            let stopped = stopping.elapsed();
            self.thread.join().unwrap();
            stopped
        }
    }

    /// A build that counts itself and ends with `result`.
    fn counted(
        builds: &Arc<AtomicUsize>,
        result: Result<(usize, usize), String>,
    ) -> impl Fn() -> Result<(usize, usize), String> + Send + 'static {
        let builds = builds.clone();
        move || {
            builds.fetch_add(1, Ordering::SeqCst);
            result.clone()
        }
    }

    fn pending(deferred: &DeferredRebuild) -> bool {
        deferred.status_json().contains("\"pending\":true")
    }

    #[test]
    fn requests_made_during_a_build_merge_into_one_later_build() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let rebuild = {
            let (deferred, builds) = (deferred.clone(), builds.clone());
            move || {
                if builds.fetch_add(1, Ordering::SeqCst) == 0 {
                    for _ in 0..5 {
                        deferred.request();
                    }
                }
                Ok((0, 0))
            }
        };
        deferred.request();
        Worker::spawn(&deferred, NO_SETTLE, rebuild)
            .stop_when(|| builds.load(Ordering::SeqCst) >= 2 && !pending(&deferred));
        assert_eq!(builds.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_failed_build_is_reported_and_the_next_success_clears_it() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        deferred.request();
        let failing = counted(&builds, Err("bad \"rule\"".to_string()));
        Worker::spawn(&deferred, NO_SETTLE, failing)
            .stop_when(|| builds.load(Ordering::SeqCst) == 1 && !pending(&deferred));
        assert_eq!(
            deferred.status_json(),
            "{\"pending\":false,\"error\":\"bad \\\"rule\\\"\"}"
        );

        deferred.request();
        Worker::spawn(&deferred, NO_SETTLE, counted(&builds, Ok((0, 0))))
            .stop_when(|| builds.load(Ordering::SeqCst) == 2 && !pending(&deferred));
        assert_eq!(deferred.status_json(), "{\"pending\":false,\"error\":null}");
    }

    #[test]
    fn a_panicking_build_does_not_stay_pending() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let rebuild = {
            let builds = builds.clone();
            move || -> Result<(usize, usize), String> {
                builds.fetch_add(1, Ordering::SeqCst);
                panic!("build panicked");
            }
        };
        deferred.request();
        Worker::spawn(&deferred, NO_SETTLE, rebuild)
            .stop_when(|| builds.load(Ordering::SeqCst) == 1 && !pending(&deferred));
        assert!(deferred.status_json().contains("stopped unexpectedly"));
    }

    #[test]
    fn a_request_or_a_stop_wakes_the_idle_worker_at_once() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let worker = Worker::spawn(&deferred, NO_SETTLE, counted(&builds, Ok((0, 0))));
        let requested = std::time::Instant::now();
        deferred.request();
        crate::testing::wait_until(
            "요청이 쉬던 작업자를 깨우지 않았습니다",
            || builds.load(Ordering::SeqCst) == 1 && !pending(&deferred),
        );
        let built = requested.elapsed();
        std::thread::sleep(Duration::from_millis(100));
        let stopped = worker.stop();
        assert!(
            built.max(stopped) < crate::threads::SHUTDOWN_POLL / 2,
            "요청과 멈추라는 신호는 쉬던 작업자를 바로 깨워야 합니다: {built:?}, {stopped:?}"
        );
    }

    #[test]
    fn a_stop_drops_the_request_the_worker_is_waiting_out() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let settle = Duration::from_secs(3600);
        let worker = Worker::spawn(&deferred, settle, counted(&builds, Ok((0, 0))));
        deferred.request();
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            pending(&deferred),
            "요청을 모으는 동안에도 반영할 변경이 남았다고 알려야 합니다"
        );
        let stopped = worker.stop();
        assert!(
            stopped < crate::threads::SHUTDOWN_POLL / 2,
            "더 올 요청을 기다리던 작업자도 멈추라는 신호에 바로 깨야 합니다: {stopped:?}"
        );
        assert_eq!(
            builds.load(Ordering::SeqCst),
            0,
            "멈출 때 기다리던 요청은 빌드하지 않아야 합니다"
        );
    }

    #[test]
    fn lists_are_fetched_first_then_when_they_change_or_their_period_passes() {
        let mut progress = RefreshProgress::default();
        assert!(progress.due(1, 2), "가져온 적 없는 목록은 가져와야 합니다");
        progress.fetched(1);
        assert!(
            !progress.due(1, 2),
            "방금 가져온 목록을 다시 가져오면 안 됩니다"
        );
        assert!(progress.due(2, 2), "목록이 바뀌면 가져와야 합니다");
        progress.fetched_at = Some(Uptime::now() - Duration::from_secs(2));
        assert!(progress.due(1, 2), "주기가 지나면 가져와야 합니다");
        assert!(
            !progress.due(1, 0),
            "주기가 0 이면 시간이 지나도 가져오면 안 됩니다"
        );
    }

    #[test]
    fn the_worker_stops_on_shutdown_without_a_request() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        Worker::spawn(&deferred, NO_SETTLE, counted(&builds, Ok((0, 0)))).stop();
        assert_eq!(builds.load(Ordering::SeqCst), 0);
        assert!(!pending(&deferred));
    }

    /// A started `FilterState` without lists.
    fn started_filters() -> (FilterState, ServiceCleanup) {
        let cfg = Config::from_toml_str("").unwrap();
        let runtime_cfg = Arc::new(SnapshotCell::from_pointee(cfg.clone()));
        let resolver: onetdns_http::HostResolver = Arc::new(|_, _| Ok(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let cleanup = ServiceCleanup::new(shutdown.clone());
        let filters =
            FilterState::start(&cfg, &runtime_cfg, None, &resolver, &shutdown, &cleanup).unwrap();
        (filters, cleanup)
    }

    /// Like `started_filters`, with the lists due as if never fetched.
    fn filters_with_lists_due() -> (FilterState, ServiceCleanup) {
        let (filters, cleanup) = started_filters();
        filters.lists_progress.lock_recover().fetched_at = None;
        (filters, cleanup)
    }

    fn wait_for(failure: &str, done: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "{failure}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn stop_and_join(stop: &AtomicBool, job: std::thread::JoinHandle<()>) {
        crate::threads::raise(stop);
        job.join().unwrap();
    }

    #[test]
    fn restarted_refresh_goes_on_without_fetching_again() {
        let calls = Arc::new(AtomicUsize::new(0));
        let refresh = {
            let calls = calls.clone();
            move |_: &Arc<AtomicBool>| -> Result<(usize, usize), String> {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok((0, 0))
            }
        };
        let (filters, cleanup) = filters_with_lists_due();
        let stop = Arc::new(AtomicBool::new(false));
        let job = filters.spawn_list_refresh(&stop, refresh.clone()).unwrap();
        wait_for("첫 갱신이 돌지 않았습니다", || {
            calls.load(Ordering::SeqCst) == 1
        });
        stop_and_join(&stop, job);

        let stop = Arc::new(AtomicBool::new(false));
        let job = filters.spawn_list_refresh(&stop, refresh).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        stop_and_join(&stop, job);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "다시 시작한 작업이 목록을 또 가져왔습니다"
        );
        cleanup.shutdown_and_join();
    }

    #[test]
    /// The refresh stands in for a download that ends when its stop flag is set.
    fn stopping_ends_the_refresh_in_progress_and_the_next_job_redoes_it() {
        let calls = Arc::new(AtomicUsize::new(0));
        let refresh = {
            let calls = calls.clone();
            move |stop: &Arc<AtomicBool>| -> Result<(usize, usize), String> {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    for _ in 0..1000 {
                        if stop.load(Ordering::Acquire) {
                            return Err(LIST_REFRESH_STOPPED.to_string());
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                Ok((0, 0))
            }
        };
        let (filters, cleanup) = filters_with_lists_due();
        let stop = Arc::new(AtomicBool::new(false));
        let job = filters.spawn_list_refresh(&stop, refresh.clone()).unwrap();
        wait_for("첫 갱신이 시작되지 않았습니다", || {
            calls.load(Ordering::SeqCst) == 1
        });
        stop_and_join(&stop, job);

        let stop = Arc::new(AtomicBool::new(false));
        let job = filters.spawn_list_refresh(&stop, refresh).unwrap();
        wait_for(
            "멈춘 갱신을 다음 작업이 다시 하지 않았습니다",
            || calls.load(Ordering::SeqCst) == 2,
        );
        stop_and_join(&stop, job);
        cleanup.shutdown_and_join();
    }

    #[test]
    fn a_refresh_started_outside_the_jobs_stops_with_them() {
        let (filters, cleanup) = started_filters();
        let stop = Arc::new(AtomicBool::new(false));
        let jobs = filters.spawn_refresh(&stop).unwrap();
        assert!(
            Arc::ptr_eq(&filters.refresh_stop(), &stop),
            "관리 API 가 시작한 목록 갱신이 지금 도는 작업과 함께 멈추지 않습니다"
        );
        crate::threads::raise(&stop);
        for (_, job) in jobs {
            job.join().unwrap();
        }
        cleanup.shutdown_and_join();
    }

    /// Runs a configuration change on another thread while `turn` builds, and returns once the
    /// change is done. `install` says whether the change installs its engine.
    fn change_during(builds: &FilterBuilds, turn: BuildTurn<'_>, install: bool) {
        std::thread::scope(|scope| {
            let change = scope.spawn(|| {
                let turn = builds.change_turn();
                if install {
                    turn.installed();
                }
            });
            wait_for(
                "설정 변경이 기다리는데 도는 재구성이 멈추라는 신호를 받지 못했습니다",
                || turn.superseded(),
            );
            drop(turn);
            change.join().unwrap();
        });
    }

    #[test]
    /// The change reads newer inputs, so the rebuild it stopped has nothing left to do.
    fn a_configuration_change_stops_a_running_rebuild_and_stands_in_for_it() {
        let builds = FilterBuilds::default();
        let request = builds.request();
        let turn = builds.rebuild_turn(request).unwrap();
        change_during(&builds, turn, true);
        assert!(
            builds.rebuild_turn(request).is_none(),
            "설정 변경이 반영한 요청을 다시 빌드합니다"
        );
    }

    #[test]
    fn a_rebuild_stopped_for_a_change_that_installed_nothing_runs_again() {
        let builds = FilterBuilds::default();
        let request = builds.request();
        let turn = builds.rebuild_turn(request).unwrap();
        change_during(&builds, turn, false);
        assert!(
            builds.rebuild_turn(request).is_some(),
            "엔진을 바꾸지 못한 설정 변경에 밀린 재구성이 다시 돌지 않습니다"
        );
    }

    #[test]
    /// The rebuild that starts again reflects both requests, so the older one no longer stops it.
    fn a_newer_request_stops_the_running_rebuild_and_one_build_covers_both() {
        let builds = FilterBuilds::default();
        let first = builds.request();
        let turn = builds.rebuild_turn(first).unwrap();
        assert!(!turn.superseded());
        let second = builds.request();
        assert!(
            turn.superseded(),
            "새 요청이 들어왔는데 도는 재구성이 멈추지 않습니다"
        );
        drop(turn);

        let turn = builds.rebuild_turn(first).unwrap();
        assert!(
            !turn.superseded(),
            "두 요청을 모두 반영하는 빌드가 다시 멈춥니다"
        );
        turn.installed();
        drop(turn);
        assert!(
            builds.rebuild_turn(second).is_none(),
            "이미 반영한 요청을 다시 빌드합니다"
        );
    }

    #[test]
    /// The change read its inputs before the request, so it cannot stand in for it.
    fn a_request_made_while_a_change_builds_still_builds_after_it() {
        let builds = FilterBuilds::default();
        let change = builds.change_turn();
        let request = builds.request();
        change.installed();
        drop(change);
        assert!(
            builds.rebuild_turn(request).is_some(),
            "설정 변경 도중에 들어온 요청을 건너뜁니다"
        );
    }
}
