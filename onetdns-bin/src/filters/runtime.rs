//! The filter engine of one generation, and the job that keeps its lists current.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use onetdns_config::Config;
use onetdns_core::{MutexExt, SnapshotCell};
use onetdns_filter::{BlockEngine, SharedFilter};

use super::build::{build_filter, service_blocking_paused, BuiltFilter};
use super::builds::FilterBuilds;
use super::service_catalog::{self, CatalogRefresh};
use super::sources::{self, Claim, SourceStore};
use super::worker::{DeferredRebuild, PACE};
use crate::error::{BoxResult, Context};
use crate::native::config::map_block;
use crate::threads::{sleep_or_shutdown, ServiceCleanup};

/// Holds the downloaded lists and the service catalog; `None` without a config file.
pub(crate) fn blocklist_cache_dir(config_path: Option<&Path>) -> Option<PathBuf> {
    config_path
        .and_then(Path::parent)
        .map(|dir| dir.join("blocklist-cache"))
}

/// How often the refresh job looks for lists that are due: a list added to the config is fetched up
/// to this late.
const REFRESH_TICK_SECS: u64 = 5;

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
    refresh_stop: Arc<Mutex<Arc<AtomicBool>>>,
}

impl FilterState {
    /// Builds the first engine from the lists saved on disk and starts the rebuild worker.
    /// `spawn_refresh` starts the downloads.
    pub(crate) fn start(
        runtime_cfg: &Arc<SnapshotCell<Config>>,
        config_path: Option<&Path>,
        resolver: &onetdns_http::HostResolver,
        shutdown: &Arc<AtomicBool>,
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

    /// Starts the job that fetches the lists and the service catalog when they are due. It ends
    /// when `stop` is set, along with a download in progress. The caller joins the old job before
    /// starting a new one, which goes on from where the old one left off.
    pub(crate) fn spawn_refresh(
        &self,
        stop: &Arc<AtomicBool>,
    ) -> BoxResult<std::thread::JoinHandle<()>> {
        *self.refresh_stop.lock_recover() = stop.clone();
        let state = self.clone();
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("filter-refresh".into())
            .spawn(move || loop {
                state.refresh_due(&stop);
                if sleep_or_shutdown(REFRESH_TICK_SECS, &stop) {
                    break;
                }
            })
            .with_context(|| "Could not start the filter list refresh thread")
    }

    fn refresh_due(&self, stop: &Arc<AtomicBool>) {
        self.sources
            .drop_unconfigured(&self.builds, &self.runtime_cfg);
        let cfg = self.runtime_cfg.load();
        let active = sources::active(&cfg);
        self.sources.adopt(&active);
        let period =
            (cfg.list_refresh_secs > 0).then(|| Duration::from_secs(cfg.list_refresh_secs));
        let mut changed = false;
        for source in self.sources.due(&active, period) {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            // A list that another job is fetching needs no second download.
            if let Some(claim) = self.sources.claim(&source) {
                changed |= claim.refresh(&self.builds, stop) == Ok(true);
            }
        }
        // Nodes that block no service make no request.
        if service_catalog::in_use(&cfg) && !stop.load(Ordering::Relaxed) {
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
            self.rebuild_for_job()?;
        }
        match errors.len() {
            0 => Ok(()),
            1 if total == 1 => Err(errors.remove(0)),
            failed => Err(format!("Lists that could not be updated: {failed}/{total}")),
        }
    }

    /// Rebuilds before it returns, so that a job that succeeded has taken effect. After a failure
    /// the worker tries again.
    pub(crate) fn rebuild_for_job(&self) -> Result<(), String> {
        self.rebuild()
            .map(|_| ())
            .inspect_err(|_| self.deferred_rebuild.request())
    }

    /// The stop signal of the refresh job, for a download started outside it.
    pub(crate) fn refresh_stop(&self) -> Arc<AtomicBool> {
        self.refresh_stop.lock_recover().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;
    use onetdns_core::{ClientInfo, FilterEngine, FilterVerdict, Transport};

    use crate::filters::sources::Source;

    const URL: &str = "https://lists.example/ads.txt";

    /// The state a server with this config file starts with; no list server can be reached.
    fn started(dir: &ScratchDir, config: &str) -> (FilterState, ServiceCleanup) {
        let cfg = Config::from_toml_str(config).unwrap();
        let runtime_cfg = Arc::new(SnapshotCell::from_pointee(cfg));
        let resolver: onetdns_http::HostResolver = Arc::new(|_, _| Ok(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let cleanup = ServiceCleanup::new(shutdown.clone());
        let path = dir.join("OnetDNS.toml");
        let state =
            FilterState::start(&runtime_cfg, Some(&path), &resolver, &shutdown, &cleanup).unwrap();
        (state, cleanup)
    }

    fn blocks(state: &FilterState, name: &str) -> bool {
        let client = ClientInfo {
            source_ip: "192.0.2.1".parse().unwrap(),
            client_id: None,
            transport: Transport::Do53Udp,
            authenticated: false,
        };
        let name = onetdns_proto::Name::from_str(name).unwrap();
        let verdict = state
            .filter
            .load()
            .verdict(&name, onetdns_proto::RecordType::A, &client);
        matches!(verdict, FilterVerdict::Block(_))
    }

    #[test]
    /// A list server decides what is in the copy, so a bad one must not keep DNS from starting.
    fn the_server_starts_without_a_list_whose_copy_is_unusable() {
        let dir = ScratchDir::new();
        let config = format!("blocklist_urls = [\"{URL}\"]\nblock_rules = [\"||own.example^\"]\n");
        let lists = blocklist_cache_dir(Some(&dir.join("OnetDNS.toml"))).unwrap();
        SourceStore::offline(&lists).save(&Source::blocklist(URL), "||listed.example^\n");
        let (state, cleanup) = started(&dir, &config);
        assert!(blocks(&state, "listed.example"));
        cleanup.shutdown_and_join();

        for entry in std::fs::read_dir(&lists).unwrap().flatten() {
            if entry.path().extension().is_some_and(|name| name == "list") {
                let mut text = std::fs::read(entry.path()).unwrap();
                text.extend(std::iter::repeat_n(b'a', 1024 * 1024 + 1));
                std::fs::write(entry.path(), text).unwrap();
            }
        }
        let (state, cleanup) = started(&dir, &config);
        assert!(blocks(&state, "own.example"));
        assert!(!blocks(&state, "listed.example"));
        cleanup.shutdown_and_join();
    }

    #[test]
    fn a_schedule_that_turned_since_the_build_is_noticed_until_a_build_follows_it() {
        let dir = ScratchDir::new();
        let (state, cleanup) = started(&dir, "blocked_services = [\"youtube\"]\n");
        assert!(!state.behind_schedule());
        let paused = Config::from_toml_str(
            "blocked_services = [\"youtube\"]\n\
             [[service_schedule]]\ndays = [\"all\"]\nstart = \"00:00\"\nend = \"12:00\"\n\
             [[service_schedule]]\ndays = [\"all\"]\nstart = \"12:00\"\nend = \"00:00\"\n",
        )
        .unwrap();
        state.runtime_cfg.store(Arc::new(paused));
        assert!(state.behind_schedule());
        state.rebuild().unwrap();
        assert!(!state.behind_schedule());
        cleanup.shutdown_and_join();
    }

    #[test]
    fn a_refresh_started_outside_the_jobs_stops_with_them() {
        let dir = ScratchDir::new();
        let (filters, cleanup) = started(&dir, "");
        let stop = Arc::new(AtomicBool::new(false));
        let job = filters.spawn_refresh(&stop).unwrap();
        assert!(
            Arc::ptr_eq(&filters.refresh_stop(), &stop),
            "관리 API 가 시작한 목록 갱신이 지금 도는 작업과 함께 멈추지 않습니다"
        );
        crate::threads::raise(&stop);
        job.join().unwrap();
        cleanup.shutdown_and_join();
    }

    #[test]
    fn the_refresh_job_fetches_a_list_added_to_the_running_config() {
        let dir = ScratchDir::new();
        let (filters, cleanup) = started(&dir, "");
        let source = Source::blocklist(URL);
        let stop = Arc::new(AtomicBool::new(false));
        let with_list = Config::from_toml_str(&format!("blocklist_urls = [\"{URL}\"]\n"));
        filters.runtime_cfg.store(Arc::new(with_list.unwrap()));
        let job = filters.spawn_refresh(&stop).unwrap();
        crate::testing::wait_until(
            "추가한 목록을 받으려고 하지 않았습니다",
            || filters.sources.status(&source).error.is_some(),
        );
        crate::threads::raise(&stop);
        job.join().unwrap();
        cleanup.shutdown_and_join();
    }
}
