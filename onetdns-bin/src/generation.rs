//! The serving loop. Each generation serves one config; a restart starts the next only after
//! the previous one has released its threads and listeners.

mod control;
mod handler;
pub(crate) mod handoff;
/// Config swaps without restart.
pub(crate) mod hot_apply;
mod jobs;

pub(crate) use control::{build_user_creds, control_proxy_policy};
pub(crate) use jobs::GenerationJobs;

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use onetdns_config::{AclUnlisted, Config};
use onetdns_core::{AccessControl, MutexExt, RateLimiter, SnapshotCell};
use onetdns_edge::{dhcp, dhcp6};

use crate::cluster::{raft_restart, RaftProcessCleanup};
use crate::config::auto::{apply_web_defaults, start_config, start_without_web};
use crate::config::{
    backend_uses_forward, install_restart, HotConfigApply, RestartHook, RestartHooks,
};
use crate::control_api::{issue_setup_code, JobRegistry};
use crate::edge::{lease_sync_restart, start_edge_services};
use crate::error::{BoxResult, Context};
use crate::native::config::{
    build_policy_engine, runtime_access_control, runtime_rate_limiters, telemetry_consumed,
    DynamicAccessControl, DynamicRateLimiter, NativeHotState,
};
use crate::os::shutdown::install_shutdown_handler;
use crate::resolver::host::{blocklist_host_resolver, revocation_host_resolver};
use crate::resolver::upstream::stats::{load_upstream_stats, upstream_stats_path};
use crate::resolver::upstream::{build_forward_backend, ensure_resolution_sources_not_self};
use crate::threads::{JobGroup, ServiceCleanup};
use crate::tls_material::install_upstream_tls_policy;
use crate::transport::dnscrypt::{reconcile_dnscrypt, DnscryptIdentitySlot};
use crate::transport::{reconcile_listeners, spawn_tls_cert_watch, ListenerSet, TlsSlots};
use crate::zones::signing::rollover_restart;
use crate::zones::{spawn_zone_watch, ZoneState};
use crate::{
    cache, control_api, filters, native, os::mac, supervisor, tls_material, transport::doh,
    transport::odoh, tui, update, zones::tsig,
};
use handler::{build_native_server, NativeDeps};
use hot_apply::slot_host_resolver;
use jobs::singletons_restart;

/// Runs the server in this process without a supervisor. Unless supervised, it handles the
/// update record and rolls back a trial version that exits with an error before it is ready;
/// after an apply-and-stop it starts the swapped binary.
pub(crate) fn serve_directly(config: Option<PathBuf>, no_web: bool) -> BoxResult<()> {
    if !update::install::supervised_child() {
        match update::trial::on_start(&mut || {}) {
            update::trial::Startup::Normal => {}
            update::trial::Startup::Trial(trial) => update::trial::hold(trial),
            update::trial::Startup::Reverted => update::launch::start_reverted(),
        }
    }
    let result = run(config, no_web);
    if let Err(error) = &result {
        if update::trial::revert_after_error(error) {
            update::launch::start_reverted();
        }
    }
    if result.is_ok() && update::launch::restart_requested() {
        return Err(crate::anyhow!(update::launch::start_installed()));
    }
    result
}

/// Each config reload starts a new generation after the old one has released its threads and
/// listeners, so ports are free.
pub(crate) fn run(config_path: Option<PathBuf>, no_web: bool) -> BoxResult<()> {
    let _raft_process_cleanup = RaftProcessCleanup;
    start_without_web(no_web);
    let mut config_path = config_path;
    // A supervisor has already looked for the config file and passed what it found.
    if !update::install::supervised_child() {
        config_path = start_config(config_path, no_web)?;
    }
    let stop = install_shutdown_handler();
    update::launch::register(stop.clone());

    let shared = ServeShared::default();
    let joined = supervisor::join(&shared.links)?;
    let _console = tui::start(
        shared.metrics.clone(),
        shared.console.clone(),
        stop.clone(),
        joined.console,
    );
    let ready_callback = Arc::new(Mutex::new(joined.ready));
    run_generations(
        config_path.as_deref(),
        &shared.applied_config_text,
        &shared.start_failure,
        &shared.control_jobs,
        |mut cfg, start_file| {
            apply_web_defaults(&mut cfg, config_path.as_deref());
            let session_checkpoint = shared.sessions.checkpoint();
            let ready_slot = ready_callback.clone();
            let attempt_ready: Box<dyn FnOnce() + Send> = Box::new(move || {
                update::trial::commit_active();
                if let Some(callback) = ready_slot.lock_recover().take() {
                    callback();
                }
            });
            let result = serve(
                cfg,
                start_file,
                config_path.clone(),
                shared.clone(),
                Some(stop.clone()),
                Some(attempt_ready),
            );
            if result.is_err() {
                shared.sessions.restore(session_checkpoint);
            }
            result
        },
    )
}

/// The config file as the loop read it for a generation.
#[derive(Clone)]
pub(crate) struct StartFile {
    /// What a later change to the file is judged against.
    pub(crate) text: onetdns_core::SecretString,
    /// Whether the generation runs `text`. When the file could not start, the generation runs the
    /// last text that started instead, which stays the last applied text.
    pub(crate) runs: bool,
}

/// Runs generations until one exits. When the config file cannot start, the next generation runs
/// the last text that started, and the file stays as it is: it holds what was asked for, including
/// what the cluster agreed on, and a restarted process reads only the file. `failed` then says why.
/// A generation that reloads leaves `dashboard` running for the next one, so the loop stops it once
/// none follows.
fn run_generations(
    path: Option<&std::path::Path>,
    applied: &ConfigTextSlot,
    failed: &StartFailureSlot,
    dashboard: &JobGroup,
    mut serve: impl FnMut(Config, Option<StartFile>) -> BoxResult<bool>,
) -> BoxResult<()> {
    // The error the file failed with, and the text running in its place.
    let mut recovery: Option<(String, onetdns_core::SecretString)> = None;
    let result = loop {
        let next = match &recovery {
            None => file_config(path),
            Some((_, last)) => last_config(path, last),
        };
        let mut tried = None;
        match next.map_err(Into::into).and_then(|(cfg, file)| {
            tried = file
                .as_ref()
                .filter(|file| file.runs)
                .map(|file| file.text.clone());
            serve(cfg, file)
        }) {
            Ok(false) => break Ok(()),
            Ok(true) => {
                recovery = None;
                onetdns_core::info!(
                    event = "config.reload_restarted",
                    "Restarted the DNS service after reloading the configuration"
                );
            }
            Err(error) => {
                if let Some((first_error, _)) = recovery {
                    break Err(crate::anyhow!(format!(
                        "Could not apply the new configuration, and could not recover the service with the last working configuration either: new configuration error={first_error}; recovery configuration error={error}"
                    )));
                }
                let Some(last) = fallback_text(path, applied) else {
                    break Err(error);
                };
                onetdns_core::error!(
                    event = "config.start_failed_rollback",
                    %error,
                    "Could not start with the configuration file; running the last configuration that started and leaving the file as it is"
                );
                *failed.lock_recover() = tried.map(|text| StartFailure {
                    text,
                    error: error.to_string(),
                });
                recovery = Some((error.to_string(), last));
            }
        }
    };
    dashboard.retire_all();
    result
}

fn file_config(
    path: Option<&std::path::Path>,
) -> Result<(Config, Option<StartFile>), onetdns_config::ConfigError> {
    let Some(path) = path else {
        return Ok((Config::load_or_default(None)?, None));
    };
    let text = onetdns_core::SecretString::from(Config::read_text(path)?);
    let cfg = Config::from_toml_str(&text)?;
    Ok((cfg, Some(StartFile { text, runs: true })))
}

/// The last text that started, with the config file as it is now.
fn last_config(
    path: Option<&std::path::Path>,
    last: &onetdns_core::SecretString,
) -> Result<(Config, Option<StartFile>), onetdns_config::ConfigError> {
    let file = path
        .and_then(|path| Config::read_text(path).ok())
        .map(|text| StartFile {
            text: text.into(),
            runs: false,
        });
    Ok((Config::from_toml_str(last)?, file))
}

/// The last text that started, when it can stand in for the config file: unless it is the text that
/// just failed.
fn fallback_text(
    path: Option<&std::path::Path>,
    applied: &ConfigTextSlot,
) -> Option<onetdns_core::SecretString> {
    let path = path?;
    let last = applied.lock_recover().clone()?;
    (Config::read_text(path).ok().as_deref() != Some(last.as_str())).then_some(last)
}

#[derive(Clone, Default)]
/// State that survives generations: the control listener and sign-in state.
pub(crate) struct ServeShared {
    sessions: onetdns_control::SessionStore,
    password_guesses: onetdns_control::PasswordGuesses,
    /// Taken over by the next generation when the bind address is unchanged.
    control_listener: Arc<Mutex<Option<TcpListener>>>,
    /// The same for `control_listen_https`.
    control_https_listener: Arc<Mutex<Option<TcpListener>>>,
    /// Dashboard threads that span generations; recreating them per generation would leave nobody
    /// accepting connections while lists load. The old thread stops after the next generation
    /// starts its own.
    control_jobs: Arc<JobGroup>,
    /// Long-running job progress across generations. Update jobs run to the end regardless of
    /// generation; a per-generation registry would strand their results and restart job numbers at
    /// 1, so the dashboard would read another job's result.
    pub(crate) jobs: Arc<JobRegistry>,

    pub(crate) metrics: tui::MetricsSlot,
    audit: Arc<Mutex<Option<onetdns_control::AuditLog>>>,
    /// What the console shows of the running generation.
    pub(crate) console: tui::GenerationSlot,

    /// Last config text that started.
    applied_config_text: ConfigTextSlot,
    /// The one before it, for rollback.
    previous_config_text: ConfigTextSlot,
    /// Why the config file did not start, while the last text that started runs in its place.
    start_failure: StartFailureSlot,

    pub(crate) links: Arc<handoff::Links>,
    mac_cache: Arc<mac::MacCache>,
}

/// Config text holding credentials, shared and zeroized on drop.
pub(crate) type ConfigTextSlot = Arc<Mutex<Option<onetdns_core::SecretString>>>;

/// A config file text a generation could not start, and the error it stopped with.
pub(crate) struct StartFailure {
    pub(crate) text: onetdns_core::SecretString,
    pub(crate) error: String,
}

pub(crate) type StartFailureSlot = Arc<Mutex<Option<StartFailure>>>;

impl ServeShared {
    /// Reuses the previous generation's recorder and store with new settings, so statistics and
    /// the query log survive reloads. A successor neither reads nor writes the saved ones: it adds
    /// its predecessor's counts later and saves only then, holding what it logs until the store
    /// opens.
    fn open_metrics(
        &self,
        cfg: &Config,
        config_path: Option<&std::path::Path>,
        successor: bool,
    ) -> BoxResult<(onetdns_control::Recorder, onetdns_control::Stats)> {
        let persist_opts = hot_apply::persist_opts(cfg, config_path);
        let mut slot = self.metrics.lock_recover();
        if let Some((recorder, stats)) = slot.as_ref() {
            onetdns_core::info!(
                event = "stats.channel_reused",
                "Applying the new configuration while keeping existing statistics and query log"
            );
            // A configuration that cannot be used leaves the running one as it was.
            let change = stats.prepare_persist(persist_opts.clone()).with_context(|| {
                "Could not start the DNS service because the new statistics or query log storage settings cannot be used"
            })?;
            recorder.reconfigure(
                cfg.querylog,
                hot_apply::anonymize_prefixes(cfg),
                cfg.querylog_ignored.clone(),
                cfg.querylog_capacity(),
                cfg.querylog_retention_secs,
                cfg.stats_retention_secs,
            );
            stats.commit_persist(change);
            onetdns_core::info!(
                event = "stats.persistence_reconfigured",
                querylog_dir = ?persist_opts.querylog_store.as_ref().map(|store| &store.dir),
                stats_file = ?persist_opts.stats_file,
                flush_secs = persist_opts.flush_secs,
                "Updated storage settings for statistics and the query log"
            );
            return Ok((recorder.clone(), stats.clone()));
        }
        let holds_for_store = successor && persist_opts.querylog_store.is_some();
        let pair = onetdns_control::channel(
            1024,
            cfg.querylog_capacity(),
            cfg.querylog_retention_secs,
            onetdns_control::RecorderOpts {
                querylog: cfg.querylog,
                anonymize: hot_apply::anonymize_prefixes(cfg),
                ignored: cfg.querylog_ignored.clone(),
                stats_retention_secs: cfg.stats_retention_secs,
            },
            if successor {
                onetdns_control::PersistOpts::default()
            } else {
                persist_opts
            },
        );
        if holds_for_store {
            pair.1.hold_for_store();
        }
        pair.1.flush_persisted().with_context(|| {
            "Could not start management because the statistics or query log storage cannot be used"
        })?;
        onetdns_core::debug!(
            event = "stats.channel_created",
            querylog_capacity = cfg.querylog_capacity(),
            history_retention_secs = cfg.stats_retention_secs,
            "Started collecting statistics"
        );
        *slot = Some((pair.0.clone(), pair.1.clone()));
        Ok(pair)
    }
}

/// Starts one generation (listeners, filters, zones, policy, control plane) and waits. Returns
/// true to reload, false to exit. On Linux with `run_as_user`, the first call must come before
/// any other thread exists, or privileges cannot be dropped.
pub(crate) fn serve(
    cfg: Config,
    start_file: Option<StartFile>,
    config_path: Option<PathBuf>,
    shared: ServeShared,
    external_stop: Option<Arc<AtomicBool>>,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
) -> BoxResult<bool> {
    prepare_process(&cfg)?;
    let mut generation = Generation::new(cfg, start_file, config_path, &shared, external_stop);
    let parts = generation.start_parts(&shared)?;
    let control = generation.start_control(&shared, &parts)?;
    let native_handler = generation.start_native(&parts)?;
    let mut running = generation.open_listeners(&shared, &parts, control, native_handler)?;
    running.go_live(&shared, on_ready, parts.blocklist_resolver.clone());
    Ok(running.wait_and_stop(&shared.links))
}

/// Applies the process-wide settings, then on Linux drops privileges before any thread starts.
fn prepare_process(cfg: &Config) -> BoxResult<()> {
    cfg.validate()?;
    ensure_resolution_sources_not_self(cfg).map_err(|error| crate::anyhow!(error))?;
    onetdns_core::log::set_level_or_default(cfg.log_level.as_deref());
    onetdns_dnssec::set_accept_expired(cfg.dnssec_accept_expired);
    onetdns_forward::set_query_source(cfg.query_source, cfg.query_source_v6);

    #[cfg(target_os = "linux")]
    if let Some(user) = cfg.run_as_user.as_deref() {
        // Called before any thread starts: the first generation drops privileges here, and later
        // threads inherit the kept capabilities and locks. Every generation calls it so one that
        // changed `run_as_user` does not keep running as the previous user without an error.
        if let Err(e) = crate::os::privdrop::drop_privileges(user, cfg.run_as_group.as_deref()) {
            return Err(crate::anyhow!(format!(
                "Could not start this configuration because process privileges could not be dropped: {e}"
            )));
        }
        onetdns_core::info!(
            event = "privdrop.applied",
            user,
            "Running with user and group privileges dropped and further privilege gain blocked"
        );
    }
    // The deadline and console threads also start after privileges are dropped; the deadline
    // thread execs when the deadline passes.
    update::trial::start_deadline_timer();
    tui::start_drawing();
    Ok(())
}

/// What every part of one generation shares: the config and file it started from, the flags that
/// end it, the threads it joins on the way out, and the slots its parts fill. Fields drop in this
/// order when a start fails, so the threads are joined before the predecessor link closes.
struct Generation {
    cfg: Config,
    runtime_cfg: Arc<SnapshotCell<Config>>,
    config_path: Option<PathBuf>,
    start_file: Option<StartFile>,
    slots: Slots,
    readiness: Arc<AtomicBool>,
    service_cleanup: ServiceCleanup,
    shutdown: Arc<AtomicBool>,
    reload: Arc<AtomicBool>,
    external_stop: Option<Arc<AtomicBool>>,
    exclusive: handoff::Exclusive,
    /// Set when this generation takes over from another process.
    predecessor: Option<handoff::PredecessorLink>,
    jobs: GenerationJobs,
    restarts: RestartHooks,
}

/// Handles a generation creates empty, for one part to fill and others to read.
#[derive(Default)]
struct Slots {
    /// Certificates live in a swappable slot: a new certificate applies from the next connection
    /// while listen sockets stay.
    tls: Arc<Mutex<Option<Arc<TlsSlots>>>>,
    /// `None` while not forwarding.
    forward_stats: Arc<Mutex<Option<onetdns_forward::ForwardStats>>>,
    /// The listeners the dashboard and console show.
    listener_reg: Arc<Mutex<Vec<(&'static str, String, String)>>>,
    dnscrypt_identity: DnscryptIdentitySlot,
    /// `None` while DHCPv4 is off.
    dhcp: Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
    /// `None` while DHCPv6 is off.
    dhcp6: Arc<Mutex<Option<Arc<Mutex<dhcp6::Lease6Pool>>>>>,
    /// `None` until the query handler is built.
    native_hot_state: Arc<Mutex<Option<NativeHotState>>>,
    cache: Arc<cache::CacheSlot>,
    query_handler: Arc<std::sync::OnceLock<std::sync::Weak<native::NativeServer>>>,
    /// Control-plane auth is built later; the slot is taken now so an accounts-only change can
    /// swap the list without touching DNS.
    console_auth: Arc<Mutex<Option<Arc<onetdns_control::Auth>>>>,
}

/// What the management API leaves to the listeners and to the running generation.
struct Control {
    auth: Arc<onetdns_control::Auth>,
    audit: onetdns_control::AuditLog,
    /// Served by the DoH listener when it shares the dashboard address.
    dashboard: doh::DashboardSlot,
    hot_apply: Arc<hot_apply::HotApplyDeps>,
}

/// What a generation starts before its management API and query handler.
struct Parts {
    forward_slot: native::ForwardSlot,
    /// What the forward backend was seeded with from the saved upstream statistics.
    upstream_seed: Vec<onetdns_forward::UpstreamStatReport>,
    /// Resolves the host names in the server's own HTTP requests.
    blocklist_resolver_slot: Arc<Mutex<onetdns_http::HostResolver>>,
    blocklist_resolver: onetdns_http::HostResolver,
    /// Resolves the OCSP and CRL hosts of upstream certificates.
    revocation_resolver_slot: Arc<Mutex<onetdns_http::HostResolver>>,
    filters: filters::runtime::FilterState,
    vendor_db: Arc<SnapshotCell<mac::VendorDb>>,
    mac_cache: Arc<mac::MacCache>,
    acl_state: Arc<DynamicAccessControl>,
    rate_state: Arc<DynamicRateLimiter>,
    zones: ZoneState,
    /// Incoming NOTIFY wakes secondary refresh.
    notify_kick: Arc<native::NotifyKick>,
    policy_engine: Arc<native::GatedSwap<onetdns_policy::PolicyEngine>>,
    recorder: onetdns_control::Recorder,
    stats: onetdns_control::Stats,
}

impl Generation {
    fn new(
        cfg: Config,
        start_file: Option<StartFile>,
        config_path: Option<PathBuf>,
        shared: &ServeShared,
        external_stop: Option<Arc<AtomicBool>>,
    ) -> Self {
        let jobs = GenerationJobs::new(shared.control_jobs.clone());
        let predecessor = shared.links.predecessor.lock_recover().take();
        let exclusive = handoff::Exclusive::new(jobs.clone(), predecessor.is_some());
        onetdns_core::info!(event = "serve.starting", mode = ?cfg.mode, backend = ?cfg.backend, "Starting DNS server");
        let shutdown = Arc::new(AtomicBool::new(false));
        let slots = Slots::default();
        let runtime_cfg = Arc::new(SnapshotCell::from_pointee(cfg.clone()));
        let readiness = Arc::<AtomicBool>::default();
        *shared.console.lock_recover() = Some(tui::Generation {
            cfg: runtime_cfg.clone(),
            ready: readiness.clone(),
            listeners: slots.listener_reg.clone(),
            upstreams: slots.forward_stats.clone(),
        });
        Self {
            cfg,
            runtime_cfg,
            config_path,
            start_file,
            slots,
            readiness,
            service_cleanup: ServiceCleanup::new(shutdown.clone()),
            shutdown,
            reload: Arc::default(),
            external_stop,
            exclusive,
            predecessor,
            jobs,
            restarts: RestartHooks::default(),
        }
    }

    /// Starts each part after the ones it needs.
    fn start_parts(&mut self, shared: &ServeShared) -> BoxResult<Parts> {
        let (forward_slot, upstream_seed) = self.start_forward()?;
        // The servers these resolvers ask change without restart; keeping the startup ones would
        // fetch lists from old servers after an address change, so only the inside is swapped.
        let blocklist_resolver_slot = Arc::new(Mutex::new(blocklist_host_resolver(&self.cfg)));
        let blocklist_resolver = slot_host_resolver(&blocklist_resolver_slot);
        let revocation_resolver_slot = Arc::new(Mutex::new(revocation_host_resolver(&self.cfg)));
        let filters = filters::runtime::FilterState::start(
            &self.runtime_cfg,
            self.config_path.as_deref(),
            &blocklist_resolver,
            &self.shutdown,
            &self.service_cleanup,
        )?;
        let vendor_db = self.start_edge(shared, &blocklist_resolver)?;
        install_upstream_tls_policy(&self.cfg, slot_host_resolver(&revocation_resolver_slot));
        let acl_state = Arc::new(DynamicAccessControl::new(runtime_access_control(&self.cfg)));
        let rate_state = Arc::new(DynamicRateLimiter::new(runtime_rate_limiters(&self.cfg)));
        log_generation_settings(&self.cfg, &rate_state);
        let (zones, notify_kick) = self.start_zones(&filters, &blocklist_resolver)?;
        let policy_engine = Arc::new(native::GatedSwap::new(Arc::new(
            build_policy_engine(&self.cfg).map_err(std::io::Error::other)?,
        )));
        let config_path = self.config_path.as_deref();
        let (recorder, stats) =
            shared.open_metrics(&self.cfg, config_path, self.exclusive.deferred())?;
        recorder.set_collecting(telemetry_consumed(&self.cfg, config_path));
        self.exclusive
            .install(
                &Arc::default(),
                handoff::persistence_restart(stats.clone(), self.config_path.clone()),
                &self.cfg,
            )
            .map_err(std::io::Error::other)?;
        Ok(Parts {
            forward_slot,
            upstream_seed,
            blocklist_resolver_slot,
            blocklist_resolver,
            revocation_resolver_slot,
            filters,
            vendor_db,
            mac_cache: shared.mac_cache.clone(),
            acl_state,
            rate_state,
            zones,
            notify_kick,
            policy_engine,
            recorder,
            stats,
        })
    }

    /// The forward backend, seeded with the upstream statistics the last process saved.
    fn start_forward(
        &self,
    ) -> BoxResult<(
        native::ForwardSlot,
        Vec<onetdns_forward::UpstreamStatReport>,
    )> {
        if !backend_uses_forward(self.cfg.backend) {
            return Ok((native::ForwardSlot::default(), Vec::new()));
        }
        let (forwarder, stats) =
            build_forward_backend(&self.cfg, None).map_err(|error| crate::anyhow!(error))?;
        let mut upstream_seed = Vec::new();
        if let Some(path) = upstream_stats_path(self.config_path.as_deref()) {
            upstream_seed = load_upstream_stats(&path);
            stats.seed(&upstream_seed);
        }
        *self.slots.forward_stats.lock_recover() = Some(stats);
        Ok((native::ForwardSlot::new(Some(forwarder)), upstream_seed))
    }

    /// Loads the MAC vendor database, follows the neighbor table, and starts the edge services
    /// and DHCP lease sync.
    fn start_edge(
        &mut self,
        shared: &ServeShared,
        blocklist_resolver: &onetdns_http::HostResolver,
    ) -> BoxResult<Arc<SnapshotCell<mac::VendorDb>>> {
        let cfg = &self.cfg;
        let vendor_db = Arc::new(SnapshotCell::new(Arc::new(mac::VendorDb::load(
            cfg.mac_vendor_db.as_deref(),
        ))));
        if cfg.dhcp_enable || cfg.dhcp6_enable {
            onetdns_core::info!(
                event = "dhcp.vendor_db_ready",
                oui_entries = vendor_db.load().len(),
                "Prepared the MAC vendor database for DHCP leases"
            );
        }
        shared
            .mac_cache
            .follow(cfg)
            .with_context(|| "Could not start the MAC neighbor refresh thread")?;
        let edge_restart: RestartHook = {
            let services = self.jobs.edge.clone();
            let (dhcp, dhcp6) = (self.slots.dhcp.clone(), self.slots.dhcp6.clone());
            let mac_cache = shared.mac_cache.clone();
            Arc::new(move |next: &Config| {
                start_edge_services(next, &services, &dhcp, &dhcp6, &mac_cache)
            })
        };
        self.exclusive
            .install(&Arc::default(), edge_restart, cfg)
            .map_err(std::io::Error::other)?;
        self.service_cleanup.track(
            self.jobs
                .spawn_retire(self.shutdown.clone(), self.reload.clone())
                .with_context(|| {
                    "Could not start the task that propagates shutdown to edge services"
                })?,
        );
        let lease_sync = lease_sync_restart(
            self.jobs.lease_sync.clone(),
            self.slots.dhcp.clone(),
            blocklist_resolver.clone(),
        );
        self.exclusive
            .install(&self.restarts.lease_sync, lease_sync, cfg)
            .map_err(std::io::Error::other)?;
        Ok(vendor_db)
    }

    /// Starts the zones and the jobs around them: the certificate watch, the singleton jobs, the
    /// zone watch, ZSK rollover, and zone transfers.
    fn start_zones(
        &mut self,
        filters: &filters::runtime::FilterState,
        blocklist_resolver: &onetdns_http::HostResolver,
    ) -> BoxResult<(ZoneState, Arc<native::NotifyKick>)> {
        let cfg = &self.cfg;
        let config_path = self.config_path.as_deref();
        let tsig_keys = tsig::keys(cfg).map_err(|error| crate::anyhow!(error))?;
        let zones = ZoneState::start(
            cfg,
            config_path,
            &tsig_keys,
            &self.shutdown,
            &self.service_cleanup,
        )?;
        self.service_cleanup.track(
            spawn_tls_cert_watch(
                self.runtime_cfg.clone(),
                self.slots.tls.clone(),
                self.shutdown.clone(),
            )
            .with_context(|| "Could not start the TLS certificate watch task")?,
        );
        let singletons = singletons_restart(
            self.jobs.singletons.clone(),
            self.runtime_cfg.clone(),
            filters.clone(),
            zones.clone(),
            self.slots.forward_stats.clone(),
            upstream_stats_path(config_path),
            tls_material::AcmeRenewal {
                runtime_cfg: self.runtime_cfg.clone(),
                tls_slots: self.slots.tls.clone(),
                resolver: blocklist_resolver.clone(),
                config_path: self.config_path.clone(),
            },
        );
        self.exclusive
            .install(&self.restarts.singletons, singletons, cfg)
            .map_err(std::io::Error::other)?;
        let reload_store =
            zones.reload_from_config(&self.runtime_cfg, &self.slots.native_hot_state);
        self.service_cleanup.track(
            spawn_zone_watch(
                zones.clone(),
                self.runtime_cfg.clone(),
                reload_store.clone(),
                self.shutdown.clone(),
            )
            .with_context(|| "Could not start the DNS zone watch task")?,
        );
        let rollover = rollover_restart(
            self.jobs.zsk_rollover.clone(),
            zones.store.clone(),
            reload_store,
        );
        self.exclusive
            .install_staged(&self.restarts.zsk_rollover, rollover, cfg)
            .map_err(std::io::Error::other)?;
        let notify_kick = Arc::new(native::NotifyKick::default());
        let transfer = zones.transfer_restart(self.jobs.zone_transfer.clone(), notify_kick.clone());
        self.exclusive
            .install_staged(&self.restarts.zone_transfer, transfer, cfg)
            .map_err(|error| crate::anyhow!(error))?;
        Ok((zones, notify_kick))
    }

    /// Builds hot apply, then the management API and Raft, which apply changes through it.
    fn start_control(&mut self, shared: &ServeShared, parts: &Parts) -> BoxResult<Control> {
        let control_proxy = Arc::new(SnapshotCell::from_pointee(control_proxy_policy(&self.cfg)));
        let hot_appliers = hot_apply::build(self.hot_apply_deps(parts, control_proxy.clone()));
        // The control plane is built even without a listen address, so adding one later only opens
        // the listener.
        let controls = control_api::build(self.control_deps(shared, parts, &hot_appliers));
        let state = shared.control_state(
            &self.cfg,
            self.config_path.as_deref(),
            parts.stats.clone(),
            controls,
            self.readiness.clone(),
            control_proxy,
        )?;
        let dashboard = doh::DashboardSlot::default();
        *self.slots.console_auth.lock_recover() = Some(state.auth.clone());
        let auth = state.auth.clone();
        let audit = state.audit.clone();
        if !self.exclusive.deferred() {
            issue_setup_code(&auth, self.config_path.as_deref());
        }
        let control = shared.control_restart(
            state,
            self.slots.tls.clone(),
            tls_material::self_signed_file(self.config_path.as_deref()),
            dashboard.clone(),
        );
        // The dashboard opens before Raft moves.
        crate::cluster::release_port(&self.cfg);
        self.exclusive
            .install(&self.restarts.control, control, &self.cfg)
            .map_err(std::io::Error::other)?;
        self.start_raft(shared, hot_appliers.wait)?;
        Ok(Control {
            auth,
            audit,
            dashboard,
            hot_apply: hot_appliers.handles,
        })
    }

    fn hot_apply_deps(
        &self,
        parts: &Parts,
        control_proxy: Arc<SnapshotCell<onetdns_control::ProxyPolicy>>,
    ) -> hot_apply::HotApplyDeps {
        hot_apply::HotApplyDeps {
            restarts: self.restarts.clone(),
            zones: parts.zones.clone(),
            filters: parts.filters.clone(),
            console_auth: self.slots.console_auth.clone(),
            control_proxy,
            runtime_cfg: self.runtime_cfg.clone(),
            acl_state: parts.acl_state.clone(),
            rate_state: parts.rate_state.clone(),
            recorder: parts.recorder.clone(),
            forward_slot: parts.forward_slot.clone(),
            forward_stats: self.slots.forward_stats.clone(),
            native_hot_state: self.slots.native_hot_state.clone(),
            stats: parts.stats.clone(),
            edge_services: self.jobs.edge.clone(),
            dhcp_slot: self.slots.dhcp.clone(),
            dhcp6_slot: self.slots.dhcp6.clone(),
            tls_slots: self.slots.tls.clone(),
            self_signed_tls: tls_material::self_signed_file(self.config_path.as_deref()),
            vendor_db: parts.vendor_db.clone(),
            mac_cache: parts.mac_cache.clone(),
            blocklist_resolver_slot: parts.blocklist_resolver_slot.clone(),
            revocation_resolver_slot: parts.revocation_resolver_slot.clone(),
            cache_slot: self.slots.cache.clone(),
            config_path: self.config_path.clone(),
        }
    }

    fn control_deps(
        &self,
        shared: &ServeShared,
        parts: &Parts,
        hot_appliers: &hot_apply::HotAppliers,
    ) -> control_api::ControlDeps {
        control_api::ControlDeps {
            zones: parts.zones.clone(),
            filters: parts.filters.clone(),
            runtime_cfg: self.runtime_cfg.clone(),
            config_path: self.config_path.clone(),
            cfg_text: self.start_file.as_ref().map(|file| file.text.clone()),
            reload: self.reload.clone(),
            config_prev: shared.previous_config_text.clone(),
            applied_config_text: shared.applied_config_text.clone(),
            start_failure: shared.start_failure.clone(),
            status_memo: Default::default(),
            hot_config_apply: hot_appliers.wait.clone(),
            hot_config_apply_background: hot_appliers.background.clone(),
            policy_engine: parts.policy_engine.clone(),
            blocklist_resolver: parts.blocklist_resolver.clone(),
            dhcp_slot: self.slots.dhcp.clone(),
            dhcp6_slot: self.slots.dhcp6.clone(),
            vendor_db: parts.vendor_db.clone(),
            cache_slot: self.slots.cache.clone(),
            query_handler: self.slots.query_handler.clone(),
            forward_stats: self.slots.forward_stats.clone(),
            listener_reg: self.slots.listener_reg.clone(),
            tls_slot_handle: self.slots.tls.clone(),
            dnscrypt_identity: self.slots.dnscrypt_identity.clone(),
            jobs: shared.jobs.clone(),
            service_threads: self.service_cleanup.tracker(),
            shutdown: self.shutdown.clone(),
        }
    }

    /// The first start compares the file with the text this generation read; restarts run under
    /// hot apply's config lock and skip that.
    fn start_raft(&mut self, shared: &ServeShared, apply: HotConfigApply) -> BoxResult<()> {
        let restart_raft = raft_restart(
            self.config_path.clone(),
            shared.previous_config_text.clone(),
            shared.applied_config_text.clone(),
            self.reload.clone(),
            apply,
        );
        let restart: RestartHook = {
            let restart_raft = restart_raft.clone();
            Arc::new(move |next: &Config| restart_raft(next, None))
        };
        if self
            .exclusive
            .install_restart_only(&self.restarts.raft, restart)
        {
            let text = self.start_file.as_ref().map(|file| file.text.as_str());
            restart_raft(&self.cfg, text).map_err(std::io::Error::other)?;
        }
        Ok(())
    }

    /// Builds the query handler and fills the slots that wait for it.
    fn start_native(&self, parts: &Parts) -> BoxResult<Arc<native::NativeServer>> {
        let acl: Arc<dyn AccessControl> = parts.acl_state.clone();
        let rate_limiters: Vec<Arc<dyn RateLimiter>> = vec![parts.rate_state.clone()];
        let (native_handler, native_state) = build_native_server(NativeDeps {
            cfg: &self.cfg,
            chain_restart: &self.restarts.chain,
            forward_slot: parts.forward_slot.clone(),
            filters: &parts.filters,
            zones: &parts.zones,
            dhcp_slot: self.slots.dhcp.clone(),
            cache_slot: self.slots.cache.clone(),
            recursor_jobs: self.jobs.recursor.clone(),
            recorder: Some(parts.recorder.clone()),
            acl,
            rate_limiters,
            mac_cache: parts.mac_cache.clone(),
            policy_engine: parts.policy_engine.clone(),
            notify_kick: parts.notify_kick.clone(),
            shutdown: self.shutdown.clone(),
            threads: self.service_cleanup.tracker(),
        })?;
        *self.slots.native_hot_state.lock_recover() = Some(native_state);
        let _ = self
            .slots
            .query_handler
            .set(Arc::downgrade(&native_handler));
        Ok(native_handler)
    }

    /// Opens the listeners, or takes them over with the rest of the predecessor's service.
    fn open_listeners(
        self,
        shared: &ServeShared,
        parts: &Parts,
        control: Control,
        native_handler: Arc<native::NativeServer>,
    ) -> BoxResult<Running> {
        let Control {
            auth,
            audit,
            dashboard,
            hot_apply,
        } = control;
        let listeners = Arc::new(ListenerSet::with_dashboard(dashboard));
        let listeners_restart = self.listeners_restart(&listeners, native_handler, parts);
        let handover = handoff::Handoff {
            listeners: listeners.clone(),
            listeners_slot: self.restarts.listeners.clone(),
            registry: self.slots.listener_reg.clone(),
            control_listener: shared.control_listener.clone(),
            control_https_listener: shared.control_https_listener.clone(),
            exclusive: self.exclusive,
            recorder: parts.recorder.clone(),
            stats: parts.stats.clone(),
            auth: auth.clone(),
            audit,
            jobs: shared.jobs.clone(),
            tls_slots: self.slots.tls.clone(),
            forward_stats: self.slots.forward_stats.clone(),
            upstream_seed: parts.upstream_seed.clone(),
            upstream_stats_path: upstream_stats_path(self.config_path.as_deref()),
            config_path: self.config_path.clone(),
        };
        match &self.predecessor {
            None => install_restart(&self.restarts.listeners, listeners_restart, &self.cfg)
                .map_err(std::io::Error::other)?,
            Some(link) => {
                let stopping = || stop_requested(self.external_stop.as_deref());
                if let Err(error) =
                    handover.take_over(link, listeners_restart, &self.cfg, &stopping)
                {
                    crate::threads::raise(&self.shutdown);
                    listeners.close_all();
                    return Err(crate::anyhow!(error));
                }
                issue_setup_code(&auth, self.config_path.as_deref());
                // A change written while the previous process still served is applied by a reload.
                let text = self.start_file.as_ref().map(|file| &file.text);
                if config_changed_since(self.config_path.as_deref(), text) {
                    crate::threads::raise(&self.reload);
                }
            }
        }
        Ok(Running {
            handover,
            listeners,
            runtime_cfg: self.runtime_cfg,
            start_file: self.start_file,
            readiness: self.readiness,
            service_cleanup: self.service_cleanup,
            shutdown: self.shutdown,
            reload: self.reload,
            external_stop: self.external_stop,
            predecessor: self.predecessor,
            _hot_apply: hot_apply,
        })
    }

    /// Matches the listeners to a config.
    fn listeners_restart(
        &self,
        listeners: &Arc<ListenerSet>,
        handler: Arc<native::NativeServer>,
        parts: &Parts,
    ) -> RestartHook {
        let set = listeners.clone();
        let slots = self.slots.tls.clone();
        let sd = self.shutdown.clone();
        let registry = self.slots.listener_reg.clone();
        let path = self.config_path.clone();
        let tracker = self.service_cleanup.tracker();
        let identity = self.slots.dnscrypt_identity.clone();
        let lookup = odoh::TargetLookup {
            runtime_cfg: self.runtime_cfg.clone(),
            resolver: slot_host_resolver(&parts.blocklist_resolver_slot),
        };
        Arc::new(move |next: &Config| -> Result<(), String> {
            reconcile_listeners(
                next,
                &set,
                &handler,
                &slots,
                &sd,
                &registry,
                path.as_deref(),
                &lookup,
            )?;
            reconcile_dnscrypt(next, &set, &handler, &path, &tracker, &registry, &identity)
        })
    }
}

/// A generation that answers queries until a stop, a reload, or a successor ends it.
struct Running {
    handover: handoff::Handoff,
    listeners: Arc<ListenerSet>,
    runtime_cfg: Arc<SnapshotCell<Config>>,
    start_file: Option<StartFile>,
    readiness: Arc<AtomicBool>,
    service_cleanup: ServiceCleanup,
    shutdown: Arc<AtomicBool>,
    reload: Arc<AtomicBool>,
    external_stop: Option<Arc<AtomicBool>>,
    predecessor: Option<handoff::PredecessorLink>,
    /// What hot apply swaps lives as long as the generation; see [`hot_apply::HotAppliers`].
    _hot_apply: Arc<hot_apply::HotApplyDeps>,
}

impl Running {
    /// Makes the config it runs the recovery baseline, reports ready, schedules update checks, and
    /// tells the predecessor. When the config changed while it started, the next generation, which
    /// runs the change, does the first two: a supervisor that took this ready would end the
    /// previous version while the next generation could still fail with no baseline to fall back
    /// on.
    fn go_live(
        &mut self,
        shared: &ServeShared,
        on_ready: Option<Box<dyn FnOnce() + Send>>,
        blocklist_resolver: onetdns_http::HostResolver,
    ) {
        onetdns_core::info!(event = "server.ready", "Now answering queries");

        let reloading = self.reload.load(Ordering::Acquire);
        if !reloading {
            if let Some(file) = self.start_file.as_ref().filter(|file| file.runs) {
                *shared.applied_config_text.lock_recover() = Some(file.text.clone());
            }
        } else {
            onetdns_core::info!(
                event = "config.changed_during_start",
                "Configuration changed again during startup; not using this configuration as the recovery baseline or reporting ready with it"
            );
        }
        if self.start_file.as_ref().is_some_and(|file| file.runs) {
            *shared.start_failure.lock_recover() = None;
        }
        self.readiness.store(true, Ordering::Release);
        if let Some(cb) = on_ready.filter(|_| !reloading) {
            cb();
        }
        update::task::schedule(
            {
                let runtime = self.runtime_cfg.clone();
                move || {
                    let cfg = runtime.load();
                    cfg.release_check.then_some(cfg.update_channel)
                }
            },
            blocklist_resolver,
        );
        if let Some(link) = self.predecessor.take() {
            let _ = link.send(handoff::FromSuccessor::Ready);
        }
    }

    /// Waits for a stop, a reload, or a successor, then stops this generation. Returns true to
    /// reload.
    fn wait_and_stop(self, links: &handoff::Links) -> bool {
        let stopping = || stop_requested(self.external_stop.as_deref());
        let retry = || self.handover.exclusive.retry(&self.runtime_cfg);
        let (reloaded, stopped) = loop {
            match wait_for_wake(&self.reload, self.external_stop.as_deref(), links, &retry) {
                Wake::Stop => break (false, true),
                Wake::Reload => break (true, false),
                Wake::Successor(link) => {
                    if self
                        .handover
                        .hand_over(&link, &self.runtime_cfg.load(), &stopping)
                    {
                        // The successor takes the terminal once this process lets go of the link.
                        tui::leave();
                        break (false, false);
                    }
                }
            }
        };

        self.readiness.store(false, Ordering::Release);
        crate::threads::raise(&self.shutdown);
        self.listeners.close_all();

        self.service_cleanup.shutdown_and_join();
        // A reload keeps the recorder and a successor took over the files; only a stop ends them here.
        if stopped {
            if let Err(error) = self.handover.recorder.save_now() {
                onetdns_core::warn!(event = "stats.final_save_failed", %error, "Could not save the last statistics and query log before stopping");
            }
        }
        onetdns_core::info!(
            event = "server.configuration_stopped",
            reload = reloaded,
            "Shutting down the current configuration"
        );
        reloaded
    }
}

fn stop_requested(external_stop: Option<&AtomicBool>) -> bool {
    external_stop.is_some_and(|stop| stop.load(Ordering::Relaxed))
}

enum Wake {
    Stop,
    Reload,
    /// A new process asks to take over.
    Successor(handoff::SuccessorLink),
}

/// Whoever sets a stop or a reload, or offers a successor, ends the wait at once. `SHUTDOWN_POLL`
/// only bounds a wake that went missing, and is all a generation without a bell has. `between`
/// runs before each wait, so at least once a `SHUTDOWN_POLL`.
fn wait_for_wake(
    reload: &AtomicBool,
    external_stop: Option<&AtomicBool>,
    links: &handoff::Links,
    between: &dyn Fn(),
) -> Wake {
    use crate::threads::SHUTDOWN_POLL;
    let on_timer = |error: std::io::Error| {
        onetdns_core::warn!(event = "server.wake_bell_failed", %error, "Could not use the socket that wakes the server for a stop, reload or handoff; checking on a timer instead");
    };
    let mut bell = onetdns_core::poll::Bell::new().map_err(on_timer).ok();
    let signals: Vec<_> = [Some(reload), Some(links.offered()), external_stop]
        .into_iter()
        .flatten()
        .collect();
    let _sleeper = bell
        .as_ref()
        .map(|bell| crate::threads::Sleeper::bell(bell.addr(), &signals));
    #[cfg(unix)]
    let _signal = bell
        .as_ref()
        .zip(external_stop)
        .and_then(|(bell, stop)| crate::os::shutdown::ring_on_signal(stop, bell.addr()));
    loop {
        if external_stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            onetdns_core::info!(
                event = "server.shutdown_requested",
                reason = "external_signal",
                "Received an external shutdown signal"
            );
            return Wake::Stop;
        }
        if reload.load(Ordering::Relaxed) {
            onetdns_core::info!(
                event = "server.restart_requested",
                reason = "config_change",
                "Restarting the DNS service to apply configuration changes"
            );
            return Wake::Reload;
        }
        if let Some(link) = links.take_successor() {
            onetdns_core::info!(
                event = "handoff.started",
                "Handing the DNS service over to a new process"
            );
            return Wake::Successor(link);
        }
        between();
        let Some(ringing) = &bell else {
            std::thread::sleep(SHUTDOWN_POLL);
            continue;
        };
        match onetdns_core::poll::readable(ringing.socket(), SHUTDOWN_POLL) {
            Ok(true) => ringing.drain(),
            Ok(false) => {}
            Err(error) => {
                on_timer(error);
                bell = None;
            }
        }
    }
}

/// True when the file no longer holds the text this generation started from.
fn config_changed_since(
    path: Option<&std::path::Path>,
    text: Option<&onetdns_core::SecretString>,
) -> bool {
    match (path, text) {
        (Some(path), Some(text)) => {
            Config::read_text(path).is_ok_and(|now| now.as_str() != text.as_str())
        }
        _ => false,
    }
}

/// How clients matching no access rule are handled, in words.
pub(crate) fn unlisted_client_policy(cfg: &Config) -> &'static str {
    match cfg.acl_unlisted_effect() {
        None => "allowed",
        Some(AclUnlisted::Deny) => "refused",
        Some(AclUnlisted::Drop) => "silently dropped",
    }
}

/// Summarizes this generation's protections and warns about risky or ineffective settings.
fn log_generation_settings(cfg: &Config, rate_state: &DynamicRateLimiter) {
    if cfg.dns64_prefix.is_some() {
        onetdns_core::info!(event = "dns64.enabled", prefix = ?cfg.dns64_prefix, "Synthesizing AAAA from A for IPv6-only networks");
    }
    if cfg.rebind_protection {
        onetdns_core::info!(
            event = "rebind.protection_enabled",
            "DNS rebinding protection is on; private addresses in outside answers are filtered"
        );
    }
    if cfg.safe_search {
        onetdns_core::info!(
            event = "safesearch.forced",
            "Enforcing SafeSearch on search engines"
        );
    }
    onetdns_core::info!(event = "serve.protections_summary",
        acl_allow = cfg.acl_allow.len(),
        acl_deny = cfg.acl_deny.len(),
        acl_drop = cfg.acl_drop.len(),
        acl_unlisted = unlisted_client_policy(cfg),
        rate_layers = rate_state.layer_count(),
        cookies = ?cfg.cookies,
        mtls = cfg.tls_authenticated(),
        "Applied access control and rate limits"
    );

    for warning in cfg.open_resolver_warnings() {
        onetdns_core::warn!(
            event = "security.open_resolver_warning",
            security = "open-resolver",
            detail = %warning,
            "Check the configuration of this publicly reachable recursive resolver"
        );
    }
    warn_advisories(cfg.advisories());
}

/// Settings that will not work under current conditions are reported, not refused.
pub(crate) fn warn_advisories(advisories: Vec<String>) {
    for advisory in advisories {
        onetdns_core::warn!(
            event = "config.advisory",
            detail = %advisory,
            "Setting saved, but it has no effect under the current conditions"
        );
    }
}

#[cfg(test)]
#[path = "../tests/unit/generation/testing.rs"]
pub(crate) mod testing;
#[cfg(test)]
#[path = "../tests/unit/generation.rs"]
mod tests;
