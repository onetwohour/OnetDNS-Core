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
use std::sync::{Arc, Mutex};

use onetdns_config::{AclUnlisted, Config};
use onetdns_core::{AccessControl, MutexExt, RateLimiter, SnapshotCell};
use onetdns_edge::{dhcp, dhcp6};

use crate::cluster::{raft_restart, RaftProcessCleanup};
use crate::config::auto::{apply_web_defaults, ensure_auto_config};
use crate::config::{backend_uses_forward, install_restart, RestartHook, RestartHooks};
use crate::control_api::{issue_setup_code, JobRegistry};
use crate::edge::{lease_sync_restart, reconcile_edge_services};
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
use crate::tls_material::revoke::install_revocation_policy;
use crate::transport::{
    reconcile_dnscrypt, reconcile_listeners, spawn_tls_cert_watch, ListenerSet, TlsSlots,
};
use crate::zones::signing::rollover_restart;
use crate::zones::{spawn_zone_file_watch, ZoneState};
use crate::{
    cache, control_api, filters, native, os::mac, supervisor, tls_material, transport,
    transport::doh, transport::odoh, tui, update, zones::tsig,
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
    let mut config_path = config_path;
    // A supervisor has already looked for the config file and passed what it found.
    if config_path.is_none() && !no_web && !update::install::supervised_child() {
        config_path = ensure_auto_config()?;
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
        |mut cfg, start_file| {
            apply_web_defaults(&mut cfg, no_web, config_path.as_deref());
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
fn run_generations(
    path: Option<&std::path::Path>,
    applied: &ConfigTextSlot,
    failed: &StartFailureSlot,
    mut serve: impl FnMut(Config, Option<StartFile>) -> BoxResult<bool>,
) -> BoxResult<()> {
    // The error the file failed with, and the text running in its place.
    let mut recovery: Option<(String, onetdns_core::SecretString)> = None;
    loop {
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
            Ok(false) => return Ok(()),
            Ok(true) => {
                recovery = None;
                onetdns_core::info!(
                    event = "config.reload_restarted",
                    "Restarted the DNS service after reloading the configuration"
                );
            }
            Err(error) => {
                if let Some((first_error, _)) = recovery {
                    return Err(crate::anyhow!(format!(
                        "Could not apply the new configuration, and could not recover the service with the last working configuration either: new configuration error={first_error}; recovery configuration error={error}"
                    )));
                }
                let Some(last) = fallback_text(path, applied) else {
                    return Err(error);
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
    }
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
    neighbors: Arc<mac::NeighborCache>,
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
            recorder.reconfigure(
                cfg.querylog,
                hot_apply::anonymize_prefixes(cfg),
                cfg.querylog_ignored.clone(),
                cfg.querylog_capacity(),
                cfg.querylog_retention_secs,
                cfg.stats_retention_secs,
            );
            stats.reconfigure_persist(persist_opts.clone()).with_context(|| {
                "Could not start the DNS service because the new statistics or query log storage settings cannot be used"
            })?;
            onetdns_core::info!(
                event = "stats.persistence_reconfigured",
                querylog_file = ?persist_opts.querylog_file,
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
#[expect(clippy::too_many_lines)]
pub(crate) fn serve(
    cfg: Config,
    start_file: Option<StartFile>,
    config_path: Option<PathBuf>,
    shared: ServeShared,
    external_stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
) -> BoxResult<bool> {
    use std::sync::atomic::{AtomicBool, Ordering};
    cfg.validate()?;
    ensure_resolution_sources_not_self(&cfg).map_err(|error| crate::anyhow!(error))?;
    if let Some(lvl) = &cfg.log_level {
        onetdns_core::log::set_level_str(lvl);
    }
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

    let restarts = RestartHooks::default();
    // Certificates live in a swappable slot: a new certificate applies from the next connection
    // while listen sockets stay.
    let tls_slot_handle: Arc<Mutex<Option<Arc<TlsSlots>>>> = Arc::new(Mutex::new(None));
    let jobs = GenerationJobs::new(shared.control_jobs.clone());
    let predecessor = shared.links.predecessor.lock_recover().take();
    let mut exclusive = handoff::Exclusive::new(jobs.clone(), predecessor.is_some());
    onetdns_core::info!(event = "serve.starting", mode = ?cfg.mode, backend = ?cfg.backend, "Starting DNS server");

    let reload = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(AtomicBool::new(false));
    let service_cleanup = ServiceCleanup::new(shutdown.clone());
    let readiness = Arc::new(AtomicBool::new(false));

    let listener_reg: Arc<Mutex<Vec<(&'static str, String, String)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let dnscrypt_identity = transport::DnscryptIdentitySlot::default();

    let runtime_cfg = Arc::new(SnapshotCell::from_pointee(cfg.clone()));

    let forward_stats: Arc<Mutex<Option<onetdns_forward::ForwardStats>>> =
        Arc::new(Mutex::new(None));
    *shared.console.lock_recover() = Some(tui::Generation {
        cfg: runtime_cfg.clone(),
        listeners: listener_reg.clone(),
        upstreams: forward_stats.clone(),
    });
    let mut upstream_seed = Vec::new();
    let forward_slot = if backend_uses_forward(cfg.backend) {
        let (resolver, stats) =
            build_forward_backend(&cfg).map_err(|error| crate::anyhow!(error))?;

        if let Some(path) = upstream_stats_path(config_path.as_deref()) {
            upstream_seed = load_upstream_stats(&path);
            stats.seed(&upstream_seed);
        }
        *forward_stats.lock_recover() = Some(stats);
        native::ResolverSlot::new(resolver)
    } else {
        native::ResolverSlot::new(Arc::new(native::UnbuiltForward))
    };

    // The servers these resolvers ask change without restart; keeping the startup ones would
    // fetch lists from old servers after an address change, so only the inside is swapped.
    let blocklist_resolver_slot = Arc::new(Mutex::new(blocklist_host_resolver(&cfg)));
    let blocklist_resolver = slot_host_resolver(&blocklist_resolver_slot);
    let revocation_resolver_slot = Arc::new(Mutex::new(revocation_host_resolver(&cfg)));
    let filters = filters::runtime::FilterState::start(
        &cfg,
        &runtime_cfg,
        config_path.as_deref(),
        &blocklist_resolver,
        &shutdown,
        &service_cleanup,
    )?;

    let vendor_db = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(
        mac::VendorDb::load(cfg.mac_vendor_db.as_deref()),
    )));
    if cfg.dhcp_enable || cfg.dhcp6_enable {
        onetdns_core::info!(
            event = "dhcp.vendor_db_ready",
            oui_entries = vendor_db.load().len(),
            "Prepared the MAC vendor database for DHCP leases"
        );
    }
    let mac_cache = shared.neighbors.clone();
    mac_cache
        .follow(cfg.matches_by_mac())
        .with_context(|| "Could not start the MAC neighbor refresh thread")?;

    let dhcp_slot: Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>> = Arc::new(Mutex::new(None));
    let dhcp6_slot: Arc<Mutex<Option<Arc<Mutex<dhcp6::Lease6Pool>>>>> = Arc::new(Mutex::new(None));
    exclusive
        .install(
            &Arc::default(),
            {
                let services = jobs.edge.clone();
                let (dhcp, dhcp6) = (dhcp_slot.clone(), dhcp6_slot.clone());
                Arc::new(move |next: &Config| {
                    reconcile_edge_services(next, &services, &dhcp, &dhcp6)
                })
            },
            &cfg,
        )
        .map_err(std::io::Error::other)?;
    service_cleanup.track(
        jobs.spawn_retire(shutdown.clone(), reload.clone())
            .with_context(|| {
                "Could not start the task that propagates shutdown to edge services"
            })?,
    );

    exclusive
        .install(
            &restarts.lease_sync,
            lease_sync_restart(
                jobs.lease_sync.clone(),
                dhcp_slot.clone(),
                blocklist_resolver.clone(),
            ),
            &cfg,
        )
        .map_err(std::io::Error::other)?;

    install_revocation_policy(&cfg, slot_host_resolver(&revocation_resolver_slot));

    let acl_state = Arc::new(DynamicAccessControl::new(runtime_access_control(&cfg)));
    let acl: Arc<dyn AccessControl> = acl_state.clone();
    let rate_state = Arc::new(DynamicRateLimiter::new(runtime_rate_limiters(&cfg)));
    let rate_limiters: Vec<Arc<dyn RateLimiter>> = vec![rate_state.clone()];
    log_generation_settings(&cfg, &rate_state);

    let tsig_keys = tsig::keys(&cfg).map_err(|error| crate::anyhow!(error))?;

    let native_hot_state: Arc<Mutex<Option<NativeHotState>>> = Arc::new(Mutex::new(None));
    let zones = ZoneState::start(
        &cfg,
        config_path.as_deref(),
        &tsig_keys,
        &shutdown,
        &service_cleanup,
    )?;
    service_cleanup.track(
        spawn_tls_cert_watch(
            runtime_cfg.clone(),
            tls_slot_handle.clone(),
            shutdown.clone(),
        )
        .with_context(|| "Could not start the TLS certificate watch task")?,
    );
    exclusive
        .install(
            &restarts.singletons,
            singletons_restart(
                jobs.singletons.clone(),
                runtime_cfg.clone(),
                filters.clone(),
                zones.clone(),
                forward_stats.clone(),
                upstream_stats_path(config_path.as_deref()),
                tls_material::AcmeRenewal {
                    runtime_cfg: runtime_cfg.clone(),
                    tls_slots: tls_slot_handle.clone(),
                    resolver: blocklist_resolver.clone(),
                    config_path: config_path.clone(),
                },
            ),
            &cfg,
        )
        .map_err(std::io::Error::other)?;
    let reload_store = zones.reload_from_config(&runtime_cfg, &native_hot_state);
    service_cleanup.track(
        spawn_zone_file_watch(runtime_cfg.clone(), reload_store.clone(), shutdown.clone())
            .with_context(|| "Could not start the DNS zone file watch task")?,
    );
    exclusive
        .install(
            &restarts.zsk_rollover,
            rollover_restart(jobs.zsk_rollover.clone(), zones.store.clone(), reload_store),
            &cfg,
        )
        .map_err(std::io::Error::other)?;
    let notify_kick = Arc::new(native::NotifyKick::default());
    exclusive
        .install(
            &restarts.zone_transfer,
            zones.transfer_restart(jobs.zone_transfer.clone(), notify_kick.clone()),
            &cfg,
        )
        .map_err(|error| crate::anyhow!(error))?;
    let policy_engine = Arc::new(native::GatedSwap::new(Arc::new(
        build_policy_engine(&cfg).map_err(std::io::Error::other)?,
    )));

    let cache_slot: Arc<Mutex<Option<cache::CacheHandle>>> = Arc::new(Mutex::new(None));
    let query_handler: Arc<std::sync::OnceLock<std::sync::Weak<native::NativeServer>>> =
        Arc::default();

    let config_prev = shared.previous_config_text.clone();
    let applied_config_text = shared.applied_config_text.clone();

    let (recorder, stats) =
        shared.open_metrics(&cfg, config_path.as_deref(), exclusive.deferred())?;
    recorder.set_collecting(telemetry_consumed(&cfg, config_path.as_deref()));
    exclusive
        .install(
            &Arc::default(),
            handoff::persistence_restart(stats.clone(), config_path.clone()),
            &cfg,
        )
        .map_err(std::io::Error::other)?;

    // Control-plane auth is built later; the slot is taken now so an accounts-only change can
    // swap the list without touching DNS.
    let console_auth: Arc<Mutex<Option<Arc<onetdns_control::Auth>>>> = Arc::new(Mutex::new(None));
    let control_proxy = Arc::new(SnapshotCell::from_pointee(control_proxy_policy(&cfg)));

    let hot_appliers = hot_apply::build(hot_apply::HotApplyDeps {
        restarts: restarts.clone(),
        zones: zones.clone(),
        filters: filters.clone(),
        console_auth: console_auth.clone(),
        control_proxy: control_proxy.clone(),
        runtime_cfg: runtime_cfg.clone(),
        acl_state: acl_state.clone(),
        rate_state: rate_state.clone(),
        recorder: recorder.clone(),
        forward_slot: forward_slot.clone(),
        forward_stats: forward_stats.clone(),
        native_hot_state: native_hot_state.clone(),
        stats: stats.clone(),
        shutdown: shutdown.clone(),
        threads: service_cleanup.tracker(),
        edge_services: jobs.edge.clone(),
        dhcp_slot: dhcp_slot.clone(),
        dhcp6_slot: dhcp6_slot.clone(),
        tls_slots: tls_slot_handle.clone(),
        self_signed_tls: tls_material::self_signed_file(config_path.as_deref()),
        vendor_db: vendor_db.clone(),
        mac_cache: mac_cache.clone(),
        blocklist_resolver_slot: blocklist_resolver_slot.clone(),
        revocation_resolver_slot: revocation_resolver_slot.clone(),
        cache_slot: cache_slot.clone(),
        config_path: config_path.clone(),
    });

    // The control plane is built even without a listen address, so adding one later only opens
    // the listener.
    let controls = control_api::build(control_api::ControlDeps {
        zones: zones.clone(),
        filters: filters.clone(),
        runtime_cfg: runtime_cfg.clone(),
        config_path: config_path.clone(),
        cfg_text: start_file.as_ref().map(|file| file.text.clone()),
        reload: reload.clone(),
        config_prev: config_prev.clone(),
        applied_config_text: applied_config_text.clone(),
        start_failure: shared.start_failure.clone(),
        hot_config_apply: hot_appliers.wait.clone(),
        hot_config_apply_background: hot_appliers.background,
        policy_engine: policy_engine.clone(),
        blocklist_resolver: blocklist_resolver.clone(),
        dhcp_slot: dhcp_slot.clone(),
        dhcp6_slot: dhcp6_slot.clone(),
        vendor_db: vendor_db.clone(),
        cache_slot: cache_slot.clone(),
        query_handler: query_handler.clone(),
        forward_stats: forward_stats.clone(),
        listener_reg: listener_reg.clone(),
        tls_slot_handle: tls_slot_handle.clone(),
        dnscrypt_identity: dnscrypt_identity.clone(),
        jobs: shared.jobs.clone(),
        service_threads: service_cleanup.tracker(),
        shutdown: shutdown.clone(),
    });
    let state = shared.control_state(
        &cfg,
        stats.clone(),
        controls,
        readiness.clone(),
        control_proxy,
    )?;
    let dashboard = doh::DashboardSlot::default();
    *console_auth.lock_recover() = Some(state.auth.clone());
    let setup_auth = state.auth.clone();
    if !exclusive.deferred() {
        issue_setup_code(&setup_auth, config_path.as_deref());
    }
    exclusive
        .install(
            &restarts.control,
            shared.control_restart(
                state,
                tls_slot_handle.clone(),
                tls_material::self_signed_file(config_path.as_deref()),
                dashboard.clone(),
            ),
            &cfg,
        )
        .map_err(std::io::Error::other)?;

    let restart_raft = raft_restart(
        config_path.clone(),
        config_prev,
        applied_config_text,
        reload.clone(),
        hot_appliers.wait,
    );
    // The first start compares the file with the text this generation read; restarts run under
    // hot apply's config lock and skip that.
    if exclusive.install_restart_only(&restarts.raft, {
        let restart_raft = restart_raft.clone();
        Arc::new(move |next: &Config| restart_raft(next, None))
    }) {
        restart_raft(&cfg, start_file.as_ref().map(|file| file.text.as_str()))
            .map_err(std::io::Error::other)?;
    }

    let (native_handler, native_state) = build_native_server(NativeDeps {
        cfg: &cfg,
        chain_restart: &restarts.chain,
        forward_slot,
        filters: &filters,
        zones: &zones,
        dhcp_slot,
        cache_slot,
        recursor_jobs: jobs.recursor.clone(),
        recorder: Some(recorder.clone()),
        acl,
        rate_limiters,
        mac_cache,
        policy_engine,
        notify_kick,
        shutdown: shutdown.clone(),
        threads: service_cleanup.tracker(),
    })?;
    *native_hot_state.lock_recover() = Some(native_state);
    let _ = query_handler.set(Arc::downgrade(&native_handler));

    let listeners = Arc::new(ListenerSet::with_dashboard(dashboard));
    let listeners_restart: RestartHook = {
        let set = listeners.clone();
        let handler = native_handler.clone();
        let slots = tls_slot_handle.clone();
        let sd = shutdown.clone();
        let registry = listener_reg.clone();
        let path = config_path.clone();
        let tracker = service_cleanup.tracker();
        let identity = dnscrypt_identity.clone();
        let lookup = odoh::TargetLookup {
            runtime_cfg: runtime_cfg.clone(),
            resolver: slot_host_resolver(&blocklist_resolver_slot),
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
    };
    let handover = handoff::Handoff {
        listeners: listeners.clone(),
        listeners_slot: restarts.listeners.clone(),
        registry: listener_reg.clone(),
        control_listener: shared.control_listener.clone(),
        control_https_listener: shared.control_https_listener.clone(),
        exclusive,
        recorder,
        stats,
        auth: setup_auth.clone(),
        jobs: shared.jobs.clone(),
        tls_slots: tls_slot_handle.clone(),
        forward_stats: forward_stats.clone(),
        upstream_seed,
        upstream_stats_path: upstream_stats_path(config_path.as_deref()),
        config_path: config_path.clone(),
    };
    let stopping = || {
        external_stop
            .as_deref()
            .is_some_and(|stop| stop.load(Ordering::Relaxed))
    };
    match &predecessor {
        None => install_restart(&restarts.listeners, listeners_restart, &cfg)
            .map_err(std::io::Error::other)?,
        Some(link) => {
            if let Err(error) = handover.take_over(link, listeners_restart, &cfg, &stopping) {
                crate::threads::raise(&shutdown);
                listeners.close_all();
                return Err(crate::anyhow!(error));
            }
            issue_setup_code(&setup_auth, config_path.as_deref());
            // A change written while the previous process still served is applied by a reload.
            if config_changed_since(
                config_path.as_deref(),
                start_file.as_ref().map(|file| &file.text),
            ) {
                crate::threads::raise(&reload);
            }
        }
    }

    onetdns_core::info!(event = "server.ready", "Now answering queries");

    if !reload.load(Ordering::Acquire) {
        if let Some(file) = start_file.as_ref().filter(|file| file.runs) {
            *shared.applied_config_text.lock_recover() = Some(file.text.clone());
        }
    } else {
        onetdns_core::info!(
            event = "config.changed_during_start",
            "Configuration changed again during startup; not using this configuration as the recovery baseline"
        );
    }
    if start_file.as_ref().is_some_and(|file| file.runs) {
        *shared.start_failure.lock_recover() = None;
    }
    readiness.store(true, Ordering::Release);
    if let Some(cb) = on_ready {
        cb();
    }
    update::task::schedule(
        {
            let runtime = runtime_cfg.clone();
            move || {
                let cfg = runtime.load();
                cfg.release_check.then_some(cfg.update_channel)
            }
        },
        blocklist_resolver.clone(),
    );
    if let Some(link) = predecessor {
        let _ = link.send(handoff::FromSuccessor::Ready);
    }

    let (reloaded, stopped) = loop {
        match wait_for_wake(&reload, external_stop.as_deref(), &shared.links) {
            Wake::Stop => break (false, true),
            Wake::Reload => break (true, false),
            Wake::Successor(link) => {
                if handover.hand_over(&link, &runtime_cfg.load(), &stopping) {
                    // The successor takes the terminal once this process lets go of the link.
                    tui::leave();
                    break (false, false);
                }
            }
        }
    };

    readiness.store(false, Ordering::Release);
    crate::threads::raise(&shutdown);
    listeners.close_all();

    service_cleanup.shutdown_and_join();
    // A reload keeps the recorder and a successor took over the files; only a stop ends them here.
    if stopped {
        if let Err(error) = handover.recorder.save_now() {
            onetdns_core::warn!(event = "stats.final_save_failed", %error, "Could not save the last statistics and query log before stopping");
        }
    }
    onetdns_core::info!(
        event = "server.configuration_stopped",
        reload = reloaded,
        "Shutting down the current configuration"
    );
    Ok(reloaded)
}

enum Wake {
    Stop,
    Reload,
    /// A new process asks to take over.
    Successor(handoff::SuccessorLink),
}

/// Whoever sets a stop or a reload, or offers a successor, ends the wait at once. `SHUTDOWN_POLL`
/// only bounds a wake that went missing, and is all a generation without a bell has.
fn wait_for_wake(
    reload: &std::sync::atomic::AtomicBool,
    external_stop: Option<&std::sync::atomic::AtomicBool>,
    links: &handoff::Links,
) -> Wake {
    use crate::threads::SHUTDOWN_POLL;
    use std::sync::atomic::Ordering;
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
mod tests;
