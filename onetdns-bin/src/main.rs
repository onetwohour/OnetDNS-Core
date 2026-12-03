#[macro_use]
/// Adds context to errors.
mod error;
mod acme;
mod atomic_file;
/// Response cache and coalescing of identical queries.
mod cache;
mod cli;
/// DNS stamps and Apple configuration profiles for clients.
mod client_setup;
/// Raft cluster and config writes through it.
mod cluster;
mod cms;
/// Classifies and applies config changes.
mod config_apply;
/// Edits the TOML config file.
mod config_edit;
/// Per config key: how it is swapped in, whether the cluster shares it, and which fast paths it
/// affects.
mod config_keys;
mod connection_limit;
/// Connects control API callbacks to the running server.
mod control_api;
/// `ctl` commands that call the control API.
mod ctl;
mod dhcp;
mod dhcp6;
/// Layer-2 delivery to DHCPv4 clients that have no address yet.
mod dhcp_l2;
mod dnr;
mod dnscrypt;
/// DNSSEC validation of answers in forward mode.
mod dnssecfwd;
mod doh;
mod doh3;
mod doq;
mod dot;
/// DHCP, RA and PXE services, and lease sync.
mod edge;
/// Blocking engine state for one generation, and list refresh jobs.
mod filter_runtime;
/// Blocklist collection and filter engine setup.
mod filters;
#[cfg(test)]
/// Parser sweep helpers for tests.
mod fuzzutil;
mod handoff;
/// Config swaps without restart.
mod hot_apply;
mod http;
/// Layers of the resolver chain.
mod layers;
/// Swapping listen sockets and encrypted listeners.
mod listeners;
mod localtime;
/// Hardware addresses and vendor lookup.
mod mac;
/// The query handler every transport feeds.
mod native;
/// Builds query handler parts from config.
mod native_config;
/// NOTIFY to secondaries.
mod notify;
mod odoh;
mod ohttp;
/// OS DNS settings and firewall changes.
mod osnet;
#[cfg(target_os = "linux")]
/// Dropping privileges.
mod privdrop;
/// Previews and explains query decisions.
mod query_explain;
/// Connection table and receive loop shared by DoQ and DoH3.
mod quic_listener;
/// Global connection memory budget for DoQ and DoH3.
mod quic_memory;
/// Query worker pool.
mod qworker;
/// IPv6 router advertisements.
mod ra;
/// Recursive resolver setup and trust anchors.
mod recursion;
mod redis;
/// Builds the resolver chain from config.
mod resolver_chain;
/// Revocation checks for upstream certificates.
mod revoke;
/// Signing key rollover.
mod rollover;
/// Secondary zone transfers and refresh.
mod secondary;
#[cfg(windows)]
/// Windows service registration and execution.
mod service;
mod service_catalog;
#[cfg(any(target_os = "linux", target_os = "macos"))]
/// systemd and launchd registration.
mod service_unix;
mod supervisor;
/// TFTP server for PXE boot.
mod tftp;
/// Reading, checking and swapping TLS certificates.
mod tls_material;
/// Per-transport metrics.
mod transport_observe;
/// Full-screen console for `run` in a terminal.
mod tui;
/// Release checks, binary swap, trial run and rollback.
mod update;
/// Resolving upstream addresses.
mod upstream;
/// Saving and restoring upstream statistics.
mod upstream_stats;
/// Wire-form storage for the UDP fast path.
mod wirecache;
/// Zone signing keys and ZSK rollover.
mod zone_signing;
/// Authoritative zone store, source watching and zone editing.
mod zones;

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[global_allocator]
/// Per-thread caching allocator. The default allocator of static builds contends as threads grow,
/// and query handling makes many short allocations per thread, so contention becomes latency.
static GLOBAL_ALLOC: onetdns_core::talloc::ThreadCachedSystem =
    onetdns_core::talloc::ThreadCachedSystem;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::sync::Mutex;

use crate::error::{BoxResult, Context};
use config_keys::ApplyGroup;
use onetdns_core::MutexExt;
use onetdns_core::SnapshotCell;

use onetdns_config::SplitTarget;
use onetdns_config::{
    AclUnlisted, BackendKind, BlockResponseKind, Config, CookieMode, EcsMode, Mode,
    UpstreamStrategy,
};
use onetdns_core::{AccessControl, RateLimiter};
use onetdns_filter::SharedFilter;

use cluster::{raft_restart, spawn_resign_timer, RaftProcessCleanup};
use secondary::refresh_restart;
use zone_signing::rollover_restart;
use zones::{configured_zone_files, spawn_zone_file_watch, zone_source_specs, ZoneState};

use atomic_file::{atomic_write, atomic_write_private};
use cli::{parse_args, Command, ServiceAction};
use config_apply::{
    backend_uses_forward, install_restart, ChainRebuild, RestartHooks, SecondaryRestart,
};
use config_edit::{rewrite_config_kv, toml_quote};
use ctl::{ctl_add, ctl_reload, ctl_stats, ctl_top};
use edge::{edge_service_preflight, lease_sync_restart, reconcile_edge_services, EdgeServices};
use filters::{blocklist_host_resolver, revocation_host_resolver};
use listeners::{
    reconcile_dnscrypt, reconcile_listeners, spawn_tls_cert_watch, ListenerSet, TlsSlots,
};
use native_config::{
    build_authority_settings, build_native_features, build_policy_engine, build_views,
    evaluate_lane_gates, parse_qtype, qtype_numbers, recursion_offered_by, runtime_access_control,
    runtime_rate_limiters, telemetry_consumed, DynamicAccessControl, DynamicRateLimiter, LaneFacts,
    NativeHotState,
};
use recursion::load_configured_trust_anchors;
use tls_material::{gen_cert, load_client_ca};
use upstream_stats::{load_upstream_stats, upstream_stats_path};

/// Program name shown to people and peers, and the executable name. Crate names cannot use it:
/// mixed case trips `non_snake_case` under `-D warnings`.
pub(crate) const PRODUCT_NAME: &str = "OnetDNS";

/// Looked up when started without arguments.
pub(crate) const CONFIG_FILE_NAME: &str = "OnetDNS.toml";

/// Where the dashboard opens when the config sets no `control_listen`.
pub(crate) const DEFAULT_CONTROL_LISTEN: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8553));

fn main() -> BoxResult<()> {
    update::install::init();
    init_tracing();
    let cmd = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    // A command whose output goes to a closed pipe ends quietly. The server keeps the Rust
    // default of ignoring SIGPIPE: a write to a connection already closed must not end it.
    #[cfg(unix)]
    if !matches!(cmd, Command::Run { .. }) {
        // SAFETY: only sets how this process handles SIGPIPE.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }

    let mut rng_probe = [0u8; 32];
    onetdns_core::try_fill_random(&mut rng_probe).map_err(|error| {
        crate::anyhow!("The operating system secure random source is unavailable: {error}")
    })?;

    #[cfg(windows)]
    if let Command::Service {
        action: ServiceAction::Run { config },
    } = &cmd
    {
        return service::run_dispatcher(config.clone());
    }

    match cmd {
        Command::Run {
            config,
            no_web,
            no_supervisor,
        } => {
            #[cfg(unix)]
            raise_descriptor_limit();
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            if !no_supervisor {
                return supervisor::run(config, no_web);
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
            let _ = no_supervisor;
            serve_directly(config, no_web)
        }
        Command::Query { name, qtype } => query(name, qtype),
        Command::Cert {
            host,
            cert_out,
            key_out,
        } => gen_cert(host, cert_out, key_out),
        Command::Stats { ctl } => ctl_stats(&ctl),
        Command::Reload { ctl } => ctl_reload(&ctl),
        Command::Block { domain, ctl } => ctl_add("block", &domain, &ctl),
        Command::Allow { domain, ctl } => ctl_add("allow", &domain, &ctl),
        Command::Service { action } => run_service(action),
        Command::Check { config } => check_config(config.or_else(existing_auto_config)),
        Command::Update { action, config } => {
            let config = config.or_else(existing_auto_config);
            update::task::run_cli(action, config.as_deref()).map_err(|error| crate::anyhow!(error))
        }
        Command::Top { ctl } => ctl_top(&ctl),
        Command::Services => {
            println!("Services that can be blocked:");
            for service in &onetdns_filter::services::current().services {
                println!("  {:12} {}", service.id, service.name);
            }
            Ok(())
        }
        Command::Passwd { name } => gen_passwd(name),
    }
}

/// Prints a config snippet with a hashed dashboard account. Reads a single line, since reading
/// stdin to EOF looks like a hang when typed by hand, and says first what to type. `name`
/// defaults to admin.
fn gen_passwd(name: Option<String>) -> BoxResult<()> {
    use std::io::{BufRead, Read};

    let login = name.unwrap_or_else(|| "admin".to_string());
    if login.trim().is_empty() || login.len() > 64 {
        return Err(crate::anyhow!("The login name must be 1 to 64 characters"));
    }

    eprintln!("Type the password for dashboard account '{login}' and press Enter.");
    eprintln!("(The characters you type are shown on screen. Use at least 12 characters.)");

    // 1024 four-byte characters, a CRLF and one more byte; a line still unfinished after this is
    // too long. `hash_password` judges the length.
    const MAX_PASSWORD_INPUT: u64 = 4096 + 2 + 1;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(MAX_PASSWORD_INPUT)
        .read_line(&mut line)
        .with_context(|| "Could not read the password")?;
    let pw = line.trim_end_matches(['\n', '\r']);
    let hash = onetdns_control::hash_password(pw).map_err(|error| crate::anyhow!("{error}"))?;

    eprintln!();
    eprintln!(
        "Paste the three lines below at the end of the configuration file ({CONFIG_FILE_NAME}) and restart the server."
    );
    eprintln!("If you can open the dashboard, you can create the account on its first screen without this command.");
    eprintln!();
    println!("[[users]]");
    println!("name = \"{login}\"");
    println!("password_hash = \"{hash}\"");
    println!("role = \"admin\"");
    Ok(())
}

/// Also lists settings that are valid but will not work under current conditions; otherwise
/// they would show up only in the logs after startup.
fn check_config(config: Option<PathBuf>) -> BoxResult<()> {
    let cfg = Config::load_or_default(config.as_deref())?;
    service_catalog::load_cache(filter_runtime::blocklist_cache_dir(config.as_deref()).as_deref());
    runtime_preflight(&cfg).map_err(|error| crate::anyhow!(error))?;

    let mode_label = match cfg.mode {
        Mode::Personal => "personal (private network)",
        Mode::Public => "public service",
    };
    let backend_label = match cfg.backend {
        BackendKind::Forward => "forward to upstream DNS servers",
        BackendKind::Recurse => "resolve recursively",
        BackendKind::Split => "split by domain",
    };
    let cookie_label = match cfg.cookies {
        CookieMode::Off => "off",
        CookieMode::Lenient => "only for clients that support it",
        CookieMode::Strict => "required for every client",
    };

    println!("The configuration file is valid.");
    if let Some(path) = &config {
        println!("  File: {}", path.display());
    }
    println!("  Mode: {mode_label}");
    println!("  Query resolution: {backend_label}");
    println!("  Plain DNS listening addresses: {:?}", cfg.listen);
    if cfg.tls_enabled() {
        println!(
            "  Encrypted DNS listening addresses: DoT {}, DoH {}, DoQ {}, DoH3 {}",
            cfg.listen_dot.len(),
            cfg.listen_doh.len(),
            cfg.listen_doq.len(),
            cfg.listen_doh3.len()
        );
        println!(
            "  Client certificate verification: {}",
            if cfg.tls_authenticated() { "on" } else { "off" }
        );
    }
    if !cfg.listen_dnscrypt.is_empty() {
        println!("  DNSCrypt listening addresses: {:?}", cfg.listen_dnscrypt);
    }
    println!(
        "  Access control: {} allowed ranges, {} denied ranges, {} silently dropped ranges",
        cfg.acl_allow.len(),
        cfg.acl_deny.len(),
        cfg.acl_drop.len()
    );
    println!(
        "  Clients that match no access rule: {}",
        unlisted_client_policy(&cfg)
    );
    // 0 means off for limits; showing 0 would read as blocking every request.
    if cfg.rate_limit_per_sec == 0 {
        println!("  Per-client rate limit: off");
    } else {
        println!(
            "  Per-client rate limit: {} per second, burst {}",
            cfg.rate_limit_per_sec, cfg.rate_limit_burst
        );
    }
    if cfg.subnet_rrl_per_sec == 0 {
        println!("  Per-subnet response limit: off");
    } else {
        println!(
            "  Per-subnet response limit: {} per second",
            cfg.subnet_rrl_per_sec
        );
    }
    println!("  DNS cookies: {cookie_label}");
    let inflight = if cfg.max_inflight == 0 {
        "unlimited".to_string()
    } else {
        format!("{}", cfg.max_inflight)
    };
    println!(
        "  Resources: cache {} entries, concurrent queries {inflight}, query timeout {} s",
        cfg.cache_size, cfg.query_timeout_secs
    );
    if let Some(c) = cfg.control_listen {
        println!("  Dashboard listening address: {c}");
    }
    if let Some(c) = cfg.control_listen_https {
        println!("  Dashboard HTTPS listening address: {c}");
    }

    let mut ext: Vec<String> = Vec::new();
    if cfg.block_response == BlockResponseKind::Custom {
        ext.push("custom address for blocked responses".into());
    }
    if cfg.block_aaaa {
        ext.push("AAAA responses disabled".into());
    }
    if !cfg.upstream_urls.is_empty() {
        let (encrypted, mut plain) = cfg.upstream_url_counts();
        // With both, "N encrypted" alone would hide that most queries go out in plain text.
        if cfg.mixes_plain_and_encrypted_upstreams() {
            plain += cfg.upstreams.len();
        }
        ext.push(match (encrypted, plain) {
            (_, 0) => format!("{encrypted} encrypted upstream DNS servers"),
            (0, _) => format!("{plain} plain upstream DNS servers"),
            _ => format!("{encrypted} encrypted + {plain} plain upstream DNS servers"),
        });
    }
    if !cfg.fallback_upstreams.is_empty() {
        ext.push("fallback upstream DNS servers".into());
    }
    if let Some(proxy) = cfg.upstream_proxy {
        ext.push(format!("upstream DNS servers through socks5://{proxy}"));
    }
    if cfg.ecs_mode != EcsMode::Off {
        ext.push(match cfg.ecs_mode {
            EcsMode::Off => unreachable!(),
            EcsMode::Strip => "remove client subnet".into(),
            EcsMode::Send => "send client subnet".into(),
        });
    }
    if !cfg.stub_zones.is_empty() {
        ext.push(format!(
            "{} stub zones sent to separate DNS servers",
            cfg.stub_zones.len()
        ));
    }
    if !cfg.local_zones.is_empty() {
        ext.push(format!("{} local zones", cfg.local_zones.len()));
    }
    if !cfg.rewrites.is_empty() {
        ext.push(format!("{} rewrite rules", cfg.rewrites.len()));
    }
    if !cfg.rpz_files.is_empty() || !cfg.rpz_urls.is_empty() {
        ext.push(format!(
            "response policy zones: {} files, {} remote lists",
            cfg.rpz_files.len(),
            cfg.rpz_urls.len()
        ));
    }
    if cfg.dnssec_validation_active() {
        ext.push("DNSSEC validation".into());
    }
    if cfg.safe_browsing {
        ext.push("dangerous-site blocking".into());
    }
    if cfg.parental_control {
        ext.push("parental control".into());
    }
    if !cfg.service_schedule.is_empty() {
        ext.push("scheduled pauses of service blocking".into());
    }
    if cfg.anonymize_client_ip {
        ext.push("query log anonymization".into());
    }
    if cfg.clients.iter().any(|c| !c.mac.is_empty()) {
        ext.push("MAC-based client identification".into());
    }
    if !ext.is_empty() {
        println!("  Additional features: {}", ext.join(", "));
    }
    for warning in cfg.open_resolver_warnings().iter().chain(&cfg.advisories()) {
        println!("  Warning: {warning}");
    }
    Ok(())
}

fn run_service(action: ServiceAction) -> BoxResult<()> {
    #[cfg(windows)]
    {
        match action {
            ServiceAction::Install { config } => {
                println!("{}", service::install_elevating(config)?);
                Ok(())
            }
            ServiceAction::Uninstall => {
                println!("{}", service::uninstall_elevating()?);
                Ok(())
            }
            ServiceAction::Run { config } => service::run_dispatcher(config),
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        match action {
            ServiceAction::Install { config } => {
                println!("{}", service_unix::install(config)?);
                Ok(())
            }
            ServiceAction::Uninstall => {
                println!("{}", service_unix::uninstall()?);
                Ok(())
            }
            ServiceAction::Run {} => {
                crate::bail!("`service run` is for the Windows service manager only; use `run`")
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = action;
        crate::bail!("The service command is not available on this platform")
    }
}

/// Encrypted transports DDR and DNR advertise, most widely supported first so upgrades succeed
/// more often, one per open port with the addresses it listens on. Empty without encrypted
/// listeners.
fn encrypted_endpoints(cfg: &Config) -> Vec<(layers::DdrEndpoint, Vec<IpAddr>)> {
    // The dohpath must be a URI template with the dns variable (RFC 9461).
    let dohpath = format!("{}{{?dns}}", cfg.doh_path);
    let mut out: Vec<(layers::DdrEndpoint, Vec<IpAddr>)> = Vec::new();
    // The Oblivious HTTP gateway runs on the DoH listeners only.
    for (priority, alpn, addrs, path, ohttp) in [
        (
            1u16,
            &["h2"][..],
            &cfg.listen_doh,
            Some(dohpath.clone()),
            cfg.ohttp_gateway,
        ),
        (2, &["h3"][..], &cfg.listen_doh3, Some(dohpath), false),
        (3, &["dot"][..], &cfg.listen_dot, None, false),
        (4, &["doq"][..], &cfg.listen_doq, None, false),
    ] {
        let transport = out.len();
        for addr in addrs {
            match out[transport..]
                .iter_mut()
                .find(|(endpoint, _)| endpoint.port == addr.port())
            {
                Some((_, ips)) => ips.push(addr.ip()),
                None => out.push((
                    layers::DdrEndpoint {
                        priority,
                        alpn,
                        port: addr.port(),
                        dohpath: path.clone(),
                        ohttp,
                    },
                    vec![addr.ip()],
                )),
            }
        }
    }
    out
}

fn ddr_endpoints_from(cfg: &Config) -> Vec<layers::DdrEndpoint> {
    encrypted_endpoints(cfg)
        .into_iter()
        .map(|(endpoint, _)| endpoint)
        .collect()
}

/// Set by the signal handler.
static SHUTDOWN_FLAG: std::sync::OnceLock<Arc<std::sync::atomic::AtomicBool>> =
    std::sync::OnceLock::new();

/// Stops the server the way a shutdown signal does. Safe inside a signal handler.
fn request_shutdown() {
    if let Some(flag) = SHUTDOWN_FLAG.get() {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(unix)]
extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    request_shutdown();
}

/// Ctrl+C and Ctrl+Break stop the server; other events, such as closing the console, keep their
/// default handling.
#[cfg(windows)]
unsafe extern "system" fn handle_console_ctrl(event: u32) -> i32 {
    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;
    if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        request_shutdown();
        1
    } else {
        0
    }
}

fn install_shutdown_handler() -> Arc<std::sync::atomic::AtomicBool> {
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _ = SHUTDOWN_FLAG.set(flag.clone());
    #[cfg(unix)]
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_shutdown_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = libc::SA_RESTART;
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn SetConsoleCtrlHandler(
                handler: Option<unsafe extern "system" fn(u32) -> i32>,
                add: i32,
            ) -> i32;
        }
        // SAFETY: Registers a handler that only stores to an atomic.
        unsafe {
            SetConsoleCtrlHandler(Some(handle_console_ctrl), 1);
        }
    }
    flag
}

/// Runs the server in this process without a supervisor. Unless supervised, it handles the
/// update record and rolls back a trial version that exits with an error before it is ready;
/// after an apply-and-stop it starts the swapped binary.
/// Service managers often leave the soft limit at 1024, which a busy server passes. Socket budgets
/// are shares of it, and the processes a supervisor starts inherit it.
#[cfg(unix)]
fn raise_descriptor_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit only writes the struct passed.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }
    // macOS refuses a soft limit above OPEN_MAX.
    #[cfg(target_os = "macos")]
    let wanted = limit.rlim_max.min(10_240);
    #[cfg(not(target_os = "macos"))]
    let wanted = limit.rlim_max;
    if limit.rlim_cur >= wanted {
        return;
    }
    let from = limit.rlim_cur;
    limit.rlim_cur = wanted;
    // SAFETY: setrlimit only reads the struct passed.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
        let error = std::io::Error::last_os_error();
        onetdns_core::warn!(event = "process.descriptor_limit_failed", limit = from, %error, "Could not raise the open file limit; a busy server may run out of sockets");
    }
}

fn serve_directly(config: Option<PathBuf>, no_web: bool) -> BoxResult<()> {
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
fn run(config_path: Option<PathBuf>, no_web: bool) -> BoxResult<()> {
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
    let mut recovery_error: Option<String> = None;
    loop {
        let loaded = Config::load_or_default(config_path.as_deref());
        let mut cfg = match loaded {
            Ok(cfg) => cfg,
            Err(error) => {
                if recovery_error.is_none()
                    && restore_last_applied_config(config_path.as_deref(), &shared)?
                {
                    recovery_error = Some(error.to_string());
                    continue;
                }
                if let Some(first_error) = recovery_error.take() {
                    return Err(crate::anyhow!(format!(
                        "Could not apply the new configuration, and could not recover the service with the last working configuration either: new configuration error={first_error}; recovery configuration error={error}"
                    )));
                }
                return Err(error.into());
            }
        };
        apply_web_defaults(&mut cfg, no_web, config_path.as_deref());
        let cfg_text = config_path
            .as_deref()
            .and_then(|p| Config::read_text(p).ok())
            .map(onetdns_core::SecretString::from);
        let session_checkpoint = shared.sessions.checkpoint();
        let ready_slot = ready_callback.clone();
        let attempt_ready: Box<dyn FnOnce() + Send> = Box::new(move || {
            update::trial::commit_active();
            if let Some(callback) = ready_slot.lock_recover().take() {
                callback();
            }
        });
        match serve(
            cfg,
            cfg_text,
            config_path.clone(),
            shared.clone(),
            Some(stop.clone()),
            Some(attempt_ready),
        ) {
            Ok(false) => return Ok(()),
            Ok(true) => {
                recovery_error = None;
                onetdns_core::info!(
                    event = "config.reload_restarted",
                    "Restarted the DNS service after reloading the configuration"
                );
            }
            Err(error) => {
                shared.sessions.restore(session_checkpoint);
                if recovery_error.is_none()
                    && restore_last_applied_config(config_path.as_deref(), &shared)?
                {
                    recovery_error = Some(error.to_string());
                    continue;
                }
                if let Some(first_error) = recovery_error.take() {
                    return Err(crate::anyhow!(format!(
                        "Could not apply the new configuration, and could not recover the service with the last working configuration either: new configuration error={first_error}; recovery configuration error={error}"
                    )));
                }
                return Err(error);
            }
        }
    }
}

/// Falls back to the last config that started when the new one fails.
fn restore_last_applied_config(
    path: Option<&std::path::Path>,
    shared: &ServeShared,
) -> BoxResult<bool> {
    let (Some(path), Some(text)) = (path, shared.applied_config_text.lock_recover().clone()) else {
        return Ok(false);
    };
    let current = Config::read_text(path)
        .ok()
        .map(onetdns_core::SecretString::from);
    if current.as_deref() == Some(text.as_str()) {
        return Ok(false);
    }
    atomic_write(path, text.as_bytes()).with_context(|| {
        format!(
            "Could not start the service with the new configuration, and then could not restore the last working configuration: {}",
            path.display()
        )
    })?;
    onetdns_core::warn!(
        event = "config.start_failed_rollback",
        path = %path.display(),
        "Could not start with the new configuration; restoring the last working configuration"
    );
    Ok(true)
}

/// Values in the config win.
fn apply_web_defaults(cfg: &mut Config, no_web: bool, config_path: Option<&std::path::Path>) {
    if cfg.control_listen.is_some() {
        return;
    }
    if no_web {
        onetdns_core::info!(
            event = "serve.dashboard_disabled",
            "Starting DNS without the dashboard"
        );
        return;
    }
    let addr = DEFAULT_CONTROL_LISTEN;
    cfg.control_listen = Some(addr);
    let auto_token = cfg.control_token.is_empty();
    let mut persisted = false;
    if auto_token {
        cfg.control_token = gen_token().into();
        if let Some(path) = config_path {
            match persist_control_token(path, &cfg.control_token) {
                Ok(()) => persisted = true,
                Err(error) => onetdns_core::error!(event = "control.token_save_failed",
                    path = %path.display(), %error,
                    "Could not save the management token to the configuration file; using a temporary token for this run only"
                ),
            }
        }
    }
    // Whoever wrote the token into the config already knows it, so only the address is shown.
    let mut banner = vec![format!("Dashboard: http://{addr}/")];
    if auto_token {
        banner.push(format!("Token: {}", cfg.control_token.as_str()));
        banner.push(if persisted {
            "The token is saved in the configuration file, so it stays the same next time."
                .to_string()
        } else {
            "This token is for this run only. To keep it, set control_token in the configuration file.".to_string()
        });
        banner.push("Pass --no-web to run DNS without the dashboard.".to_string());
    }
    tui::print_block(&banner);
}

/// Writes a generated control token into the config file.
fn persist_control_token(path: &std::path::Path, token: &str) -> Result<(), String> {
    let text =
        onetdns_core::SecretString::from(Config::read_text(path).map_err(|e| e.to_string())?);
    let new_text = onetdns_core::SecretString::from(rewrite_config_kv(
        &text,
        "control_token",
        &toml_quote(token),
    )?);
    atomic_write_private(path, new_text.as_bytes()).map_err(|e| e.to_string())
}

fn auto_config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
    base.map(|b| b.join(PRODUCT_NAME).join(CONFIG_FILE_NAME))
}

/// The config file OnetDNS reads without `--config`, if it exists.
pub(crate) fn existing_auto_config() -> Option<PathBuf> {
    auto_config_path().filter(|path| path.is_file())
}

#[cfg(windows)]
const CONFIG_ACCESS_HINT: &str = "If OnetDNS last ran as administrator, run it as administrator once to restore access for this account";
#[cfg(not(windows))]
const CONFIG_ACCESS_HINT: &str = "Check the owner and permissions of the file";

/// Finds the config file, creating it when missing.
fn ensure_auto_config() -> BoxResult<Option<PathBuf>> {
    let Some(path) = auto_config_path() else {
        return Ok(None);
    };
    let result = open_auto_config(path);
    #[cfg(windows)]
    if let Err(error) = &result {
        hold_console_window(&error.to_string());
    }
    result
}

fn open_auto_config(path: PathBuf) -> BoxResult<Option<PathBuf>> {
    let exists = path
        .try_exists()
        .map_err(|error| unusable_config(&path, &error))?;
    let prepared = prepare_auto_config(&path, exists);
    settle_auto_config(path, exists, prepared)
}

/// An existing config that cannot be used stops the start: running on defaults would hide its
/// settings and accounts behind a first-time setup. With no file there is nothing to hide.
fn settle_auto_config(
    path: PathBuf,
    exists: bool,
    prepared: std::io::Result<()>,
) -> BoxResult<Option<PathBuf>> {
    match prepared {
        Ok(()) => Ok(Some(path)),
        Err(error) if exists => Err(unusable_config(&path, &error)),
        Err(error) => {
            onetdns_core::error!(event = "config.autocreate_failed", path = %path.display(), %error, "Could not create the configuration file; running on defaults without saving changes");
            Ok(None)
        }
    }
}

fn unusable_config(
    path: &std::path::Path,
    error: &std::io::Error,
) -> Box<dyn std::error::Error + Send + Sync> {
    crate::anyhow!(
        "OnetDNS did not start because it could not use {}: {error}. {CONFIG_ACCESS_HINT}",
        path.display()
    )
}

fn prepare_auto_config(path: &std::path::Path, exists: bool) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    if exists {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
    } else {
        let body = format!(
            "# Configuration file created automatically by OnetDNS. Edit it in the dashboard or a text editor.\n# Each setting is described in the documentation and on the dashboard's full settings page.\ncontrol_token = \"{}\"\n",
            gen_token()
        );
        atomic_write_private(path, body.as_bytes())?;
        onetdns_core::info!(event = "config.autocreated", path = %path.display(), "Created a default configuration file");
    }
    #[cfg(windows)]
    atomic_file::harden_windows_secret_acl(path)?;
    Ok(())
}

/// A double-clicked program's window closes when it exits, taking the reason with it. Timed, so
/// a hidden console cannot hang.
#[cfg(windows)]
fn hold_console_window(message: &str) {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleProcessList(processes: *mut u32, count: u32) -> u32;
    }
    let mut processes = [0u32; 2];
    // SAFETY: the buffer holds the two entries it is declared to.
    if unsafe { GetConsoleProcessList(processes.as_mut_ptr(), 2) } == 1 {
        eprintln!("{message}\n\nThis window closes in 60 seconds.");
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

fn gen_token() -> String {
    use std::fmt::Write;
    let bytes: [u8; 32] = onetdns_core::random_array();
    let mut s = String::with_capacity(64);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Starts the list refresh, DNSSEC re-signing and upstream statistics writer after stopping and
/// joining the ones started before. `jobs` joins them when it retires, so once that returns no
/// download, signature or statistics write of theirs is still running.
fn singletons_restart(
    jobs: Arc<EdgeServices>,
    filters: filter_runtime::FilterState,
    zones: ZoneState,
    forward_stats: Arc<Mutex<Option<onetdns_forward::ForwardStats>>>,
    stats_path: Option<PathBuf>,
    acme_renewal: tls_material::AcmeRenewal,
) -> SecondaryRestart {
    Arc::new(move |next: &Config| -> Result<(), String> {
        jobs.retire_all();
        let stop = jobs.restart_all();
        for (name, thread) in filters
            .spawn_refresh(&stop)
            .map_err(|error| error.to_string())?
        {
            jobs.keep(name, thread);
        }
        let zone_files = configured_zone_files(next)?;
        if let Some(thread) = spawn_resign_timer(
            zones.signers.clone(),
            zones.store.clone(),
            zones.journal.clone(),
            zone_files,
            zones.notify.clone(),
            stop.clone(),
        )
        .map_err(|error| format!("Could not start the DNSSEC re-signing thread: {error}"))?
        {
            jobs.keep("dnssec-resign", thread);
        }
        let thread = acme_renewal
            .clone()
            .spawn(stop.clone())
            .map_err(|error| format!("Could not start the ACME renewal thread: {error}"))?;
        jobs.keep("acme-renew", thread);
        if let Some(path) = &stats_path {
            let thread = upstream_stats::spawn_flush(
                path.clone(),
                forward_stats.clone(),
                next.persist_flush_secs,
                stop,
            )
            .map_err(|error| {
                format!("Could not start the upstream DNS server statistics writer thread: {error}")
            })?;
            jobs.keep("upstream-stats-flush", thread);
        }
        Ok(())
    })
}

/// Holds every thread a generation started, to stop them together.
struct ServiceCleanup {
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    threads: Arc<std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>>,
}

impl ServiceCleanup {
    fn new(shutdown: Arc<std::sync::atomic::AtomicBool>) -> Self {
        Self {
            shutdown,
            threads: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    fn track(&self, thread: std::thread::JoinHandle<()>) {
        track_service_thread(&self.threads, thread);
    }

    fn tracker(&self) -> Arc<std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>> {
        self.threads.clone()
    }

    /// Signals shutdown and waits for every thread; otherwise a listener still holding its port
    /// meets the next generation binding the same port.
    fn shutdown_and_join(&self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        loop {
            let threads = {
                let mut threads = self
                    .threads
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                std::mem::take(&mut *threads)
            };
            if threads.is_empty() {
                break;
            }
            for thread in threads {
                let _ = thread.join();
            }
        }
    }
}

impl Drop for ServiceCleanup {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

fn track_service_thread(
    threads: &Arc<std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>>,
    thread: std::thread::JoinHandle<()>,
) {
    threads
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(thread);
}

/// Jobs stopped and restarted on config changes, each group with its own stop signal. When a
/// generation ends, `spawn_retire` signals every group; a group added without it outlives its
/// generation.
#[derive(Clone)]
struct GenerationJobs {
    /// DHCP, DHCPv6, router advertisements and TFTP.
    edge: Arc<EdgeServices>,
    /// Jobs attached to the recursive resolver; rebuilding it stops the old ones.
    recursor: Arc<EdgeServices>,
    /// Dashboard listener; restarted when its address changes. It spans generations, so the old
    /// thread keeps accepting connections during a restart.
    control: Arc<EdgeServices>,
    secondary: Arc<EdgeServices>,
    lease_sync: Arc<EdgeServices>,
    /// Restarted when the zone list or interval changes.
    zsk_rollover: Arc<EdgeServices>,
    /// Jobs only one process may run, so a handoff stops them before the next process starts its
    /// own.
    singletons: Arc<EdgeServices>,
}

impl GenerationJobs {
    /// Only the control listener jobs carry over from the previous generation.
    fn new(control: Arc<EdgeServices>) -> Self {
        Self {
            edge: Arc::default(),
            recursor: Arc::default(),
            control,
            secondary: Arc::default(),
            lease_sync: Arc::default(),
            zsk_rollover: Arc::default(),
            singletons: Arc::default(),
        }
    }

    /// Starts the thread that signals every registered group when the generation ends; without it
    /// those threads hold their ports into the next generation.
    fn spawn_retire(
        &self,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
        reload: Arc<std::sync::atomic::AtomicBool>,
    ) -> std::io::Result<std::thread::JoinHandle<()>> {
        use std::sync::atomic::Ordering;
        let jobs = self.clone();
        std::thread::Builder::new()
            .name("edge-retire".into())
            .spawn(move || {
                while !shutdown.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(200));
                }
                jobs.edge.retire_all();
                jobs.recursor.retire_all();
                // During a reload the control listener keeps running; stopping it here would leave
                // no way to reach the dashboard until the new generation starts its own. The new
                // generation's restart function stops the old thread after starting its own.
                if !reload.load(Ordering::Relaxed) {
                    jobs.control.retire_all();
                }
                jobs.secondary.retire_all();
                jobs.lease_sync.retire_all();
                jobs.zsk_rollover.retire_all();
                jobs.singletons.retire_all();
            })
    }
}

#[derive(Clone, Default)]
/// State that survives generations: the control listener and sign-in state.
pub struct ServeShared {
    sessions: onetdns_control::SessionStore,
    /// Taken over by the next generation when the bind address is unchanged.
    control_listener: Arc<Mutex<Option<TcpListener>>>,
    /// The same for `control_listen_https`.
    control_https_listener: Arc<Mutex<Option<TcpListener>>>,
    /// Dashboard threads that span generations; recreating them per generation would leave nobody
    /// accepting connections while lists load. The old thread stops after the next generation
    /// starts its own.
    control_jobs: Arc<EdgeServices>,
    /// Long-running job progress across generations. Update jobs run to the end regardless of
    /// generation; a per-generation registry would strand their results and restart job numbers at
    /// 1, so the dashboard would read another job's result.
    jobs: Arc<JobRegistry>,

    metrics: tui::MetricsSlot,
    audit: Arc<Mutex<Option<onetdns_control::AuditLog>>>,
    /// What the console shows of the running generation.
    console: tui::GenerationSlot,

    /// Last config text that started.
    applied_config_text: ConfigTextSlot,
    /// The one before it, for rollback.
    previous_config_text: ConfigTextSlot,

    links: Arc<handoff::Links>,
}

/// Config text holding credentials, shared and zeroized on drop.
type ConfigTextSlot = Arc<Mutex<Option<onetdns_core::SecretString>>>;

/// Takes over the previous generation's control listener only for the same address; otherwise
/// it is left in place. Taking it and then dropping it would leave nothing if the next bind
/// failed, which can happen without SO_REUSEPORT.
fn reuse_control_listener(
    slot: &Arc<Mutex<Option<TcpListener>>>,
    caddr: SocketAddr,
) -> Option<TcpListener> {
    let mut slot = slot.lock_recover();
    let same = slot
        .as_ref()
        .and_then(|listener| listener.local_addr().ok())
        .is_some_and(|bound| bound == caddr);
    same.then(|| slot.take()).flatten()
}

/// Bumped per generation; a different generation starts a new control listener.
static CONTROL_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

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

    /// Tokens and accounts come from this generation's config; sign-in state and the audit log
    /// carry over.
    fn control_state(
        &self,
        cfg: &Config,
        stats: onetdns_control::Stats,
        controls: onetdns_control::Controls,
        readiness: Arc<std::sync::atomic::AtomicBool>,
        proxy: Arc<SnapshotCell<onetdns_control::ProxyPolicy>>,
    ) -> BoxResult<onetdns_control::AppState> {
        let mut admin = cfg.control_admin_tokens.clone();
        if !cfg.control_token.is_empty() {
            admin.push(cfg.control_token.clone());
        }
        let auth = onetdns_control::Auth::new(admin, cfg.control_readonly_tokens.clone())
            .with_users(build_user_creds(cfg).map_err(|error| crate::anyhow!(error))?)
            .with_sessions(self.sessions.clone());
        let audit = self
            .audit
            .lock_recover()
            .get_or_insert_with(|| onetdns_control::AuditLog::new(1000))
            .clone();
        Ok(onetdns_control::AppState {
            stats,
            auth: Arc::new(auth),
            audit,
            controls: Arc::new(controls),
            readiness,
            proxy,
        })
    }

    /// Opens or closes both management listeners. The returned function carries this generation's
    /// tag: a new generation restarts each listener even on the same address, since the old thread
    /// holds the previous data plane.
    fn control_restart(
        &self,
        state: onetdns_control::AppState,
        tls: Arc<Mutex<Option<Arc<TlsSlots>>>>,
        self_signed_file: Option<PathBuf>,
        dashboard: doh::DashboardSlot,
    ) -> SecondaryRestart {
        let jobs = self.control_jobs.clone();
        let http_slot = self.control_listener.clone();
        let https_slot = self.control_https_listener.clone();
        let generation = CONTROL_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Arc::new(move |next: &Config| -> Result<(), String> {
            match next.control_listen {
                None => close_control_listener(&jobs, &http_slot, ControlListener::Http),
                Some(addr) => {
                    let state = state.clone();
                    open_control_listener(
                        &jobs,
                        &http_slot,
                        ControlListener::Http,
                        addr,
                        generation,
                        move |listener, stop| {
                            onetdns_control::serve_listener(listener, state, stop)
                        },
                    )?;
                }
            }
            match next.control_listen_https {
                None => {
                    dashboard.publish(None);
                    close_control_listener(&jobs, &https_slot, ControlListener::Https)
                }
                Some(addr) if next.shared_dashboard_addr().is_some() => share_control_listener(
                    &jobs,
                    &https_slot,
                    &dashboard,
                    addr,
                    generation,
                    state.clone(),
                ),
                Some(addr) => {
                    dashboard.publish(None);
                    let certificate =
                        TlsSlots::control_certificate(&tls, next, self_signed_file.as_deref())?;
                    let state = state.clone();
                    open_control_listener(
                        &jobs,
                        &https_slot,
                        ControlListener::Https,
                        addr,
                        generation,
                        move |listener, stop| {
                            onetdns_control::serve_https_listener(
                                listener,
                                state,
                                stop,
                                certificate,
                            )
                        },
                    )?;
                }
            }
            Ok(())
        })
    }
}

/// A management listening address. Both share one job group, so a handoff stops them together;
/// each has its own keys there, named `control` or `control-https` before a `|`.
#[derive(Clone, Copy)]
enum ControlListener {
    /// `control_listen`: plain HTTP on a loopback address.
    Http,
    /// `control_listen_https`.
    Https,
}

impl ControlListener {
    fn name(self) -> &'static str {
        match self {
            Self::Http => "control",
            Self::Https => "control-https",
        }
    }
}

/// With the address removed, only stops the listener; there is nothing to restart.
fn close_control_listener(
    jobs: &EdgeServices,
    slot: &Mutex<Option<TcpListener>>,
    kind: ControlListener,
) {
    let had = jobs.retire(kind.name());
    *slot.lock_recover() = None;
    if had {
        match kind {
            ControlListener::Http => onetdns_core::info!(
                event = "control.stopped",
                "control_listen was removed; closed the dashboard and API"
            ),
            ControlListener::Https => onetdns_core::info!(
                event = "control.stopped",
                "control_listen_https was removed; closed the HTTPS dashboard and API"
            ),
        }
    }
}

/// Serves `control_listen_https` through the DoH listener on that address: closes the dashboard's
/// own listener and hands this generation's server to DoH. Retiring the group retires it.
fn share_control_listener(
    jobs: &EdgeServices,
    slot: &Mutex<Option<TcpListener>>,
    dashboard: &doh::DashboardSlot,
    addr: SocketAddr,
    generation: u64,
    state: onetdns_control::AppState,
) {
    let name = ControlListener::Https.name();
    let key = format!("{name}|shared@{addr}#{generation}");
    if jobs
        .running
        .lock_recover()
        .iter()
        .any(|(have, _)| have == &key)
    {
        return;
    }
    jobs.retire(name);
    *slot.lock_recover() = None;
    let retired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    dashboard.publish(Some((
        addr,
        Arc::new(onetdns_control::SharedWeb::new(state, retired.clone())),
    )));
    jobs.running.lock_recover().push((key, retired));
    onetdns_core::info!(event = "control.started", %addr, "Serving the HTTPS dashboard and API on the DoH listener at the same address");
}

/// `serve` runs on a new thread and returns once `stop` is set and it no longer accepts.
fn open_control_listener(
    jobs: &EdgeServices,
    slot: &Arc<Mutex<Option<TcpListener>>>,
    kind: ControlListener,
    addr: SocketAddr,
    generation: u64,
    serve: impl FnOnce(
            TcpListener,
            Arc<std::sync::atomic::AtomicBool>,
        ) -> std::io::Result<std::thread::JoinHandle<()>>
        + Send
        + 'static,
) -> Result<(), String> {
    let key = format!("{}|{addr}#{generation}", kind.name());
    if jobs
        .running
        .lock_recover()
        .iter()
        .any(|(have, _)| have == &key)
    {
        return Ok(());
    }
    if matches!(kind, ControlListener::Http) && !addr.ip().is_loopback() {
        onetdns_core::warn!(event = "control.non_loopback_bind", %addr, "Management API is listening on a non-loopback address; check your firewall and access control");
    }
    let listener = match reuse_control_listener(slot, addr) {
        Some(listener) => listener,
        None => TcpListener::bind(addr).map_err(|error| {
            format!("Could not open the dashboard listening address: {addr}: {error}")
        })?,
    };
    *slot.lock_recover() = match listener.try_clone() {
        Ok(clone) => Some(clone),
        Err(error) => {
            onetdns_core::warn!(event = "control.listener_share_failed", %addr, %error, "Could not hand the management socket over to the next configuration; the port must be reopened on reload");
            None
        }
    };
    let bound = listener.local_addr().map_err(|error| {
        format!("Could not read the dashboard listening address: {addr}: {error}")
    })?;
    // Start the new listener before stopping the old one, which finishes responses in flight.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let listener_stop = stop.clone();
    let thread = std::thread::Builder::new()
        .name(format!("onetdns-{}", kind.name()))
        .spawn(move || {
            // Ends once it stops accepting; the connections it took finish on the thread it
            // returns.
            if let Err(error) = serve(listener, listener_stop) {
                onetdns_core::error!(event = "control.stopped", %error, "Stopped the dashboard service");
            }
        })
        .map_err(|error| format!("Could not start the dashboard thread: {error}"))?;
    {
        let prefix = format!("{}|", kind.name());
        let mut running = jobs.running.lock_recover();
        running.retain(|(have, old)| {
            let same_listener = have.starts_with(&prefix);
            if same_listener {
                old.store(true, std::sync::atomic::Ordering::Release);
            }
            !same_listener
        });
        running.push((key, stop));
    }
    // The group waits for this thread when it retires, so a process handing the socket over has
    // stopped accepting before the successor serves it. This first waits for the previous
    // listener.
    jobs.keep(kind.name(), thread);
    match kind {
        ControlListener::Http => {
            onetdns_core::info!(event = "control.started", addr = %bound, "Opened the dashboard and API")
        }
        ControlListener::Https => {
            onetdns_core::info!(event = "control.started", addr = %bound, "Opened the HTTPS dashboard and API")
        }
    }
    Ok(())
}

const RECURSIVE_UDP_WORKERS_PER_CPU: usize = 5;

const FORWARD_UDP_WORKERS_PER_CPU: usize = 4;
const MAX_PLAIN_DNS_WORKERS: usize = 256;

/// Recursion waits longer for answers, so it gets more workers.
fn plain_dns_worker_counts(
    configured: usize,
    backend: BackendKind,
    available_cpus: usize,
) -> (usize, usize) {
    if configured != 0 {
        let workers = configured.min(MAX_PLAIN_DNS_WORKERS);
        return (workers, workers);
    }
    let cpus = available_cpus.clamp(1, MAX_PLAIN_DNS_WORKERS);
    let per_cpu = if matches!(backend, BackendKind::Recurse | BackendKind::Split) {
        RECURSIVE_UDP_WORKERS_PER_CPU
    } else {
        FORWARD_UDP_WORKERS_PER_CPU
    };
    let udp_workers = cpus.saturating_mul(per_cpu).min(MAX_PLAIN_DNS_WORKERS);
    (udp_workers, cpus)
}

/// Starts one generation (listeners, filters, zones, policy, control plane) and waits. Returns
/// true to reload, false to exit. On Linux with `run_as_user`, the first call must come before
/// any other thread exists, or privileges cannot be dropped.
pub fn serve(
    cfg: Config,
    cfg_text: Option<onetdns_core::SecretString>,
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
        if let Err(e) = privdrop::drop_privileges(user, cfg.run_as_group.as_deref()) {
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
    let dnscrypt_identity = listeners::DnscryptIdentitySlot::default();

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
    let filters = filter_runtime::FilterState::start(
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

    install_revocation_policy(&cfg, &revocation_resolver_slot);

    let acl_state = Arc::new(DynamicAccessControl::new(runtime_access_control(&cfg)));
    let acl: Arc<dyn AccessControl> = acl_state.clone();
    let rate_state = Arc::new(DynamicRateLimiter::new(runtime_rate_limiters(&cfg)));
    let rate_limiters: Vec<Arc<dyn RateLimiter>> = vec![rate_state.clone()];
    log_generation_settings(&cfg, &rate_state);

    let tsig_keys = build_tsig_keys(&cfg).map_err(|error| crate::anyhow!(error))?;

    let native_hot_state: Arc<Mutex<Option<NativeHotState>>> = Arc::new(Mutex::new(None));
    let zones = ZoneState::start(&cfg, &tsig_keys, &shutdown, &service_cleanup)?;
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
    let reload_zone_keys = zones.reload_from_config(&runtime_cfg, &native_hot_state);
    service_cleanup.track(
        spawn_zone_file_watch(
            runtime_cfg.clone(),
            reload_zone_keys.clone(),
            shutdown.clone(),
        )
        .with_context(|| "Could not start the DNS zone file watch task")?,
    );
    exclusive
        .install(
            &restarts.zsk_rollover,
            rollover_restart(
                jobs.zsk_rollover.clone(),
                zones.store.clone(),
                reload_zone_keys,
            ),
            &cfg,
        )
        .map_err(std::io::Error::other)?;
    let notify_kick = Arc::new(native::NotifyKick::default());
    exclusive
        .install(
            &restarts.secondary,
            refresh_restart(jobs.secondary.clone(), &zones, notify_kick.clone()),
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
        zone_shutdown: shutdown.clone(),
        zone_threads: service_cleanup.tracker(),
        edge_services: jobs.edge.clone(),
        dhcp_slot: dhcp_slot.clone(),
        dhcp6_slot: dhcp6_slot.clone(),
        tls_slots: tls_slot_handle.clone(),
        self_signed_tls: tls_material::self_signed_file(config_path.as_deref()),
        vendor_db: vendor_db.clone(),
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
        cfg_text: cfg_text.clone(),
        reload: reload.clone(),
        config_prev: config_prev.clone(),
        applied_config_text: applied_config_text.clone(),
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
        restart_raft(&cfg, cfg_text.as_deref()).map_err(std::io::Error::other)?;
    }

    let mac_cache = if cfg.clients.iter().any(|c| !c.mac.is_empty()) {
        let cache = mac::NeighborCache::new();
        let thread = cache
            .clone()
            .spawn_refresh(Duration::from_secs(30), shutdown.clone())
            .with_context(|| "Could not start the MAC neighbor refresh thread")?;
        service_cleanup.track(thread);
        onetdns_core::info!(
            event = "mac.neighbor_scan_started",
            "Started identifying devices by MAC address from the neighbor table (every 30 seconds)"
        );
        Some(cache)
    } else {
        None
    };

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
    let listeners_restart: SecondaryRestart = {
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
                shutdown.store(true, Ordering::Relaxed);
                listeners.close_all();
                return Err(crate::anyhow!(error));
            }
            issue_setup_code(&setup_auth, config_path.as_deref());
            // A change written while the previous process still served is applied by a reload.
            if config_changed_since(config_path.as_deref(), cfg_text.as_ref()) {
                reload.store(true, Ordering::Release);
            }
        }
    }

    onetdns_core::info!(event = "server.ready", "Now answering queries");

    if !reload.load(Ordering::Acquire) {
        if let Some(text) = cfg_text.as_ref() {
            *shared.applied_config_text.lock_recover() = Some(text.clone());
        }
    } else {
        onetdns_core::info!(
            event = "config.changed_during_start",
            "Configuration changed again during startup; not using this configuration as the recovery baseline"
        );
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
    shutdown.store(true, Ordering::Relaxed);
    listeners.close_all();

    service_cleanup.shutdown_and_join();
    std::thread::sleep(Duration::from_millis(500));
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

fn wait_for_wake(
    reload: &std::sync::atomic::AtomicBool,
    external_stop: Option<&std::sync::atomic::AtomicBool>,
    links: &handoff::Links,
) -> Wake {
    use std::sync::atomic::Ordering;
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
        if let Some(link) = links.successor.lock_recover().take() {
            onetdns_core::info!(
                event = "handoff.started",
                "Handing the DNS service over to a new process"
            );
            return Wake::Successor(link);
        }
        std::thread::sleep(Duration::from_millis(200));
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
fn unlisted_client_policy(cfg: &Config) -> &'static str {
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
    // Settings that will not work under current conditions are reported, not refused.
    for advisory in cfg.advisories() {
        onetdns_core::warn!(
            event = "config.advisory",
            detail = %advisory,
            "Setting saved, but it has no effect under the current conditions"
        );
    }
}

/// This generation's handles for building the query handler.
struct NativeDeps<'a> {
    cfg: &'a Config,
    /// Receives the handle that rebuilds the default chain.
    chain_restart: &'a Mutex<Option<ChainRebuild>>,
    forward_slot: native::ResolverSlot,
    filters: &'a filter_runtime::FilterState,
    zones: &'a ZoneState,
    /// `None` while the service is off.
    dhcp_slot: Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
    /// Filled when the default chain is installed.
    cache_slot: Arc<Mutex<Option<cache::CacheHandle>>>,
    recursor_jobs: Arc<EdgeServices>,
    recorder: Option<onetdns_control::Recorder>,
    acl: Arc<dyn AccessControl>,
    rate_limiters: Vec<Arc<dyn RateLimiter>>,
    /// `None` unless some client is matched by MAC.
    mac_cache: Option<Arc<mac::NeighborCache>>,
    policy_engine: Arc<native::GatedSwap<onetdns_policy::PolicyEngine>>,
    /// Incoming NOTIFY wakes secondary refresh.
    notify_kick: Arc<native::NotifyKick>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    /// Threads to wait for when the generation ends.
    threads: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
}

/// Installs the default chain, wraps per-client upstream routes in the same common layers, and
/// adds the fast paths and feature set. Returns the handler and the state hot apply swaps with
/// it.
fn build_native_server(
    deps: NativeDeps<'_>,
) -> BoxResult<(Arc<native::NativeServer>, NativeHotState)> {
    let NativeDeps {
        cfg,
        chain_restart,
        forward_slot,
        filters,
        zones,
        dhcp_slot,
        cache_slot,
        recursor_jobs,
        recorder,
        acl,
        rate_limiters,
        mac_cache,
        policy_engine,
        notify_kick,
        shutdown,
        threads,
    } = deps;
    let local_only_names = Arc::new(layers::LocalOnlyNames::new(
        cfg.domain_needed,
        cfg.bogus_priv,
        cfg.empty_zones,
    ));
    let timeout = Duration::from_secs(cfg.query_timeout_secs);
    let block_ttl = Arc::new(std::sync::atomic::AtomicU32::new(cfg.blocked_response_ttl));
    let local_ttl = Arc::new(std::sync::atomic::AtomicU32::new(cfg.local_ttl));
    let split_local_wire_cache = Arc::new(std::sync::OnceLock::new());

    let plan = resolver_chain::ChainPlan::new(cfg);

    let default_chain = Arc::new(resolver_chain::DefaultChain {
        base: resolver_chain::ResolverBase {
            forward_slot,
            recurse: resolver_chain::RecursiveBase {
                block_ttl: block_ttl.clone(),
                filter: filters.filter.clone(),
                local_ttl: local_ttl.clone(),
                thread_tracker: threads,
                shutdown: shutdown.clone(),
            },
        },
        layers: resolver_chain::ChainLayers {
            block_ttl: block_ttl.clone(),
            dhcp_slot: dhcp_slot.clone(),
            local_ttl: local_ttl.clone(),
            local_only_names: local_only_names.clone(),
            recorder: recorder.clone(),
            shutdown,
            split_local_wire_cache: split_local_wire_cache.clone(),
            zone_store: zones.store.clone(),
        },
        cache_slot: cache_slot.clone(),
        recursor_jobs,
    });
    let resolver_chain::InstalledChain {
        resolver: chain,
        recursor: lane_recursor,
        anchors: recursor_anchors,
        shared_cache,
        ..
    } = default_chain.install(
        default_chain
            .prepare(&plan)
            .map_err(|error| crate::anyhow!(error))?,
    );

    let client_upstreams: Vec<native::ClientUpstream> = build_client_upstream_routes(cfg, timeout)
        .map_err(|e| crate::anyhow!(e))?
        .into_iter()
        .map(|mut route| {
            let kind = resolver_chain::ChainBase::Route {
                upstreams: route.namespace_key(),
                anchors: recursor_anchors.clone(),
            };
            route.resolver = default_chain
                .layers
                .wrap_common_layers(
                    &plan,
                    route.resolver,
                    false,
                    false,
                    kind,
                    shared_cache.as_ref(),
                )?
                .0;
            Ok(route)
        })
        .collect::<Result<_, String>>()
        .map_err(|e| crate::anyhow!(e))?;

    let views = build_views(cfg).map_err(|error| crate::anyhow!(error))?;

    // The fast path structure is built regardless of conditions, which live in the feature set;
    // a config change swaps only that set, keeping sockets and threads.
    let authority_wire_path = Some(zones.store.clone());

    let wire_fast_path = cache_slot.lock_recover().clone().map(|response_cache| {
        let _ = split_local_wire_cache.set(response_cache.clone());
        (
            wirecache::WireEntryFactory::new(cfg.min_ttl as u32, cfg.max_ttl as u32),
            response_cache,
        )
    });

    let lane_facts = LaneFacts {
        views_present: !views.is_empty(),
        policy_present: policy_engine.present(),
    };
    let lane_gates = evaluate_lane_gates(cfg, &lane_facts);
    onetdns_core::debug!(
        event = "do53.lane_switch",
        wire = lane_gates.wire,
        authority = lane_gates.authority,
        reactor = lane_gates.reactor,
        "Decided fast-path eligibility"
    );
    let mut features = build_native_features(cfg, None)?;
    features.lanes = lane_gates;

    // The chain goes in a swappable slot, so a config change rebuilds only the chain, not threads
    // and sockets.
    let chain_slot = Arc::new(native::ResolverSlot::new(chain));
    *chain_restart.lock_recover() = Some(ChainRebuild {
        chain: default_chain,
        slot: (*chain_slot).clone(),
    });

    let mut native_server = native::NativeServer::new(
        filters.filter.clone(),
        acl,
        rate_limiters,
        chain_slot.clone(),
        cfg.blocked_response_ttl,
    )
    .with_ttl_sources(block_ttl, local_ttl)
    .with_client_upstreams(client_upstreams)
    .with_features(features)
    .with_recorder(recorder)
    .with_mac_cache(mac_cache)
    .with_safe_search(filters.safe_search.clone())
    .with_policy(policy_engine)
    .with_xfr(zones.store.clone(), Vec::new())
    .with_notify_kick(notify_kick)
    .with_journal(zones.journal.clone())
    .with_views(views)
    .with_authority_wire_path(authority_wire_path, recursion_offered_by(cfg))
    .with_wire_fast_path(wire_fast_path);
    native_server
        .replace_authority(build_authority_settings(cfg).map_err(|error| crate::anyhow!(error))?);
    {
        let notify = zones.notify.clone();
        native_server = native_server.with_update_notify(Arc::new(move |origin, serial| {
            notify.enqueue(origin, serial)
        }));
    }
    if let Some(ch) = cache_slot.lock_recover().clone() {
        native_server = native_server.with_reactor_lane_runtime(lane_recursor, ch, 32);
    }
    let native_server = Arc::new(native_server);
    let hot_state = NativeHotState {
        features: native_server.features.clone(),
        policy: native_server.policy.clone(),
        views: native_server.views.clone(),
        block_ttl: native_server.block_ttl.clone(),
        local_ttl: native_server.local_ttl.clone(),
        local_only_names,
        authority: native_server.authority.clone(),
    };
    Ok((native_server, hot_state))
}

/// Asks the configured upstreams directly, not the running server, so access control, filters,
/// cache and backends are bypassed; send a real query to the listen address to see what the
/// server answers. `qtype` defaults to A.
fn query(name: String, qtype: Option<String>) -> BoxResult<()> {
    let cfg = Config::default();
    let ups = upstream::native_upstreams(
        &cfg.upstreams,
        &cfg.upstream_urls,
        &upstream::UpstreamRoute::forwarding(&cfg),
    );
    if ups.is_empty() {
        crate::bail!("No upstream DNS servers are set in `upstreams`");
    }
    let fwd = onetdns_forward::Forwarder::with_upstreams(
        ups,
        Duration::from_secs(cfg.query_timeout_secs),
    )
    .with_strategy(forward_strategy(cfg.upstream_strategy))
    .with_parallel_limit(cfg.upstream_concurrency);
    let qtype = parse_qtype(qtype.as_deref())?;
    let qname = onetdns_proto::Name::from_str(&name)
        .map_err(|_| crate::anyhow!("Invalid domain name: {name}"))?;
    let req = onetdns_proto::Message::query(0x4242, qname, qtype);
    let resp = fwd
        .resolve(&req)
        .map_err(|e| crate::anyhow!("Could not resolve the DNS query: {e}"))?;

    println!(
        "Response code: {} ({})",
        native::rcode_str(onetdns_proto::ResponseCode(resp.header.rcode)),
        resp.header.rcode
    );
    if resp.answers.is_empty() {
        println!("No answer records");
    }
    for r in &resp.answers {
        println!("{}\t{}\t{:?}\t{:?}", r.name, r.ttl, r.rtype, r.rdata);
    }
    Ok(())
}

/// Runs one query through this server's query handler, so the answer passes access control,
/// filters, cache and backends as a client of the first plain listen address would get it, or a
/// loopback client when there is none; explain only describes the decision. It stays in process because software that intercepts
/// port 53, such as a VPN, also catches this server's queries to itself. Returns JSON with the
/// rcode and answers, or an error message.
fn resolve_probe(
    handler: &native::NativeServer,
    listeners: &[SocketAddr],
    body: &str,
) -> Result<String, String> {
    let esc = onetdns_core::json::escape;
    let j = onetdns_core::json::parse(body)
        .map_err(|error| format!("Invalid JSON request body: {error}"))?;
    let qname = j
        .get("qname")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or("`qname` must contain the domain to look up")?;
    let name = onetdns_proto::Name::from_str(qname)
        .map_err(|_| format!("Invalid domain name: {qname}"))?;
    let qtype_text = j
        .get("qtype")
        .and_then(|v| v.as_str())
        .unwrap_or("A")
        .to_string();
    let qtype = onetdns_proto::RecordType(
        *qtype_numbers(&[qtype_text.clone()])
            .first()
            .ok_or("Unknown query type")?,
    );

    // 0.0.0.0 and :: mean every address; a local client reaches them through loopback.
    let target = match listeners.first() {
        Some(addr) => match addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
            }
            IpAddr::V6(ip) if ip.is_unspecified() => {
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), addr.port())
            }
            _ => *addr,
        },
        None => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
    };

    let request = onetdns_proto::Message::query(
        u16::from_be_bytes(onetdns_core::ephemeral_random_array::<2>()),
        name,
        qtype,
    );
    let wire = request
        .try_encode()
        .map_err(|_| "Could not encode the query".to_string())?;
    // A query this host sends to its own address arrives from that address. A stream transport
    // never truncates the answer.
    let ctx = onetdns_runtime::RequestCtx {
        src: SocketAddr::new(target.ip(), 0),
        transport: onetdns_runtime::Transport::Do53Tcp,
        raw: Some(&wire),
        client_id: None,
        authenticated: false,
        auth_identity: None,
    };
    let started = std::time::Instant::now();
    let response = onetdns_runtime::Handler::handle(handler, &request, &ctx)
        .ok_or("This server dropped the query without answering")?;
    let elapsed_ms = started.elapsed().as_millis();

    let record_json = |record: &onetdns_proto::Record| {
        // The root name lowercases to an empty string; show it as a dot.
        let owner = record.name.to_ascii_lower();
        let owner = if owner.is_empty() {
            ".".to_string()
        } else {
            owner
        };
        format!(
            "{{\"name\":{},\"type\":{},\"ttl\":{},\"data\":{}}}",
            esc(&owner),
            esc(record.rtype.name()),
            record.ttl,
            esc(&native::rdata_brief(&record.rdata))
        )
    };
    let answers: Vec<String> = response.answers.iter().map(record_json).collect();
    let authorities: Vec<String> = response.authorities.iter().map(record_json).collect();
    Ok(format!(
        "{{\"qname\":{},\"qtype\":{},\"rcode\":{},\"authentic_data\":{},\"truncated\":{},\"elapsed_ms\":{},\"server\":{},\"answers\":[{}],\"authorities\":[{}]}}",
        esc(qname),
        esc(&qtype_text),
        esc(&native::rcode_str(onetdns_proto::ResponseCode(
            response.header.rcode
        ))),
        response.header.authentic_data,
        response.header.truncated,
        elapsed_ms,
        esc(&target.to_string()),
        answers.join(","),
        authorities.join(",")
    ))
}

fn dns_listeners(cfg: &Config) -> Vec<SocketAddr> {
    cfg.listen
        .iter()
        .chain(cfg.listen_dot.iter())
        .chain(cfg.listen_doh.iter())
        .chain(cfg.listen_doq.iter())
        .chain(cfg.listen_doh3.iter())
        .chain(cfg.listen_dnscrypt.iter())
        .copied()
        .collect()
}

/// An upstream pointing at this server's listeners would loop queries forever.
fn ensure_upstreams_not_self(
    cfg: &Config,
    upstreams: &[onetdns_forward::Upstream],
    label: &str,
) -> Result<(), String> {
    upstream::ensure_not_listener(upstreams, &dns_listeners(cfg), label)
}

/// Catches configs that parse but would fail at startup: anchor files, policy modules, zone
/// source addresses, shared cache addresses and blocked service names must be read or resolved
/// to know. Shared by the config check command and control API validation. Returns the first
/// reason.
fn runtime_preflight(cfg: &Config) -> Result<(), String> {
    ensure_resolution_sources_not_self(cfg)?;
    if let Some(path) = cfg.dnssec_anchor_file.as_deref() {
        load_configured_trust_anchors(path).map_err(|error| error.to_string())?;
    }
    build_policy_engine(cfg)?;
    for spec in zone_source_specs(cfg) {
        if spec.source.is_none() {
            return Err(format!(
                "DNS zone source '{}' has an invalid address",
                spec.name
            ));
        }
    }
    if let Some(host) = &cfg.cachedb_redis_host {
        cachedb_redis_addr(host, cfg.cachedb_redis_port, &cfg.bootstrap)?;
        if let Some(ca) = cfg.cachedb_redis_tls_ca.as_deref() {
            tls_material::cachedb_redis_roots(Some(ca))?;
        }
    }
    edge_service_preflight(cfg)?;
    if let Some(url) = &cfg.zones_postgres {
        onetdns_authority::PostgresZoneSource::from_url(url, &cfg.zones_sql_table)
            .ok_or("Could not parse the zones_postgres connection string")?
            .check()
            .map_err(|error| format!("zones_postgres: {error}"))?;
    }
    if let Some(url) = &cfg.zones_mysql {
        onetdns_authority::MysqlZoneSource::from_url(url, &cfg.zones_sql_table)
            .ok_or("Could not parse the zones_mysql connection string")?
            .check()
            .map_err(|error| format!("zones_mysql: {error}"))?;
    }
    if let Some(endpoint) = &cfg.zones_etcd {
        let mut source =
            onetdns_authority::EtcdZoneSource::new(endpoint.clone(), cfg.zones_etcd_prefix.clone());
        if let (Some(user), Some(password)) = (&cfg.zones_etcd_user, &cfg.zones_etcd_password) {
            source = source.with_auth(user.clone(), password.clone());
        }
        source
            .check()
            .map_err(|error| format!("zones_etcd: {error}"))?;
    }
    if let Some(path) = &cfg.tls_client_ca {
        load_client_ca(path)?;
    }
    // The self-signed certificate is made at startup, so only a configured one can be missing.
    if cfg.tls_enabled() && cfg.tls_self_signed_host.is_none() {
        tls_material::native_tls_material(cfg, None)?;
    }
    let services = cfg.blocked_services.iter().chain(
        cfg.clients
            .iter()
            .flat_map(|client| client.blocked_services.iter()),
    );
    for service in services {
        if onetdns_filter::services::current().get(service).is_none() {
            return Err(format!("Unknown blocked service: {service}"));
        }
    }
    Ok(())
}

fn ensure_resolution_sources_not_self(cfg: &Config) -> Result<(), String> {
    for (label, addresses) in [
        ("bootstrap", cfg.bootstrap.as_slice()),
        ("root_hints", cfg.root_hints.as_slice()),
        ("upstreams", cfg.upstreams.as_slice()),
    ] {
        let upstreams: Vec<_> = addresses
            .iter()
            .map(|ip| onetdns_forward::Upstream::udp(SocketAddr::new(*ip, 53)))
            .collect();
        ensure_upstreams_not_self(cfg, &upstreams, label)?;
    }
    Ok(())
}

fn build_client_upstream_routes(
    cfg: &Config,
    timeout: Duration,
) -> Result<Vec<native::ClientUpstream>, String> {
    let mut routes = Vec::new();
    let route = upstream::UpstreamRoute::forwarding(cfg);
    for c in &cfg.clients {
        if c.upstreams.is_empty() {
            continue;
        }
        let ups = upstream::servers_to_upstreams(&c.upstreams, &route);
        if ups.is_empty() {
            return Err(format!(
                "Client '{}' has no usable dedicated upstream DNS servers",
                c.name
            ));
        }
        ensure_upstreams_not_self(
            cfg,
            &ups,
            &format!("dedicated upstream DNS servers for client '{}'", c.name),
        )?;
        let mut ids = c.client_ids.clone();
        ids.extend(c.mac.iter().map(|m| mac::normalize_mac(m)));
        let fwd = onetdns_forward::Forwarder::with_upstreams(ups, timeout)
            .with_strategy(forward_strategy(cfg.upstream_strategy))
            .with_parallel_limit(cfg.upstream_concurrency);
        let backend: Arc<dyn native::Resolver> = Arc::new(native::NativeBackend::Forward(fwd));
        routes.push(native::ClientUpstream::new(
            c.ids.clone(),
            ids,
            c.upstreams.clone(),
            backend,
        ));
    }
    Ok(routes)
}

fn build_forward_backend(
    cfg: &Config,
) -> Result<(Arc<dyn native::Resolver>, onetdns_forward::ForwardStats), String> {
    ensure_resolution_sources_not_self(cfg)?;
    let upstreams = upstream::native_upstreams(
        &cfg.upstreams,
        &cfg.upstream_urls,
        &upstream::UpstreamRoute::forwarding(cfg),
    );
    if upstreams.is_empty() {
        let configured = cfg.upstreams.len() + cfg.upstream_urls.len();
        if configured > 0 {
            let has_hostname = cfg
                .upstream_urls
                .iter()
                .any(|u| upstream::url_uses_hostname(u));
            let hint = if cfg.upstream_proxy.is_some() {
                " (only tls:// and https:// upstream DNS servers can go through `upstream_proxy`)"
            } else if has_hostname && cfg.bootstrap.is_empty() {
                " (upstream DNS servers given by host name need bootstrap, or give an IP address together with the TLS server name, for example h3://1.1.1.1/dns-query#cloudflare-dns.com)"
            } else if has_hostname {
                " (could not resolve the upstream DNS server host name; check that `bootstrap` is reachable, or give an IP address together with the TLS server name, for example h3://1.1.1.1/dns-query#cloudflare-dns.com)"
            } else {
                " (check the upstream DNS server address format)"
            };
            return Err(format!(
                "None of the {configured} configured upstream DNS servers could be resolved{hint}"
            ));
        }
        return Err(
            "Forwarding and split resolution need at least one upstream DNS server".to_string(),
        );
    }
    ensure_upstreams_not_self(cfg, &upstreams, "upstreams")?;
    let forwarder = onetdns_forward::Forwarder::with_upstreams(
        upstreams,
        Duration::from_secs(cfg.query_timeout_secs),
    )
    .with_strategy(forward_strategy(cfg.upstream_strategy))
    .with_parallel_limit(cfg.upstream_concurrency);
    let stats = forwarder.stats_handle();
    Ok((Arc::new(native::NativeBackend::Forward(forwarder)), stats))
}

fn forward_strategy(s: UpstreamStrategy) -> onetdns_forward::Strategy {
    match s {
        UpstreamStrategy::RoundRobin => onetdns_forward::Strategy::RoundRobin,
        UpstreamStrategy::Parallel => onetdns_forward::Strategy::Parallel,

        UpstreamStrategy::QueryStatistics => onetdns_forward::Strategy::QueryStatistics,
        UpstreamStrategy::UserOrder => onetdns_forward::Strategy::Sequential,
    }
}

/// Refuses any format other than the current one.
fn parse_control_backup(
    body: &str,
) -> Result<(Vec<String>, Vec<String>, Vec<String>, Vec<String>, bool), String> {
    use onetdns_core::json::Json;

    let root = onetdns_core::json::parse(body)
        .map_err(|error| format!("Could not parse the backup JSON: {error}"))?;
    let Json::Obj(fields) = &root else {
        return Err("The top-level value of the backup JSON must be an object".to_string());
    };
    if fields.len() != 6
        || fields.iter().any(|(key, _)| {
            !matches!(
                key.as_str(),
                "version" | "block" | "allow" | "services" | "refused_domains" | "safe_search"
            )
        })
    {
        return Err("The backup JSON fields do not match the current format".to_string());
    }
    if root.get("version").and_then(Json::as_u64) != Some(1) {
        return Err("The backup JSON version must be 1, the current format".to_string());
    }
    let strings = |key: &str| -> Result<Vec<String>, String> {
        root.get(key)
            .and_then(Json::as_array)
            .ok_or_else(|| {
                format!("The {key} field of the backup JSON must be an array of strings")
            })?
            .iter()
            .map(|item| {
                item.as_str().map(String::from).ok_or_else(|| {
                    format!("The {key} field of the backup JSON must be an array of strings")
                })
            })
            .collect()
    };
    let block = strings("block")?;
    let allow = strings("allow")?;
    let services = strings("services")?;
    let refused_domains = strings("refused_domains")?;
    let safe_search = root
        .get("safe_search")
        .and_then(Json::as_bool)
        .ok_or_else(|| "The safe_search field of the backup JSON must be a boolean".to_string())?;
    Ok((block, allow, services, refused_domains, safe_search))
}

const LOCAL_CA_MAX_BYTES: u64 = 4 * 1024 * 1024;
const LOCAL_KEY_MAX_BYTES: u64 = 1024 * 1024;
const LOCAL_STATE_MAX_BYTES: u64 = 16 * 1024 * 1024;
const WASM_MODULE_MAX_BYTES: u64 = 16 * 1024 * 1024;

fn read_bytes_limited(path: &std::path::Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;

    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "File exceeds the size limit",
        ));
    }
    Ok(bytes)
}

fn read_text_limited(path: &std::path::Path, max_bytes: u64) -> std::io::Result<String> {
    let bytes = read_bytes_limited(path, max_bytes)?;
    String::from_utf8(bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

/// Progress of long-running jobs.
struct JobRegistry {
    jobs: std::sync::Mutex<std::collections::HashMap<u64, Job>>,
    next: std::sync::atomic::AtomicU64,
    cap: usize,
}

#[derive(Clone)]
struct Job {
    id: u64,
    kind: String,
    status: &'static str,
    created: u64,
    /// `None` while running.
    finished: Option<u64>,
    result: String,
}

/// Jobs kept; the oldest finished one goes first when full.
const JOB_HISTORY: usize = 64;

/// Bumped with the handoff protocol version when the format changes.
const JOBS_VERSION: u64 = 1;

/// Result of a job that was running when its process handed over to a successor.
const JOB_INTERRUPTED: &str = "Stopped when the service moved to a new process";

impl Default for JobRegistry {
    fn default() -> Self {
        JobRegistry::new(JOB_HISTORY)
    }
}

impl JobRegistry {
    fn new(cap: usize) -> Self {
        JobRegistry {
            jobs: std::sync::Mutex::new(std::collections::HashMap::new()),
            next: std::sync::atomic::AtomicU64::new(1),
            cap: cap.max(1),
        }
    }

    /// `None` when one is already running.
    fn create(&self, kind: &str) -> Option<u64> {
        use std::sync::atomic::Ordering;
        let mut g = self.jobs.lock_recover();
        if g.len() >= self.cap {
            if let Some(&oldest) = g
                .iter()
                .filter(|(_, j)| j.status != "running")
                .map(|(k, _)| k)
                .min()
            {
                g.remove(&oldest);
            } else {
                return None;
            }
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        g.insert(
            id,
            Job {
                id,
                kind: kind.to_string(),
                status: "running",
                created: unix_now(),
                finished: None,
                result: String::new(),
            },
        );
        Some(id)
    }

    fn finish(&self, id: u64, ok: bool, result: String) {
        if let Some(j) = self.jobs.lock_recover().get_mut(&id) {
            j.status = if ok { "done" } else { "failed" };
            j.finished = Some(unix_now());
            j.result = result;
        }
    }

    fn job_json(j: &Job) -> String {
        format!(
            "{{\"id\":{},\"kind\":{},\"status\":\"{}\",\"created\":{},\"finished\":{},\"result\":{}}}",
            j.id,
            onetdns_core::json::escape(&j.kind),
            j.status,
            j.created,
            j.finished.map(|f| f.to_string()).unwrap_or_else(|| "null".to_string()),
            onetdns_core::json::escape(&j.result)
        )
    }

    fn list_json(&self) -> String {
        let g = self.jobs.lock_recover();
        let mut items: Vec<&Job> = g.values().collect();
        items.sort_by_key(|j| std::cmp::Reverse(j.id));
        format!(
            "[{}]",
            items
                .iter()
                .map(|j| Self::job_json(j))
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    fn get_json(&self, id: u64) -> Option<String> {
        self.jobs.lock_recover().get(&id).map(Self::job_json)
    }

    /// The jobs and the next ID, for a successor process.
    fn export(&self) -> String {
        use std::sync::atomic::Ordering;
        let g = self.jobs.lock_recover();
        let mut items: Vec<&Job> = g.values().collect();
        items.sort_by_key(|j| j.id);
        format!(
            "{{\"version\":{JOBS_VERSION},\"next\":{},\"jobs\":[{}]}}",
            self.next.load(Ordering::Relaxed),
            items
                .iter()
                .map(|j| Self::job_json(j))
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    /// Takes over a predecessor's jobs. The ones it was running stopped with it.
    fn adopt(&self, state: &str) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        let (next, jobs) = decode_jobs(state)?;
        let now = unix_now();
        let mut g = self.jobs.lock_recover();
        for mut job in jobs {
            if job.status == "running" {
                job.status = "failed";
                job.finished = Some(now);
                job.result = JOB_INTERRUPTED.to_string();
            }
            g.entry(job.id).or_insert(job);
        }
        while g.len() > self.cap {
            let Some(&oldest) = g.keys().min() else {
                break;
            };
            g.remove(&oldest);
        }
        self.next.fetch_max(next, Ordering::Relaxed);
        Ok(())
    }
}

/// `JobRegistry::export`'s format; rejects the whole state on any deviation.
fn decode_jobs(state: &str) -> Result<(u64, Vec<Job>), String> {
    use onetdns_core::json::{self, Json};
    let top = json::parse(state)?;
    let Json::Obj(fields) = &top else {
        return Err("The jobs must be an object".to_string());
    };
    if fields.len() != 3
        || fields
            .iter()
            .any(|(key, _)| !matches!(key.as_str(), "version" | "next" | "jobs"))
    {
        return Err("The jobs do not match the current format".to_string());
    }
    if top.get("version").and_then(Json::as_u64) != Some(JOBS_VERSION) {
        return Err(format!("The jobs format version must be {JOBS_VERSION}"));
    }
    let next = top
        .get("next")
        .and_then(Json::as_u64)
        .ok_or("The next job ID must be an integer")?;
    let entries = top
        .get("jobs")
        .and_then(Json::as_array)
        .ok_or("The jobs must be an array")?;
    let jobs = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let fail = |what: &str| format!("jobs[{index}]: {what}");
            let Json::Obj(fields) = entry else {
                return Err(fail("must be an object"));
            };
            if fields.len() != 6
                || fields.iter().any(|(key, _)| {
                    !matches!(
                        key.as_str(),
                        "id" | "kind" | "status" | "created" | "finished" | "result"
                    )
                })
            {
                return Err(fail("entries do not match the current format"));
            }
            let number = |key: &str| {
                entry
                    .get(key)
                    .and_then(Json::as_u64)
                    .ok_or_else(|| fail(&format!("{key} must be an integer")))
            };
            let text = |key: &str| {
                entry
                    .get(key)
                    .and_then(Json::as_str)
                    .ok_or_else(|| fail(&format!("{key} must be a string")))
            };
            let status = match text("status")? {
                "running" => "running",
                "done" => "done",
                "failed" => "failed",
                _ => return Err(fail("unknown status")),
            };
            let finished = match entry.get("finished") {
                Some(Json::Null) => None,
                _ => Some(number("finished")?),
            };
            let id = number("id")?;
            if id >= next {
                return Err(fail("the ID must be below the next job ID"));
            }
            Ok(Job {
                id,
                kind: text("kind")?.to_string(),
                status,
                created: number("created")?,
                finished,
                result: text("result")?.to_string(),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((next, jobs))
}

/// Returns early on shutdown.
fn sleep_or_shutdown(secs: u64, shutdown: &std::sync::atomic::AtomicBool) -> bool {
    use std::sync::atomic::Ordering;
    for _ in 0..(secs.saturating_mul(2)) {
        if shutdown.load(Ordering::Relaxed) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    shutdown.load(Ordering::Relaxed)
}

/// Also watches this job's own stop signal, since removing a source from the config stops only
/// its watcher. True when either is set; the loop should end.
fn sleep_or_retire(
    secs: u64,
    shutdown: &std::sync::atomic::AtomicBool,
    retire: &std::sync::atomic::AtomicBool,
) -> bool {
    use std::sync::atomic::Ordering;
    for _ in 0..(secs.saturating_mul(2)) {
        if shutdown.load(Ordering::Relaxed) || retire.load(Ordering::Relaxed) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    shutdown.load(Ordering::Relaxed) || retire.load(Ordering::Relaxed)
}

fn json_str_array(items: &[String]) -> String {
    let parts: Vec<String> = items
        .iter()
        .map(|s| onetdns_core::json::escape(s))
        .collect();
    format!("[{}]", parts.join(","))
}

/// Next to the config file.
const SETUP_CODE_FILE_NAME: &str = "setup-code.txt";

/// `None` without a config file. Next to the config file rather than the executable: the
/// executable's folder is often readable or writable by other users, the config folder already
/// holds secrets such as the control token and only the service account reads it, and instances
/// of one executable with different configs keep their codes apart.
fn setup_code_path(config_path: Option<&std::path::Path>) -> Option<PathBuf> {
    let dir = config_path?.parent()?;
    let dir = if dir.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        dir
    };
    Some(dir.join(SETUP_CODE_FILE_NAME))
}

/// Issues the code while there is no account; with accounts, removes a leftover code file. Logs
/// only the file path, since logs are often more widely readable than the config folder.
fn issue_setup_code(auth: &onetdns_control::Auth, config_path: Option<&std::path::Path>) {
    let path = setup_code_path(config_path);
    if auth.has_users() {
        auth.clear_setup_code();
        if let Some(path) = path {
            remove_setup_code_file(&path);
        }
        return;
    }
    let Some(path) = path else {
        auth.clear_setup_code();
        onetdns_core::warn!(
            event = "console.setup_code_unavailable",
            "No configuration file, so there is nowhere to write a setup code. Add a [[users]] entry to create the first dashboard account"
        );
        return;
    };
    let code: String = gen_token().chars().take(32).collect();
    match atomic_write_private(&path, format!("{code}\n").as_bytes()) {
        Ok(()) => {
            auth.set_setup_code(&code, path.display().to_string());
            onetdns_core::warn!(
                event = "console.setup_code_issued",
                path = %path.display(),
                "No dashboard account exists yet. Open the dashboard and enter the setup code from this file to create the first administrator"
            );
        }
        Err(error) => {
            auth.clear_setup_code();
            onetdns_core::error!(
                event = "console.setup_code_write_failed",
                path = %path.display(),
                %error,
                "Could not write the setup code, so the dashboard cannot create the first account"
            );
        }
    }
}

fn remove_setup_code_file(path: &std::path::Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => onetdns_core::warn!(
            event = "console.setup_code_remove_failed",
            path = %path.display(),
            %error,
            "Could not delete the used setup code file. It no longer works; delete it by hand"
        ),
    }
}

fn control_proxy_policy(cfg: &Config) -> onetdns_control::ProxyPolicy {
    onetdns_control::ProxyPolicy {
        trusted: cfg.control_trusted_proxies.clone(),
        origins: cfg.control_public_origins.clone(),
        allow: cfg.control_allow.clone(),
    }
}

fn build_user_creds(cfg: &Config) -> Result<Vec<onetdns_control::UserCred>, String> {
    let mut names = std::collections::HashSet::new();
    cfg.users
        .iter()
        .enumerate()
        .map(|(index, user)| {
            if user.name.is_empty() || user.password_hash.is_empty() {
                return Err(format!(
                    "users[{index}] needs a non-empty name and password_hash"
                ));
            }
            if !names.insert(user.name.clone()) {
                return Err(format!("users[{index}] has a duplicate name"));
            }
            let role = match user.role.as_str() {
                "admin" => onetdns_control::Role::Admin,
                "readonly" => onetdns_control::Role::ReadOnly,
                other => {
                    return Err(format!(
                        "users[{index}].role has a value that is not allowed: '{other}'"
                    ));
                }
            };
            Ok(onetdns_control::UserCred {
                name: user.name.clone(),
                hash: user.password_hash.clone(),
                role,
            })
        })
        .collect()
}

/// Resolved again for every chain build; resolving once would keep using the old server after
/// an address change.
fn cachedb_redis_addr(host: &str, port: u16, bootstrap: &[IpAddr]) -> Result<SocketAddr, String> {
    let ip = upstream::resolve_host_via_bootstrap(host, bootstrap).ok_or_else(|| {
        format!("Could not resolve cachedb_redis_host={host}; host names need bootstrap")
    })?;
    Ok(SocketAddr::new(ip, port))
}

/// Asks whichever resolver is in `slot` at the time of the lookup.
fn slot_host_resolver(slot: &Arc<Mutex<http::HostResolver>>) -> http::HostResolver {
    let slot = slot.clone();
    Arc::new(move |host: &str, timeout: Duration| {
        let inner = slot.lock_recover().clone();
        inner(host, timeout)
    })
}

/// A policy change bumps the forward layer's generation, so pooled connections and session
/// tickets verified under the old policy are not used from the next query.
fn install_revocation_policy(cfg: &Config, resolver_slot: &Arc<Mutex<http::HostResolver>>) {
    let mode = revoke::RevocationMode::parse(&cfg.tls_revocation);
    if mode == revoke::RevocationMode::Off {
        onetdns_forward::clear_revocation_hook();
        return;
    }
    let checker =
        revoke::RevocationChecker::new(mode, cfg.tls_revocation_softfail, Duration::from_secs(10))
            .with_resolver(slot_host_resolver(resolver_slot));
    onetdns_forward::set_revocation_hook(Box::new(move |chain, _host| {
        checker.check_chain(chain, unix_now() as i64).map(|_| ())
    }));
    onetdns_core::info!(event = "tls.revocation_check_enabled",
        mode = ?mode,
        softfail = cfg.tls_revocation_softfail,
        "Checking revocation of upstream TLS server certificates (OCSP/CRL)"
    );
}

/// Without a zone source the authority layer is not added, so zones added through the control
/// API would not answer; the place adding the layer and the place reporting it must use this
/// same check.
fn authority_sources_configured(cfg: &Config) -> bool {
    !cfg.zones.is_empty()
        || cfg.zones_dir.is_some()
        || !cfg.secondary.is_empty()
        || !cfg.catalog.is_empty()
        || cfg.zones_db.is_some()
        || cfg.zones_etcd.is_some()
        || cfg.zones_postgres.is_some()
        || cfg.zones_mysql.is_some()
        || cfg.zones_lmdb.is_some()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn build_tsig_keys(cfg: &Config) -> Result<Vec<onetdns_dnssec::tsig::TsigKey>, String> {
    let mut keys = Vec::new();
    for k in &cfg.tsig_keys {
        let key = onetdns_dnssec::tsig::TsigKey::from_base64(&k.name, k.secret.as_str())
            .ok_or_else(|| format!("TSIG key '{}' has an invalid name or Base64 secret", k.name))?;
        keys.push(key);
    }
    Ok(keys)
}

fn tsig_for_secondary<'a>(
    keys: &'a [onetdns_dnssec::tsig::TsigKey],
    name: &Option<String>,
) -> Option<&'a onetdns_dnssec::tsig::TsigKey> {
    let want = name.as_ref()?;
    let n = onetdns_proto::Name::from_str(want.trim()).ok()?;
    keys.iter().find(|k| k.name.eq_ignore_case(&n))
}

fn init_tracing() {
    onetdns_core::log::init_from_env();
    onetdns_core::isolation::install_request_panic_hook();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn run_raises_the_open_file_limit_to_the_hard_limit() {
        raise_descriptor_limit();
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit only writes the struct passed.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        #[cfg(target_os = "macos")]
        let wanted = limit.rlim_max.min(10_240);
        #[cfg(not(target_os = "macos"))]
        let wanted = limit.rlim_max;
        assert_eq!(
            limit.rlim_cur, wanted,
            "열린 파일 수 한도를 올리지 않았습니다"
        );
    }
    use crate::listeners::tls_configs_from;
    use crate::notify::NotifySender;
    use crate::secondary::spawn_secondary_refresh_with_timeout;
    use crate::tls_material::native_tls_material;
    use std::net::UdpSocket;

    /// Blocks `blocked.test` and has no upstream, so every answer comes from the handler itself.
    fn probe_handler(acl: onetdns_security::IpAcl) -> native::NativeServer {
        let engine = onetdns_filter::build_from_str(
            "||blocked.test^\n",
            "",
            onetdns_core::BlockResponse::NxDomain,
        );
        native::NativeServer::new(
            Arc::new(SharedFilter::from_pointee(engine)),
            Arc::new(acl),
            vec![],
            Arc::new(native::NativeBackend::Forward(
                onetdns_forward::Forwarder::new(vec![], Duration::from_secs(1)),
            )),
            60,
        )
    }

    fn probe_field(body: &str, key: &str) -> Option<String> {
        let json = onetdns_core::json::parse(body).ok()?;
        json.get(key).and_then(|v| v.as_str()).map(str::to_string)
    }

    #[test]
    /// Nothing listens on the listen address, so only an answer that stays in the process passes.
    fn resolve_probe_answers_without_a_network_round_trip() {
        let idle = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let handler = probe_handler(onetdns_security::IpAcl::allow_all());
        let body = resolve_probe(&handler, &[idle], r#"{"qname":"blocked.test"}"#)
            .expect("확인 질의가 실패했습니다");
        assert_eq!(
            probe_field(&body, "rcode").as_deref(),
            Some("NXDOMAIN"),
            "{body}"
        );
        assert_eq!(
            probe_field(&body, "server"),
            Some(idle.to_string()),
            "{body}"
        );
    }

    #[test]
    /// Encrypted-only servers have no plain listener; the query is then asked as from loopback.
    fn resolve_probe_answers_without_a_plain_listener() {
        let handler = probe_handler(onetdns_security::IpAcl::allow_all());
        let body = resolve_probe(&handler, &[], r#"{"qname":"blocked.test"}"#)
            .expect("평문 수신 주소가 없어도 답해야 합니다");
        assert_eq!(
            probe_field(&body, "rcode").as_deref(),
            Some("NXDOMAIN"),
            "{body}"
        );
        assert_eq!(
            probe_field(&body, "server").as_deref(),
            Some("127.0.0.1:53")
        );
    }

    #[test]
    fn resolve_probe_goes_through_access_control() {
        let idle = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let refusing = probe_handler(onetdns_security::IpAcl::new(
            vec![],
            vec!["127.0.0.0/8".parse().unwrap()],
            true,
        ));
        let body = resolve_probe(&refusing, &[idle], r#"{"qname":"blocked.test"}"#)
            .expect("거부도 응답이어야 합니다");
        assert_eq!(
            probe_field(&body, "rcode").as_deref(),
            Some("REFUSED"),
            "{body}"
        );

        let dropping = probe_handler(
            onetdns_security::IpAcl::allow_all().with_drop(vec!["127.0.0.0/8".parse().unwrap()]),
        );
        assert!(
            resolve_probe(&dropping, &[idle], r#"{"qname":"blocked.test"}"#).is_err(),
            "버리는 주소에서 온 확인 질의가 답을 받았습니다"
        );
    }

    #[test]
    /// Clients pin a self-signed certificate; if transports differed, a certificate taken from one
    /// would not work on another, which shows when DDR advertises several encrypted addresses.
    fn every_encrypted_transport_presents_the_same_self_signed_certificate() {
        let cfg = Config {
            tls_self_signed_host: Some("localhost".to_string()),
            ..Config::default()
        };
        let material = native_tls_material(&cfg, None).expect("TLS 인증서를 읽지 못했습니다");
        let (dot, doh, doq, doh3) =
            tls_configs_from(&cfg, &material, crate::listeners::TicketKeys::default())
                .expect("TLS 설정을 만들지 못했습니다");
        assert!(!dot.cert_chain.is_empty(), "인증서 체인이 비었습니다");
        assert_eq!(dot.cert_chain, doh.cert_chain, "DoH가 다른 인증서를 냅니다");
        assert_eq!(dot.cert_chain, doq.cert_chain, "DoQ가 다른 인증서를 냅니다");
        assert_eq!(
            dot.cert_chain, doh3.cert_chain,
            "DoH3가 다른 인증서를 냅니다"
        );
    }

    #[test]
    fn a_config_without_zone_sources_is_not_an_authority_server() {
        let mut cfg = Config::default();
        assert!(
            !authority_sources_configured(&cfg),
            "영역 원본이 없는데 권한 서버로 판정함"
        );
        cfg.zones_dir = Some(std::path::PathBuf::from("zones"));
        assert!(
            authority_sources_configured(&cfg),
            "zones_dir를 영역 원본으로 세지 않음"
        );
    }

    #[test]
    fn ddr_endpoints_follow_the_configured_encrypted_listeners() {
        let mut cfg = Config::default();
        assert!(
            ddr_endpoints_from(&cfg).is_empty(),
            "열린 암호화 수신 주소가 없으면 알릴 것도 없습니다"
        );

        cfg.doh_path = "/q".to_string();
        cfg.listen_doh = vec![
            "127.0.0.1:443".parse().unwrap(),
            "[::1]:443".parse().unwrap(),
            "127.0.0.1:8443".parse().unwrap(),
        ];
        cfg.listen_dot = vec!["127.0.0.1:853".parse().unwrap()];
        let endpoints = ddr_endpoints_from(&cfg);

        // A port served on several addresses is advertised once, with those addresses for DNR.
        let doh: Vec<_> = endpoints.iter().filter(|e| e.alpn == ["h2"]).collect();
        assert_eq!(doh.len(), 2);
        assert_eq!(doh[0].port, 443);
        assert_eq!(doh[1].port, 8443);
        let listening: Vec<Vec<IpAddr>> = encrypted_endpoints(&cfg)
            .into_iter()
            .filter(|(endpoint, _)| endpoint.alpn == ["h2"])
            .map(|(_, addrs)| addrs)
            .collect();
        assert_eq!(
            listening,
            [
                vec![
                    IpAddr::from(Ipv4Addr::LOCALHOST),
                    IpAddr::from(Ipv6Addr::LOCALHOST)
                ],
                vec![IpAddr::from(Ipv4Addr::LOCALHOST)],
            ]
        );
        assert!(doh.iter().all(|e| e.dohpath.as_deref() == Some("/q{?dns}")));
        assert!(
            endpoints.iter().all(|e| !e.ohttp),
            "ohttp is announced only with the gateway on"
        );

        let dot: Vec<_> = endpoints.iter().filter(|e| e.alpn == ["dot"]).collect();
        assert_eq!(dot.len(), 1);
        assert_eq!(dot[0].port, 853);
        assert!(dot[0].dohpath.is_none(), "DoT에는 dohpath가 없습니다");

        assert!(
            endpoints.iter().all(|e| e.priority != 0),
            "우선순위 0은 별칭 형식이라 승격 안내로 쓸 수 없습니다"
        );
        assert!(
            doh[0].priority < dot[0].priority,
            "지원 폭이 넓은 전송을 먼저 권합니다"
        );

        // DNSCrypt has no ALPN for SVCB, so it is not advertised.
        cfg.listen_dnscrypt = vec!["127.0.0.1:5443".parse().unwrap()];
        assert_eq!(ddr_endpoints_from(&cfg).len(), endpoints.len());

        // The gateway answers on the DoH listeners, so only their records carry ohttp.
        cfg.ohttp_gateway = true;
        cfg.listen_doh3 = vec!["127.0.0.1:443".parse().unwrap()];
        for endpoint in ddr_endpoints_from(&cfg) {
            assert_eq!(endpoint.ohttp, endpoint.alpn == ["h2"], "{endpoint:?}");
        }
    }

    #[test]
    fn automatic_plain_dns_workers_separate_recursive_udp_from_tcp() {
        assert_eq!(plain_dns_worker_counts(0, BackendKind::Forward, 1), (4, 1));
        assert_eq!(plain_dns_worker_counts(0, BackendKind::Forward, 4), (16, 4));
        assert_eq!(plain_dns_worker_counts(0, BackendKind::Recurse, 1), (5, 1));
        assert_eq!(plain_dns_worker_counts(0, BackendKind::Split, 4), (20, 4));
        assert_eq!(plain_dns_worker_counts(7, BackendKind::Recurse, 1), (7, 7));
        assert_eq!(
            plain_dns_worker_counts(0, BackendKind::Recurse, usize::MAX),
            (MAX_PLAIN_DNS_WORKERS, MAX_PLAIN_DNS_WORKERS)
        );
    }

    #[test]
    fn preflight_refuses_plain_http_etcd_off_this_machine_or_with_credentials() {
        let etcd = |endpoint: &str, auth: bool| {
            let mut cfg = Config::default();
            cfg.zones_etcd = Some(endpoint.to_string());
            if auth {
                cfg.zones_etcd_user = Some("root".to_string());
                cfg.zones_etcd_password = Some("secret".into());
            }
            runtime_preflight(&cfg)
        };
        etcd("http://127.0.0.1:2379", false).unwrap();
        etcd("https://127.0.0.1:2379", true).unwrap();
        for (endpoint, auth) in [
            ("http://192.0.2.10:2379", false),
            ("http://127.0.0.1:2379", true),
        ] {
            let error = etcd(endpoint, auth).unwrap_err();
            assert!(error.starts_with("zones_etcd: "), "{error}");
        }
    }

    #[test]
    fn an_existing_config_that_cannot_be_used_stops_the_start() {
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let error = settle_auto_config(PathBuf::from("locked.toml"), true, Err(denied))
            .expect_err("must not fall back to defaults")
            .to_string();
        assert!(error.contains("did not start"), "{error}");
        assert!(error.contains("locked.toml"), "{error}");
    }

    #[test]
    fn a_config_that_cannot_be_created_falls_back_to_defaults() {
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let path = settle_auto_config(PathBuf::from("new.toml"), false, Err(denied)).unwrap();
        assert_eq!(path, None);
    }

    #[test]
    fn an_auto_config_is_created_once_and_then_left_as_it_is() {
        let dir = std::env::temp_dir().join(format!(
            "onetdns-auto-config-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(onetdns_core::random_array())
        ));
        let path = dir.join(CONFIG_FILE_NAME);

        assert_eq!(
            open_auto_config(path.clone()).unwrap().as_deref(),
            Some(path.as_path())
        );
        let created = std::fs::read(&path).unwrap();
        assert_eq!(
            open_auto_config(path.clone()).unwrap().as_deref(),
            Some(path.as_path())
        );
        let reopened = std::fs::read(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(created, reopened);
    }

    #[test]
    fn invalid_client_route_cannot_leak_to_default_upstream() {
        let mut cfg = Config::default();
        cfg.clients.push(onetdns_config::ClientConfig {
            name: "restricted".to_string(),
            ids: vec!["192.0.2.1/32".parse().unwrap()],
            upstreams: vec!["invalid-upstream".to_string()],
            ..Default::default()
        });
        assert!(build_client_upstream_routes(&cfg, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn invalid_user_role_cannot_become_admin() {
        let mut cfg = Config::default();
        cfg.users.push(onetdns_config::UserConfig {
            name: "ops".to_string(),
            password_hash: "hash".into(),
            role: "administrator".to_string(),
        });
        assert!(build_user_creds(&cfg).is_err());
    }

    #[test]
    fn invalid_tsig_key_cannot_disappear_silently() {
        let mut cfg = Config::default();
        cfg.tsig_keys.push(onetdns_config::TsigKeyConfig {
            name: "bad..key".to_string(),
            secret: "AAAAAAAAAAAAAAAAAAAAAA==".to_string().into(),
        });
        assert!(build_tsig_keys(&cfg).is_err());
    }

    #[test]
    fn control_backup_accepts_only_the_complete_current_format() {
        let current = r#"{"version":1,"block":["ads.example"],"allow":[],"services":["youtube"],"refused_domains":["internal.example"],"safe_search":true}"#;
        let parsed = parse_control_backup(current).unwrap();
        assert_eq!(parsed.0, ["ads.example"]);
        assert!(parsed.1.is_empty());
        assert_eq!(parsed.2, ["youtube"]);
        assert_eq!(parsed.3, ["internal.example"]);
        assert!(parsed.4);

        assert!(
            parse_control_backup(&current.replacen("\"version\":1", "\"version\":2", 1)).is_err()
        );
        assert!(parse_control_backup(&current.replacen(",\"allow\":[]", "", 1)).is_err());
        assert!(parse_control_backup(&current.replacen(
            ",\"refused_domains\":[\"internal.example\"]",
            "",
            1
        ))
        .is_err());
        assert!(parse_control_backup(&current.replacen(
            "\"block\":[\"ads.example\"]",
            "\"block\":[1]",
            1
        ))
        .is_err());
        assert!(parse_control_backup(&current.replacen("}", ",\"extra\":0}", 1)).is_err());
    }

    #[test]
    fn service_cleanup_signals_and_joins_tracked_threads() {
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let late_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cleanup = ServiceCleanup::new(shutdown.clone());
        let tracker = cleanup.tracker();
        let worker_shutdown = shutdown.clone();
        let worker_finished = finished.clone();
        let worker_late_finished = late_finished.clone();
        cleanup.track(std::thread::spawn(move || {
            while !worker_shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(50));
            worker_finished.store(true, std::sync::atomic::Ordering::SeqCst);
            track_service_thread(
                &tracker,
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(20));
                    worker_late_finished.store(true, std::sync::atomic::Ordering::SeqCst);
                }),
            );
        }));

        let started = std::time::Instant::now();
        drop(cleanup);
        assert!(finished.load(std::sync::atomic::Ordering::SeqCst));
        assert!(late_finished.load(std::sync::atomic::Ordering::SeqCst));
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    /// The listen certificate group only rereads the certificate slot; there, the value would be
    /// saved but upstream connections still verified under the old policy.
    fn revocation_keys_reinstall_the_upstream_hook() {
        for key in ["tls_revocation", "tls_revocation_softfail"] {
            assert!(config_keys::is_hot(key), "{key}");
            assert_eq!(
                config_keys::hot_group(key),
                Some(ApplyGroup::Revocation),
                "{key}"
            );
        }
    }

    #[test]
    fn config_wasm_fail_modes_parse_in_policy_crate() {
        for mode in ["open", "closed-block", "closed-refuse"] {
            let toml = format!(
                "upstreams = [\"1.1.1.1\"]\nwasm_plugins = [{{ path = \"a.wasm\", fail_mode = \"{mode}\" }}]\n"
            );
            onetdns_config::Config::from_toml_str(&toml)
                .unwrap_or_else(|e| panic!("config가 {mode} 거부: {e:?}"));
            onetdns_policy::FailureMode::parse(mode)
                .unwrap_or_else(|e| panic!("policy가 {mode} 거부: {e}"));
        }
    }

    #[test]
    fn failed_restart_restores_last_applied_config_once() {
        let path = std::env::temp_dir().join(format!(
            "onetdns-config-recovery-{}-{}.toml",
            std::process::id(),
            unix_now()
        ));
        std::fs::write(&path, "listen = [\"127.0.0.1:1\"]\n").unwrap();
        let shared = ServeShared::default();
        *shared.applied_config_text.lock_recover() = Some("listen = [\"127.0.0.1:0\"]\n".into());

        assert!(restore_last_applied_config(Some(&path), &shared).unwrap());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "listen = [\"127.0.0.1:0\"]\n"
        );
        assert!(!restore_last_applied_config(Some(&path), &shared).unwrap());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    /// Otherwise the next attempt fails too.
    fn partial_listener_failure_releases_previously_bound_port() {
        let first_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let first_addr = first_probe.local_addr().unwrap();
        drop(first_probe);

        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_addr = occupied.local_addr().unwrap();

        let mut cfg = Config::default();
        cfg.listen = vec![first_addr, occupied_addr];
        cfg.do_udp = false;
        cfg.do_tcp = true;
        cfg.workers = 1;

        let result = serve(cfg, None, None, Default::default(), None, None);
        assert!(result.is_err(), "second occupied listener must fail");
        let rebound = std::net::TcpListener::bind(first_addr)
            .expect("first listener must be released after partial startup failure");
        drop(rebound);
        drop(occupied);
    }

    #[test]
    /// A handoff retires the control group before the successor serves the management socket; by
    /// then this process must no longer accept on it.
    fn the_management_api_stops_accepting_before_its_group_retires() {
        let control = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut cfg = Config::default();
        cfg.control_listen = Some(control);
        cfg.listen = vec![tcp_udp_test_listeners().2];
        cfg.workers = 1;
        let shared = ServeShared::default();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let generation = {
            let (shared, stop, ready) = (shared.clone(), stop.clone(), ready.clone());
            std::thread::spawn(move || {
                serve(
                    cfg,
                    None,
                    None,
                    shared,
                    Some(stop),
                    Some(Box::new(move || {
                        ready.store(true, std::sync::atomic::Ordering::SeqCst)
                    })),
                )
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !ready.load(std::sync::atomic::Ordering::SeqCst) {
            if generation.is_finished() {
                panic!(
                    "the generation ended: {:?}",
                    generation.join().unwrap().err()
                );
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the generation did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        // From here on only the listener's own handle keeps the socket open.
        drop(shared.control_listener.lock_recover().take());
        shared.control_jobs.retire_all();
        assert!(
            std::net::TcpStream::connect_timeout(&control, Duration::from_secs(3)).is_err(),
            "the management API still listened after its group retired"
        );

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        generation.join().unwrap().unwrap();
    }

    #[test]
    /// Both management listeners serve one generation; the HTTPS one with the encrypted DNS
    /// certificate, at the public origin only.
    fn the_management_api_answers_over_http_and_https_together() {
        use std::io::{Read as _, Write as _};

        let free = || {
            TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
        };
        let (control, https) = (free(), free());
        let mut cfg = Config::default();
        cfg.control_listen = Some(control);
        cfg.control_listen_https = Some(https);
        cfg.control_public_origins =
            vec![onetdns_core::HttpsOrigin::parse("https://admin.example.com").unwrap()];
        cfg.tls_self_signed_host = Some("admin.example.com".to_string());
        cfg.listen = vec![tcp_udp_test_listeners().2];
        cfg.workers = 1;
        let shared = ServeShared::default();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let generation = {
            let (shared, stop, ready) = (shared.clone(), stop.clone(), ready.clone());
            std::thread::spawn(move || {
                serve(
                    cfg,
                    None,
                    None,
                    shared,
                    Some(stop),
                    Some(Box::new(move || {
                        ready.store(true, std::sync::atomic::Ordering::SeqCst)
                    })),
                )
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !ready.load(std::sync::atomic::Ordering::SeqCst) {
            if generation.is_finished() {
                panic!(
                    "the generation ended: {:?}",
                    generation.join().unwrap().err()
                );
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the generation did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        let mut plain = std::net::TcpStream::connect(control).unwrap();
        plain
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(plain, "GET /v1/auth HTTP/1.1\r\nHost: {control}\r\n\r\n").unwrap();
        let mut response = String::new();
        plain.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

        let mut tcp = std::net::TcpStream::connect(https).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let client = onetdns_tls::ClientConfig {
            server_name: "admin.example.com".to_string(),
            verify_name: true,
            roots: None,
            insecure_verifier: Some(
                onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
            ),
            alpn: vec![b"http/1.1".to_vec()],
            ..Default::default()
        };
        let conn = onetdns_tls::client_handshake(&mut tcp, &client).expect("TLS 핸드셰이크");
        let mut tls = onetdns_tls::TlsStream::new(conn, tcp);
        tls.write_all(b"GET /v1/auth HTTP/1.1\r\nHost: admin.example.com\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        tls.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        generation.join().unwrap().unwrap();
        shared.control_jobs.retire_all();
    }

    #[test]
    /// RFC 9539 resolvers ask authoritative servers on DoT and DoQ without checking the
    /// certificate; zones served here must answer there as they do over Do53.
    fn local_zones_answer_opportunistic_dot_and_doq() {
        use onetdns_forward::{AuthorityTransport, Encryption};
        use onetdns_proto::{Message, Name, RData, RecordType};

        let dir = std::env::temp_dir().join(format!(
            "onetdns-adot-zone-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let zone_file = dir.join("adot.test.zone");
        std::fs::write(
            &zone_file,
            "@ 300 IN SOA ns admin 1 7200 3600 1209600 3600\n\
             @ 300 IN NS ns\n\
             ns 300 IN A 192.0.2.53\n\
             www 300 IN A 192.0.2.10\n",
        )
        .unwrap();

        let dot = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let doq = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut cfg = Config::default();
        cfg.listen = vec![tcp_udp_test_listeners().2];
        cfg.listen_dot = vec![dot];
        cfg.listen_doq = vec![doq];
        cfg.tls_self_signed_host = Some("localhost".to_string());
        cfg.upstream_urls = vec!["udp://192.0.2.1:53".to_string()];
        cfg.release_check = false;
        cfg.zones = vec![onetdns_config::ZoneConfig {
            origin: "adot.test".to_string(),
            file: Some(zone_file),
            ..Default::default()
        }];
        cfg.workers = 1;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let generation = {
            let (stop, ready) = (stop.clone(), ready.clone());
            std::thread::spawn(move || {
                serve(
                    cfg,
                    None,
                    None,
                    ServeShared::default(),
                    Some(stop),
                    Some(Box::new(move || {
                        ready.store(true, std::sync::atomic::Ordering::SeqCst)
                    })),
                )
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !ready.load(std::sync::atomic::Ordering::SeqCst) {
            if generation.is_finished() {
                panic!(
                    "the generation ended: {:?}",
                    generation.join().unwrap().err()
                );
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the generation did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        let query = Message::query(
            0x5353,
            Name::from_str("www.adot.test").unwrap(),
            RecordType::A,
        );
        for (endpoint, encryption) in [(dot, Encryption::Dot), (doq, Encryption::Doq)] {
            let response = onetdns_forward::query_server_over(
                endpoint,
                &query,
                Duration::from_secs(5),
                AuthorityTransport::Encrypted(encryption),
                true,
            )
            .unwrap_or_else(|error| panic!("{encryption:?}: {error:?}"));
            assert!(response.header.authoritative, "{encryption:?}");
            assert_eq!(
                response.answers.first().map(|record| &record.rdata),
                Some(&RData::A("192.0.2.10".parse().unwrap())),
                "{encryption:?}"
            );
        }

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        generation.join().unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn occupied_control_listener_fails_before_readiness() {
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_addr = occupied.local_addr().unwrap();

        let mut cfg = Config::default();
        cfg.control_listen = Some(occupied_addr);
        cfg.listen = vec!["127.0.0.1:0".parse().unwrap()];
        cfg.workers = 1;

        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready_callback = ready.clone();
        let result = serve(
            cfg,
            None,
            None,
            Default::default(),
            None,
            Some(Box::new(move || {
                ready_callback.store(true, std::sync::atomic::Ordering::SeqCst);
            })),
        );
        assert!(result.is_err());
        assert!(!ready.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn occupied_enabled_tftp_listener_fails_before_readiness() {
        let occupied = UdpSocket::bind("127.0.0.1:0").unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        let root = std::env::temp_dir().join(format!(
            "onetdns-tftp-startup-{}-{}",
            std::process::id(),
            unix_now()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let mut cfg = Config::default();
        cfg.tftp_enable = true;
        cfg.tftp_root = Some(root.display().to_string());
        cfg.tftp_listen = occupied_addr;
        cfg.listen = vec!["127.0.0.1:0".parse().unwrap()];
        cfg.workers = 1;

        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready_callback = ready.clone();
        let result = serve(
            cfg,
            None,
            None,
            Default::default(),
            None,
            Some(Box::new(move || {
                ready_callback.store(true, std::sync::atomic::Ordering::SeqCst);
            })),
        );
        assert!(result.is_err());
        assert!(!ready.load(std::sync::atomic::Ordering::SeqCst));
        drop(occupied);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    /// The run loop restarts a failed generation with the last config, so one process runs several
    /// generations. A missing user is used, so no real privileges change.
    fn every_generation_fails_when_privileges_cannot_be_dropped() {
        for generation in 1..=2 {
            let mut cfg = Config::default();
            cfg.listen = vec![UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()];
            cfg.do_tcp = false;
            cfg.workers = 1;
            cfg.run_as_user = Some("onetdns-missing-test-user".into());

            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let ready_stop = stop.clone();
            let result = serve(
                cfg,
                None,
                None,
                Default::default(),
                Some(stop),
                Some(Box::new(move || {
                    ready_stop.store(true, std::sync::atomic::Ordering::SeqCst);
                })),
            );
            let error = match result {
                Ok(_) => panic!("{generation}번째 세대가 권한을 내려놓지 않은 채 준비를 마쳤다"),
                Err(error) => error.to_string(),
            };
            assert!(
                error.contains("privileges could not be dropped"),
                "{generation}번째 세대가 권한과 무관한 이유로 실패했다: {error}"
            );
        }
    }

    fn control_request(addr: SocketAddr, method: &str, path: &str, body: &str) -> String {
        use std::io::{Read, Write};
        let content_type = if matches!(path, "/v1/config/apply" | "/v1/config/diff") {
            "application/toml"
        } else {
            "application/json"
        };
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n\
             Authorization: Bearer hot-apply-test-token-0123456789\r\n\
             Content-Type: {content_type}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    /// The config file reverts; blocking rules swapped early would answer with rules not in the
    /// file and silently vanish at the next restart. Preflight does not read zone file contents, so
    /// this config is refused only on the swap path.
    fn failed_hot_apply_leaves_the_running_configuration_alone() {
        let dns = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let control = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let root = std::env::temp_dir().join(format!(
            "onetdns-hot-apply-{}-{}",
            std::process::id(),
            unix_now()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("OnetDNS.toml");
        let text = format!(
            "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://192.0.2.1:53\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = Config::from_toml_str(&text).unwrap();

        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server = {
            let ready = ready.clone();
            let stop = stop.clone();
            let path = path.clone();
            std::thread::spawn(move || {
                serve(
                    cfg,
                    Some(onetdns_core::SecretString::from(text)),
                    Some(path),
                    Default::default(),
                    Some(stop),
                    Some(Box::new(move || {
                        ready.store(true, std::sync::atomic::Ordering::SeqCst);
                    })),
                )
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !ready.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "server did not start");
            assert!(!server.is_finished(), "server stopped before it was ready");
            std::thread::sleep(Duration::from_millis(20));
        }
        let before = std::fs::read_to_string(&path).unwrap();

        let zone = root.join("broken.zone");
        std::fs::write(&zone, "this is not a zone file\n").unwrap();
        let snippet = format!(
            "block_rules = [\"||blocked.test^\"]\n\
             [[zones]]\norigin = \"broken.test\"\nfile = \"{}\"\n",
            zone.display().to_string().replace('\\', "/")
        );
        let applied = control_request(control, "POST", "/v1/config/apply", &snippet);
        assert!(!applied.starts_with("HTTP/1.1 200"), "{applied}");
        assert!(
            applied.contains("Could not parse DNS zone file"),
            "{applied}"
        );

        let explained = control_request(
            control,
            "POST",
            "/v1/explain",
            "{\"qname\":\"blocked.test\"}",
        );
        assert!(explained.starts_with("HTTP/1.1 200"), "{explained}");
        assert!(!explained.contains("\"filter\":\"block"), "{explained}");
        let effective = control_request(control, "GET", "/v1/config/effective", "");
        assert!(!effective.contains("blocked.test"), "{effective}");
        assert!(!effective.contains("broken.test"), "{effective}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        server.join().unwrap().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    /// Opening an extra listen address succeeds, then moving the control address to a busy port
    /// fails. A leftover new address would answer for a config not in the file; the original
    /// address must keep answering with the old blocking rules.
    fn failed_hot_apply_effect_undoes_the_effects_that_already_ran() {
        let dns = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let added = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let control = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        let root = std::env::temp_dir().join(format!(
            "onetdns-hot-apply-effects-{}-{}",
            std::process::id(),
            unix_now()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("OnetDNS.toml");
        let text = format!(
            "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://192.0.2.1:53\"]\n\
             block_rules = [\"||old.test^\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = Config::from_toml_str(&text).unwrap();

        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server = {
            let ready = ready.clone();
            let stop = stop.clone();
            let path = path.clone();
            std::thread::spawn(move || {
                serve(
                    cfg,
                    Some(onetdns_core::SecretString::from(text)),
                    Some(path),
                    Default::default(),
                    Some(stop),
                    Some(Box::new(move || {
                        ready.store(true, std::sync::atomic::Ordering::SeqCst);
                    })),
                )
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !ready.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "server did not start");
            assert!(!server.is_finished(), "server stopped before it was ready");
            std::thread::sleep(Duration::from_millis(20));
        }
        let before = std::fs::read_to_string(&path).unwrap();

        let snippet = format!(
            "listen = [\"{dns}\", \"{added}\"]\n\
             block_rules = [\"||old.test^\", \"||new.test^\"]\n\
             control_listen = \"{occupied_addr}\"\n"
        );
        let applied = control_request(control, "POST", "/v1/config/apply", &snippet);
        assert!(!applied.starts_with("HTTP/1.1 200"), "{applied}");
        assert!(
            applied.contains("Could not open the dashboard listening address"),
            "{applied}"
        );
        assert!(!applied.contains("also failed"), "{applied}");

        // If the rollback closed the socket, the address can be bound again.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match UdpSocket::bind(added) {
                Ok(_) => break,
                Err(error) => assert!(
                    std::time::Instant::now() < deadline,
                    "the listener opened by the failed apply is still bound: {error}"
                ),
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut query = vec![0x4f, 0x4e, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["old", "test"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        client.send_to(&query, dns).unwrap();
        let mut reply = [0u8; 512];
        let (len, _) = client.recv_from(&mut reply).unwrap();
        assert!(len >= 12 && reply[..2] == [0x4f, 0x4e] && reply[2] & 0x80 != 0);

        let explained = control_request(control, "POST", "/v1/explain", "{\"qname\":\"old.test\"}");
        assert!(explained.contains("\"filter\":\"block"), "{explained}");
        let resolved = control_request(control, "POST", "/v1/resolve", "{\"qname\":\"old.test\"}");
        assert!(resolved.contains("\"rcode\":\"NXDOMAIN\""), "{resolved}");
        let explained = control_request(control, "POST", "/v1/explain", "{\"qname\":\"new.test\"}");
        assert!(explained.starts_with("HTTP/1.1 200"), "{explained}");
        assert!(!explained.contains("\"filter\":\"block"), "{explained}");
        let effective = control_request(control, "GET", "/v1/config/effective", "");
        assert!(!effective.contains("new.test"), "{effective}");
        assert!(!effective.contains(&added.to_string()), "{effective}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        server.join().unwrap().unwrap();
        drop(occupied);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    /// `ecs_mode` and `ecs_custom_ip` rebuild the chain but also decide whether the client's ECS
    /// option is echoed; a feature set left on the old config would skip the echo RFC 7871 requires
    /// after ECS is turned on.
    fn hot_applied_chain_keys_reach_the_response_features() {
        let dns = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let control = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let root = std::env::temp_dir().join(format!(
            "onetdns-hot-apply-features-{}-{}",
            std::process::id(),
            unix_now()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("OnetDNS.toml");
        let text = format!(
            "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://192.0.2.1:53\"]\n\
             block_rules = [\"||blocked.test^\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = Config::from_toml_str(&text).unwrap();

        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server = {
            let ready = ready.clone();
            let stop = stop.clone();
            let path = path.clone();
            std::thread::spawn(move || {
                serve(
                    cfg,
                    Some(onetdns_core::SecretString::from(text)),
                    Some(path),
                    Default::default(),
                    Some(stop),
                    Some(Box::new(move || {
                        ready.store(true, std::sync::atomic::Ordering::SeqCst);
                    })),
                )
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !ready.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "server did not start");
            assert!(!server.is_finished(), "server stopped before it was ready");
            std::thread::sleep(Duration::from_millis(20));
        }

        // Family 1 (IPv4), source prefix 24, scope prefix 0, address 192.0.2.
        let subnet = vec![0, 1, 24, 0, 192, 0, 2];
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let echoed = |id: u16| {
            let mut query = onetdns_proto::Message::query(
                id,
                onetdns_proto::Name::from_str("blocked.test").unwrap(),
                onetdns_proto::RecordType::A,
            );
            let mut edns = onetdns_proto::Edns::default();
            edns.set_client_subnet(subnet.clone());
            query.additionals.push(edns.try_to_record().unwrap());
            client.send_to(&query.try_encode().unwrap(), dns).unwrap();
            let mut reply = [0u8; 512];
            let (len, _) = client.recv_from(&mut reply).unwrap();
            let response = onetdns_proto::Message::parse(&reply[..len]).unwrap();
            assert_eq!(response.header.id, id);
            response
                .opt()
                .and_then(onetdns_proto::Edns::from_record)
                .and_then(|edns| edns.client_subnet().map(<[u8]>::to_vec))
        };
        assert_eq!(
            echoed(1),
            None,
            "ECS 를 쓰지 않는 동안에는 되돌려 줄 옵션이 없습니다"
        );

        let applied = control_request(
            control,
            "POST",
            "/v1/config/apply",
            "ecs_mode = \"send\"\necs_custom_ip = \"203.0.113.1\"\n",
        );
        assert!(applied.contains("\"mode\":\"hot_reload\""), "{applied}");
        assert_eq!(
            echoed(2),
            Some(subnet.clone()),
            "ECS 를 켠 뒤에는 클라이언트가 보낸 옵션을 SCOPE 0 으로 되돌려 줘야 합니다"
        );

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        server.join().unwrap().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    /// Route chains are built only at generation start, so chain settings restart the service. The
    /// dashboard asks `/v1/config/diff` in the raw editor, `/v1/config/set/diff` in the settings
    /// view and `/v1/config/status` when applying the saved file, and labels follow the schema and
    /// status classification. Any of them answering hot applies without asking, so all must match
    /// what applying does.
    fn client_routes_make_chain_changes_announce_a_restart() {
        let dns = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let control = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let root = std::env::temp_dir().join(format!(
            "onetdns-route-restart-{}-{}",
            std::process::id(),
            unix_now()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("OnetDNS.toml");
        let text = format!(
            "listen = [\"{dns}\"]\n\
             do_tcp = false\n\
             workers = 1\n\
             backend = \"forward\"\n\
             upstream_urls = [\"udp://192.0.2.1:53\"]\n\
             control_listen = \"{control}\"\n\
             control_token = \"hot-apply-test-token-0123456789\"\n\
             [[clients]]\nname = \"office\"\nids = [\"192.0.2.0/24\"]\n\
             upstreams = [\"192.0.2.9\"]\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = Config::from_toml_str(&text).unwrap();

        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server = {
            let ready = ready.clone();
            let stop = stop.clone();
            let path = path.clone();
            std::thread::spawn(move || {
                serve(
                    cfg,
                    Some(onetdns_core::SecretString::from(text)),
                    Some(path),
                    Default::default(),
                    Some(stop),
                    Some(Box::new(move || {
                        ready.store(true, std::sync::atomic::Ordering::SeqCst);
                    })),
                )
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !ready.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "server did not start");
            assert!(!server.is_finished(), "server stopped before it was ready");
            std::thread::sleep(Duration::from_millis(20));
        }

        let keys = |response: &str, name: &str| -> Vec<String> {
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            let (_, body) = response.split_once("\r\n\r\n").unwrap();
            onetdns_core::json::parse(body)
                .unwrap()
                .get(name)
                .and_then(|value| value.as_array())
                .unwrap_or_else(|| panic!("{name} is missing: {body}"))
                .iter()
                .map(|key| key.as_str().unwrap().to_string())
                .collect()
        };
        let schema = control_request(control, "GET", "/v1/config/schema", "");
        let hot = keys(&schema, "hot_reload_keys");
        let conditional = keys(&schema, "conditional_hot_reload_keys");
        assert!(!hot.contains(&"min_ttl".to_string()), "{hot:?}");
        assert!(
            conditional.contains(&"min_ttl".to_string()),
            "{conditional:?}"
        );
        assert!(hot.contains(&"block_rules".to_string()), "{hot:?}");

        let preview = control_request(control, "POST", "/v1/config/diff", "min_ttl = 120\n");
        assert_eq!(keys(&preview, "service_restart"), ["min_ttl"]);
        assert!(preview.contains("\"restart_required\":true"), "{preview}");
        let preview = control_request(
            control,
            "POST",
            "/v1/config/diff",
            "block_rules = [\"||blocked.test^\"]\n",
        );
        assert_eq!(keys(&preview, "hot_reload"), ["block_rules"]);
        assert!(preview.contains("\"restart_required\":false"), "{preview}");

        let preview = control_request(control, "POST", "/v1/config/set/diff", "{\"min_ttl\":120}");
        assert_eq!(keys(&preview, "service_restart"), ["min_ttl"]);
        assert!(preview.contains("\"restart_required\":true"), "{preview}");
        let preview = control_request(
            control,
            "POST",
            "/v1/config/set/diff",
            "{\"block_rules\":[\"||blocked.test^\"]}",
        );
        assert_eq!(keys(&preview, "hot_reload"), ["block_rules"]);
        assert!(preview.contains("\"restart_required\":false"), "{preview}");
        let preview = control_request(control, "POST", "/v1/config/set/diff", "{\"min_ttl\":null}");
        assert!(preview.contains("\"restart_required\":false"), "{preview}");
        let rejected = control_request(control, "POST", "/v1/config/set/diff", "{\"no_such\":1}");
        assert!(rejected.starts_with("HTTP/1.1 400"), "{rejected}");

        let saved = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("min_ttl = 120\n{saved}")).unwrap();
        let status = control_request(control, "GET", "/v1/config/status", "");
        assert_eq!(keys(&status, "changed_keys"), ["min_ttl"]);
        assert_eq!(keys(&status, "service_restart"), ["min_ttl"]);
        assert!(status.contains("\"restart_required\":true"), "{status}");
        assert_eq!(keys(&status, "conditional_hot_reload_keys"), conditional);
        let preview = control_request(control, "POST", "/v1/config/set/diff", "{\"min_ttl\":120}");
        assert!(keys(&preview, "effective_changed").is_empty(), "{preview}");
        assert!(preview.contains("\"restart_required\":false"), "{preview}");
        let applied = control_request(control, "POST", "/v1/config/set", "{\"min_ttl\":120}");
        assert!(applied.contains("\"mode\":\"no_change\""), "{applied}");
        let preview = control_request(
            control,
            "POST",
            "/v1/config/set/diff",
            "{\"block_rules\":[\"||blocked.test^\"]}",
        );
        assert_eq!(keys(&preview, "hot_reload"), ["block_rules"]);
        assert_eq!(keys(&preview, "service_restart"), ["min_ttl"]);
        assert!(preview.contains("\"restart_required\":true"), "{preview}");
        std::fs::write(&path, saved).unwrap();

        let applied = control_request(control, "POST", "/v1/config/apply", "min_ttl = 120\n");
        assert!(
            applied.contains("\"mode\":\"service_restart\""),
            "{applied}"
        );

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        server.join().unwrap().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cluster_local_keys_cover_identity_secrets_and_paths_only() {
        for key in [
            "listen",
            "listen_doh",
            "control_token",
            "control_admin_tokens",
            "users",
            "tsig_keys",
            "cluster_raft_secret",
            "cachedb_redis_secret",
            "cachedb_redis_password",
            "upstream_proxy",
            "upstream_proxy_password",
            "cluster_node_id",
            "tls_cert",
            "acme_domains",
            "dhcp_enable",
            "dhcp6_range_start",
            "ra_prefix",
            "tftp_root",
            "zones",
            "zones_postgres",
            "blocklists",
            "querylog_file",
            "nsid",
        ] {
            assert!(config_keys::node_local(key), "{key}");
        }
        for key in [
            "mode",
            "block_rules",
            "blocklist_urls",
            "clients",
            "local_zones",
            "rewrites",
            "upstreams",
            "safe_browsing",
            "block_response",
            "acl_allow",
        ] {
            assert!(!config_keys::node_local(key), "{key}");
        }
    }

    #[test]
    /// Left out of the group, changing such a key at runtime would keep resolving list and
    /// revocation names through the old servers.
    fn blocklist_resolver_inputs_rebuild_the_resolver_when_changed() {
        for key in [
            "backend",
            "upstreams",
            "upstream_urls",
            "upstream_strategy",
            "upstream_concurrency",
            "query_timeout_secs",
            "bootstrap",
            "split_default",
            "split_recurse",
            "split_forward",
            "root_hints",
            "max_ttl",
        ] {
            assert!(
                matches!(
                    config_keys::hot_group(key),
                    Some(ApplyGroup::Chain | ApplyGroup::Forward)
                ),
                "{key}"
            );
        }
    }

    #[test]
    fn bounded_text_reader_rejects_oversized_and_invalid_utf8_files() {
        let path = std::env::temp_dir().join(format!(
            "onetdns-bounded-text-{}-{}",
            std::process::id(),
            unix_now()
        ));
        std::fs::write(&path, b"12345").unwrap();
        assert!(read_text_limited(&path, 4).is_err());
        assert_eq!(read_text_limited(&path, 5).unwrap(), "12345");
        std::fs::write(&path, [0xff]).unwrap();
        assert!(read_text_limited(&path, 5).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn job_registry_lifecycle() {
        let reg = JobRegistry::new(4);
        let id = reg.create("refresh-lists").unwrap();

        assert!(reg.get_json(id).unwrap().contains("\"status\":\"running\""));

        reg.finish(id, true, "block=10".to_string());
        let j = reg.get_json(id).unwrap();
        assert!(j.contains("\"status\":\"done\""));
        assert!(j.contains("block=10"));

        assert!(reg.list_json().contains(&format!("\"id\":{id}")));
        assert!(reg.get_json(9999).is_none());

        for _ in 0..10 {
            let x = reg.create("x").unwrap();
            reg.finish(x, true, String::new());
        }
        assert!(reg.list_json().matches("\"id\":").count() <= 4);

        let full = JobRegistry::new(2);
        assert!(full.create("a").is_some());
        assert!(full.create("b").is_some());
        assert!(full.create("c").is_none());
    }

    #[test]
    fn a_successor_keeps_the_jobs_and_fails_the_running_ones() {
        let running = JobRegistry::new(4);
        let done = running.create("refresh-lists").unwrap();
        running.finish(done, true, "block=10".to_string());
        let unfinished = running.create("update-check").unwrap();

        let successor = JobRegistry::new(4);
        successor.adopt(&running.export()).unwrap();
        let kept = successor.get_json(done).unwrap();
        assert!(kept.contains("\"status\":\"done\"") && kept.contains("block=10"));
        let stopped = successor.get_json(unfinished).unwrap();
        assert!(stopped.contains("\"status\":\"failed\"") && stopped.contains(JOB_INTERRUPTED));
        assert!(successor.create("x").unwrap() > unfinished);
    }

    #[test]
    fn handed_over_jobs_off_the_format_are_rejected_whole() {
        let good = r#"{"version":1,"next":3,"jobs":[{"id":2,"kind":"x","status":"done","created":1,"finished":2,"result":""}]}"#;
        assert_eq!(decode_jobs(good).unwrap().1.len(), 1);
        for broken in [
            good.replace(r#""version":1"#, r#""version":2"#),
            good.replace(r#""next":3"#, r#""next":2"#),
            good.replace(r#""done""#, r#""paused""#),
            good.replace(r#""kind":"x""#, r#""kind":"x","extra":0"#),
            good.replace(r#""finished":2"#, r#""finished":"2""#),
            good.replace(r#""id":2"#, r#""id":-2"#),
        ] {
            assert!(decode_jobs(&broken).is_err(), "{broken}");
        }
    }

    /// A TCP/UDP socket pair on one port. A port free for TCP may still fail for UDP: in use by
    /// someone else, or on Windows a permission error inside a Hyper-V reserved range; either way
    /// the next number is tried. Mismatched TCP sockets are held until success, or the OS would
    /// hand out the same number again. Ephemeral ports come in order and reserved ranges are
    /// contiguous, so the attempts must outnumber the longest range.
    pub(crate) fn tcp_udp_test_listeners() -> (
        std::net::TcpListener,
        std::net::UdpSocket,
        std::net::SocketAddr,
    ) {
        use std::io::ErrorKind;

        // Enough attempts to walk past a contiguous reserved range.
        const ATTEMPTS: usize = 512;

        let mut taken = Vec::new();
        for _ in 0..ATTEMPTS {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            match std::net::UdpSocket::bind(address) {
                Ok(udp) => return (listener, udp, address),
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::AddrInUse | ErrorKind::PermissionDenied
                    ) =>
                {
                    taken.push(listener)
                }
                Err(error) => panic!("TCP와 함께 쓸 UDP 소켓을 열지 못했습니다: {error}"),
            }
        }
        panic!("TCP와 UDP가 함께 빈 테스트용 포트를 찾지 못했습니다");
    }

    pub(crate) fn secondary_xfr_admission_test_server(
        origin: String,
        stall_after_query: bool,
        observed: std::sync::mpsc::Sender<(String, std::time::Instant)>,
        soa_gate: Option<std::sync::mpsc::Receiver<()>>,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        use onetdns_proto::Message;
        use std::io::{Read, Write};

        let (listener, udp, address) = tcp_udp_test_listeners();
        let zone = onetdns_authority::parse_zone(
            &format!(
                "$ORIGIN {origin}.\n@ IN SOA ns admin 2 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.2\n"
            ),
            &origin,
        )
        .unwrap();
        let server = std::thread::spawn(move || {
            let mut wire = [0u8; 4096];
            let (length, peer) = udp.recv_from(&mut wire).unwrap();
            let soa_request = Message::parse(&wire[..length]).unwrap();
            let mut soa_response = Message::default();
            soa_response.header.id = soa_request.header.id;
            soa_response.header.response = true;
            soa_response.header.authoritative = true;
            soa_response.questions = soa_request.questions;
            soa_response
                .answers
                .push(zone.axfr_records_iter().next().unwrap());
            if let Some(gate) = soa_gate {
                gate.recv_timeout(Duration::from_secs(3)).unwrap();
            }
            udp.send_to(&soa_response.try_encode().unwrap(), peer)
                .unwrap();

            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0u8; 2];
            stream.read_exact(&mut length).unwrap();
            let mut query_wire = vec![0; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut query_wire).unwrap();
            observed
                .send((origin.clone(), std::time::Instant::now()))
                .unwrap();
            if stall_after_query {
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut byte = [0u8; 1];
                let _ = stream.read(&mut byte);
                return;
            }

            let query = Message::parse(&query_wire).unwrap();
            let mut response = Message::default();
            response.header.id = query.header.id;
            response.header.response = true;
            response.header.authoritative = true;
            response.questions = query.questions;
            response.answers = zone.axfr_records();
            let response_wire = response.try_encode().unwrap();
            stream
                .write_all(&(response_wire.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&response_wire).unwrap();
        });
        (address, server)
    }

    #[test]
    fn eight_tcp_stalled_secondaries_do_not_consume_xfr_workers() {
        let zone = |origin: &str| {
            onetdns_authority::parse_zone(
                &format!(
                    "$ORIGIN {origin}.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
                ),
                origin,
            )
            .unwrap()
        };
        let secondary =
            |origin: &str, address: std::net::SocketAddr| onetdns_config::SecondaryZone {
                origin: origin.to_string(),
                file: None,
                primary: Some(address.ip()),
                primary_port: Some(address.port()),
                tsig_key: None,
            };
        let (observed_tx, observed_rx) = std::sync::mpsc::channel();
        let mut zones = onetdns_authority::ZoneStore::new();
        let mut config = Config::default();
        let mut servers = Vec::new();
        for index in 0..8 {
            let origin = format!("tcp-stall-{index}.secondary.test");
            let (address, server) = secondary_xfr_admission_test_server(
                origin.clone(),
                true,
                observed_tx.clone(),
                None,
            );
            zones.add(zone(&origin));
            config.secondary.push(secondary(&origin, address));
            servers.push(server);
        }
        let fast_origin = "tcp-fast.secondary.test";
        let (fast_address, fast_server) =
            secondary_xfr_admission_test_server(fast_origin.to_string(), false, observed_tx, None);
        zones.add(zone(fast_origin));
        config.secondary.push(secondary(fast_origin, fast_address));

        let store = Arc::new(onetdns_core::SnapshotCell::from_pointee(zones));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let kick = Arc::new(native::NotifyKick::default());
        let started = std::time::Instant::now();
        let coordinator = spawn_secondary_refresh_with_timeout(
            config,
            Vec::new(),
            store.clone(),
            Arc::default(),
            kick.clone(),
            NotifySender::disabled(),
            shutdown.clone(),
            Duration::from_millis(1_500),
        )
        .unwrap();

        let mut observed = Vec::new();
        for _ in 0..9 {
            observed.push(observed_rx.recv_timeout(Duration::from_secs(1)).unwrap());
        }
        assert!(
            observed
                .iter()
                .all(|(_, at)| at.duration_since(started) < Duration::from_millis(750)),
            "8개 TCP 무응답 원본 뒤의 정상 원본까지 즉시 admission되어야 합니다"
        );
        let fast_name = onetdns_proto::Name::from_str(fast_origin).unwrap();
        let deadline = started + Duration::from_millis(750);
        loop {
            if store
                .load()
                .zone_exact(&fast_name)
                .is_some_and(|zone| zone.soa().serial == 2)
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "TCP에서 멈춘 8개 원본이 정상 영역 전송을 막았습니다"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        kick.push(fast_origin.to_string());
        coordinator.join().unwrap();
        for server in servers {
            server.join().unwrap();
        }
        fast_server.join().unwrap();
    }

    #[test]
    fn hot_reload_key_classification() {
        assert!(config_keys::is_hot("block_rules"));
        assert!(config_keys::is_hot("clients"));
        assert!(config_keys::is_hot("acl_allow"));
        assert!(config_keys::is_hot("querylog"));
        assert!(config_keys::is_hot("listen"));
        assert!(config_keys::is_hot("upstream_urls"));
        for key in [
            "block_aaaa",
            "dns64_prefix",
            "policy",
            "views",
            "querylog_file",
            "stats_file",
        ] {
            assert!(config_keys::is_hot(key), "{key} must remain hot-reloadable");
        }
        let mut cold_keys: Vec<_> = onetdns_config::known_keys()
            .iter()
            .copied()
            .filter(|key| !config_keys::is_hot(key))
            .collect();
        cold_keys.sort_unstable();
        assert_eq!(cold_keys, ["run_as_group", "run_as_user"]);
        assert!(config_keys::is_hot("tls_cert"));
    }

    #[test]
    fn subscription_source_changes_stay_hot() {
        for key in [
            "blocklist_urls",
            "blocklist_titles",
            "disabled_blocklist_urls",
            "list_refresh_secs",
            "rpz_urls",
            "safe_browsing",
            "parental_control",
        ] {
            assert!(config_keys::is_hot(key), "{key}는 무중단이어야 합니다");
            assert_eq!(config_keys::hot_group(key), Some(ApplyGroup::Subscriptions));
        }
    }

    #[test]
    fn unrelated_hot_reload_groups_remain_independently_classified() {
        let mut groups = ["block_rules", "acl_allow"]
            .iter()
            .filter_map(|key| config_keys::hot_group(key))
            .collect::<Vec<_>>();
        groups.sort_unstable();
        groups.dedup();
        assert_eq!(groups, [ApplyGroup::Acl, ApplyGroup::Filter]);
    }

    #[test]
    fn config_diff_top_level_keys() {
        let cur = "cache_size = 1000\nmin_ttl = 5\n";
        let new = "cache_size = 2000\nmax_ttl = 60\n";
        let (added, removed, changed) = Config::diff_toml(cur, new).unwrap();
        assert_eq!(added, vec!["max_ttl".to_string()]);
        assert_eq!(removed, vec!["min_ttl".to_string()]);
        assert_eq!(changed, vec!["cache_size".to_string()]);

        assert!(Config::diff_toml(cur, "no_such_key = 1").is_err());
    }
}
