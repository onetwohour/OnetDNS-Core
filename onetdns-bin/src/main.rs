#[macro_use]
/// Adds context to errors.
mod error;
mod acme;
mod atomic_file;
/// The config file used without `--config`.
mod auto_config;
/// Response cache and coalescing of identical queries.
mod cache;
mod cli;
/// DNS stamps and Apple configuration profiles for clients.
mod client_setup;
/// Raft cluster and config writes through it.
mod cluster;
mod cms;
/// Commands that run once and exit.
mod commands;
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
/// The serving loop and one generation of the server.
mod generation;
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
/// Checks a config against this machine before use.
mod preflight;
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
/// The shutdown signal.
mod shutdown;
mod supervisor;
#[cfg(test)]
mod testing;
/// TFTP server for PXE boot.
mod tftp;
/// Stopping and joining the threads of a generation.
mod threads;
/// Reading, checking and swapping TLS certificates.
mod tls_material;
/// Per-transport metrics.
mod transport_observe;
/// TSIG keys from the config.
mod tsig;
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

use std::net::{Ipv4Addr, SocketAddr};

use auto_config::existing_auto_config;
use cli::{parse_args, Command};
use commands::{check_config, gen_passwd, list_services, query, run_service};
use ctl::{ctl_add, ctl_reload, ctl_stats, ctl_top};
use error::BoxResult;
use generation::serve_directly;
use tls_material::gen_cert;

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[global_allocator]
/// Per-thread caching allocator. The default allocator of static builds contends as threads grow,
/// and query handling makes many short allocations per thread, so contention becomes latency.
static GLOBAL_ALLOC: onetdns_core::talloc::ThreadCachedSystem =
    onetdns_core::talloc::ThreadCachedSystem;

/// Program name shown to people and peers, and the executable name. Crate names cannot use it:
/// mixed case trips `non_snake_case` under `-D warnings`.
pub(crate) const PRODUCT_NAME: &str = "OnetDNS";

/// Looked up when started without arguments.
pub(crate) const CONFIG_FILE_NAME: &str = "OnetDNS.toml";

/// Where the dashboard opens when the config sets no `control_listen`.
pub(crate) const DEFAULT_CONTROL_LISTEN: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8553));

pub(crate) const LOCAL_CA_MAX_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const LOCAL_KEY_MAX_BYTES: u64 = 1024 * 1024;
pub(crate) const LOCAL_STATE_MAX_BYTES: u64 = 16 * 1024 * 1024;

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
        action: cli::ServiceAction::Run { config },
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
        Command::Query {
            name,
            qtype,
            config,
        } => query(name, qtype, config.or_else(existing_auto_config)),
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
        Command::Services => list_services(),
        Command::Passwd { name } => gen_passwd(name),
    }
}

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

fn init_tracing() {
    onetdns_core::log::init();
    onetdns_core::isolation::install_request_panic_hook();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use onetdns_config::Config;

    use crate::notify::NotifySender;
    use crate::secondary::spawn_secondary_refresh_with_timeout;
    use crate::testing::secondary_xfr_admission_test_server;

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
}
