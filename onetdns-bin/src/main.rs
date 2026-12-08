#[macro_use]
/// Adds context to errors.
mod error;
mod atomic_file;
/// Response cache and coalescing of identical queries.
mod cache;
mod cli;
/// Raft cluster and config writes through it.
mod cluster;
/// The config file: edits, the per-key table, checks, and applying changes.
mod config;
/// Connects control API callbacks to the running server.
mod control_api;
/// DHCP, RA and PXE services, and lease sync.
mod edge;
/// Blocklist collection and filter engine setup.
mod filters;
#[cfg(test)]
/// Parser sweep helpers for tests.
mod fuzzutil;
/// The serving loop and one generation of the server.
mod generation;
mod http;
/// The query handler every transport feeds.
mod native;
/// Operating system services, signals, privileges, and network settings.
mod os;
/// The resolver chain: its layers and the forward and recursive backends.
mod resolver;
mod supervisor;
#[cfg(test)]
mod testing;
/// Stopping and joining the threads of a generation.
mod threads;
/// Reading, checking and swapping TLS certificates.
mod tls_material;
/// DNS transports: their listeners, connection admission, and how clients find them.
mod transport;
/// Full-screen console for `run` in a terminal.
mod tui;
/// Release checks, binary swap, trial run and rollback.
mod update;
/// Authoritative zone store, source watching and zone editing.
mod zones;

use std::net::{Ipv4Addr, SocketAddr};

use cli::commands::{check_config, gen_passwd, list_services, query, run_service};
use cli::ctl::{ctl_add, ctl_reload, ctl_stats, ctl_top};
use cli::{parse_args, Command};
use config::auto::existing_auto_config;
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
        return os::service::run_dispatcher(config.clone());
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
    #[cfg(unix)]
    #[test]
    fn run_raises_the_open_file_limit_to_the_hard_limit() {
        super::raise_descriptor_limit();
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
}
