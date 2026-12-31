#[macro_use]
mod error;
mod atomic_file;
mod cache;
mod cli;
mod cluster;
mod config;
mod control_api;
mod edge;
mod filters;
mod generation;
mod native;
mod os;
mod resolver;
mod supervisor;
#[cfg(test)]
#[path = "../tests/unit/testing/mod.rs"]
mod testing;
mod threads;
mod tls_material;
mod transport;
mod tui;
mod update;
mod zones;

use std::net::{Ipv4Addr, SocketAddr};

use cli::commands::{check_config, gen_passwd, list_services, print_licenses, query, run_service};
use cli::ctl::{ctl_add, ctl_reload, ctl_stats, ctl_top};
use cli::{parse_args, Command};
use config::auto::existing_auto_config;
use error::BoxResult;
use generation::serve_directly;
use tls_material::gen_cert;

#[cfg(all(target_os = "linux", target_env = "musl", not(test)))]
#[global_allocator]
/// The allocator of static builds contends as threads grow.
static GLOBAL_ALLOC: onetdns_core::talloc::ThreadCachedSystem =
    onetdns_core::talloc::ThreadCachedSystem;

/// Crate names cannot use it: mixed case trips `non_snake_case`.
pub(crate) const PRODUCT_NAME: &str = "OnetDNS";

pub(crate) const CONFIG_FILE_NAME: &str = "OnetDNS.toml";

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
    // The server keeps ignoring SIGPIPE: a write to a closed connection must not end it.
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
        Command::Licenses => print_licenses(),
        Command::Passwd { name } => gen_passwd(name),
    }
}

/// Service managers often leave the soft limit at 1024.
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
#[path = "../tests/unit/root.rs"]
mod tests;
