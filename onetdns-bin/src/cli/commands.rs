use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use onetdns_config::{BackendKind, BlockResponseKind, Config, CookieMode, EcsMode, Mode};
use onetdns_core::error::{BoxResult, Context};
use onetdns_core::{anyhow, bail};
use onetdns_lists::service_catalog;
use onetdns_resolver::upstream::{self, forward_strategy};
use onetdns_server::config::parse_qtype;
use onetdns_zones::check_zone_files;

use super::ServiceAction;
use crate::apply::preflight::runtime_preflight;
use crate::cli::UpdateAction;
use crate::generation::unlisted_client_policy;
use crate::update::release::Finding;
use crate::update::task::{begin, describe, find, install_release, rollback, Task};
use crate::CONFIG_FILE_NAME;

/// Reads one line: reading stdin to EOF looks like a hang when typed by hand.
pub(crate) fn gen_passwd(name: Option<String>) -> BoxResult<()> {
    let login = name.unwrap_or_else(|| "admin".to_string());
    if login.trim().is_empty() || login.len() > 64 {
        return Err(anyhow!("The login name must be 1 to 64 characters"));
    }

    eprintln!("Type the password for dashboard account '{login}' and press Enter.");
    eprintln!(
        "(The characters you type are shown on screen. Use at least {} characters.)",
        onetdns_control::MIN_PASSWORD_CHARS
    );

    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .with_context(|| "Could not read the password")?;
    let pw = line.trim_end_matches(['\n', '\r']);
    let hash = onetdns_control::hash_password(pw).map_err(|error| anyhow!("{error}"))?;

    eprintln!();
    eprintln!(
        "Paste the lines below at the end of the configuration file ({CONFIG_FILE_NAME}) and restart the server."
    );
    eprintln!("If you can open the dashboard, you can create the account on its first screen without this command.");
    eprintln!();
    print!("{}", user_snippet(&login, &hash));
    Ok(())
}

fn user_snippet(login: &str, hash: &str) -> String {
    let name = crate::config::edit::toml_quote(login);
    format!("[[users]]\nname = {name}\npassword_hash = \"{hash}\"\nrole = \"admin\"\n")
}

pub(crate) fn check_config(config: Option<PathBuf>) -> BoxResult<()> {
    let cfg = Config::load_or_default(config.as_deref())?;
    service_catalog::load_cache(
        onetdns_lists::runtime::blocklist_cache_dir(config.as_deref()).as_deref(),
    );
    runtime_preflight(&cfg)
        .and_then(|()| check_zone_files(&cfg))
        .map_err(|error| anyhow!(error))?;

    let mode_label = match cfg.mode {
        Mode::Personal => "personal (private network)",
        Mode::Public => "public service",
    };
    let backend_label = match cfg.backend {
        BackendKind::Forward => "forward to upstream DNS servers",
        BackendKind::Recurse => "resolve recursively",
        BackendKind::Split => "split by domain",
    };
    match &config {
        Some(path) => {
            println!("The configuration file is valid.");
            println!("  File: {}", path.display());
        }
        None => println!("No configuration file was found; the built-in defaults are valid."),
    }
    println!("  Mode: {mode_label}");
    println!("  Query resolution: {backend_label}");
    print_listeners(&cfg);
    print_limits(&cfg);
    let features = additional_features(&cfg);
    if !features.is_empty() {
        println!("  Additional features: {}", features.join(", "));
    }
    for warning in cfg.open_resolver_warnings().iter().chain(&cfg.advisories()) {
        println!("  Warning: {warning}");
    }
    Ok(())
}

fn print_listeners(cfg: &Config) {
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
    if let Some(address) = cfg.control_listen {
        println!("  Dashboard listening address: {address}");
    }
    if let Some(address) = cfg.control_listen_https {
        println!("  Dashboard HTTPS listening address: {address}");
    }
}

fn print_limits(cfg: &Config) {
    println!(
        "  Access control: {} allowed ranges, {} denied ranges, {} silently dropped ranges",
        cfg.acl_allow.len(),
        cfg.acl_deny.len(),
        cfg.acl_drop.len()
    );
    println!(
        "  Clients that match no access rule: {}",
        unlisted_client_policy(cfg)
    );
    // 0 means off; shown as 0 it would read as blocking everything.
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
    let cookies = match cfg.cookies {
        CookieMode::Off => "off",
        CookieMode::Lenient => "only for clients that support it",
        CookieMode::Strict => "required for every client",
    };
    println!("  DNS cookies: {cookies}");
    let inflight = if cfg.max_inflight == 0 {
        "unlimited".to_string()
    } else {
        format!("{}", cfg.max_inflight)
    };
    let cached = match (cfg.cache_enabled, cfg.cache_size) {
        (false, _) => "off".to_string(),
        (true, 0) => "sized by memory".to_string(),
        (true, entries) => format!("{entries} entries"),
    };
    println!(
        "  Resources: response cache {cached}, concurrent queries {inflight}, query timeout {} s",
        cfg.query_timeout_secs
    );
}

fn additional_features(cfg: &Config) -> Vec<String> {
    let mut ext: Vec<String> = Vec::new();
    if cfg.block_response == BlockResponseKind::Custom {
        ext.push("custom address for blocked responses".into());
    }
    if cfg.block_aaaa {
        ext.push("AAAA responses disabled".into());
    }
    ext.extend(upstream_summary(cfg));
    if !cfg.fallback_upstreams.is_empty() {
        ext.push("fallback upstream DNS servers".into());
    }
    if let Some(proxy) = cfg.upstream_proxy {
        ext.push(format!("upstream DNS servers through socks5://{proxy}"));
    }
    match cfg.ecs_mode {
        EcsMode::Off => {}
        EcsMode::Strip => ext.push("remove client subnet".into()),
        EcsMode::Send => ext.push("send client subnet".into()),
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
    if cfg.matches_by_mac() {
        ext.push("MAC-based client identification".into());
    }
    ext
}

fn upstream_summary(cfg: &Config) -> Option<String> {
    let (encrypted, plain) = cfg.upstream_url_counts();
    let plain = plain + cfg.upstreams.len();
    Some(match (encrypted, plain) {
        (0, 0) => return None,
        (_, 0) => format!("upstream DNS servers: {encrypted} encrypted"),
        (0, _) => format!("upstream DNS servers: {plain} plain"),
        _ => format!("upstream DNS servers: {encrypted} encrypted + {plain} plain"),
    })
}

pub(crate) fn run_service(action: ServiceAction) -> BoxResult<()> {
    #[cfg(windows)]
    {
        match action {
            ServiceAction::Install { config } => {
                println!("{}", crate::service::install_elevating(config)?);
                Ok(())
            }
            ServiceAction::Uninstall => {
                println!("{}", crate::service::uninstall_elevating()?);
                Ok(())
            }
            ServiceAction::Run { config } => crate::service::run_dispatcher(config),
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        match action {
            ServiceAction::Install { config } => {
                println!("{}", crate::service::install(config)?);
                Ok(())
            }
            ServiceAction::Uninstall => {
                println!("{}", crate::service::uninstall()?);
                Ok(())
            }
            ServiceAction::Run {} => {
                bail!("`service run` is for the Windows service manager only; use `run`")
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = action;
        bail!("The service command is not available on this platform")
    }
}

pub(crate) fn list_services() -> BoxResult<()> {
    println!("Services that can be blocked:");
    for service in onetdns_filter::services::current().services() {
        println!("  {:12} {}", service.id, service.name);
    }
    Ok(())
}

const LICENSE: &str = include_str!("../../../LICENSE");
/// Written by tools/third_party_licenses.py.
const THIRD_PARTY_LICENSES: &str = include_str!("../../third-party-licenses.txt");

/// The release executables carry no other copy of these texts.
pub(crate) fn print_licenses() -> BoxResult<()> {
    let written = write!(
        std::io::stdout().lock(),
        "OnetDNS is licensed under the GNU General Public License version 3.\nIts text follows \
         the notices below.\n\n{THIRD_PARTY_LICENSES}\n{:-<79}\n{LICENSE}",
        ""
    );
    match written {
        // A reader that stops early, such as `head`, is not an error.
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        written => Ok(written?),
    }
}

/// Asks the upstreams directly, not the running server.
pub(crate) fn query(name: String, qtype: Option<String>, config: Option<PathBuf>) -> BoxResult<()> {
    let cfg = Config::load_or_default(config.as_deref())?;
    let ups = upstream::native_upstreams(
        &cfg.upstreams,
        &cfg.upstream_urls,
        &upstream::UpstreamRoute::forwarding(&cfg),
    );
    if ups.is_empty() {
        bail!("No upstream DNS servers are set in `upstreams`");
    }
    let fwd = onetdns_forward::Forwarder::with_upstreams(
        ups,
        Duration::from_secs(cfg.query_timeout_secs),
    )
    .with_strategy(forward_strategy(cfg.upstream_strategy))
    .with_parallel_limit(cfg.upstream_concurrency);
    let fwd = std::sync::Arc::new(fwd);
    let qtype = parse_qtype(qtype.as_deref())?;
    let qname =
        onetdns_proto::Name::from_str(&name).map_err(|_| anyhow!("Invalid domain name: {name}"))?;
    let req = onetdns_proto::Message::query(0x4242, qname, qtype);
    let resp = fwd
        .resolve(&req)
        .map_err(|e| anyhow!("Could not resolve the DNS query: {e}"))?;

    println!(
        "Response code: {} ({})",
        onetdns_server::rcode_str(onetdns_proto::ResponseCode(resp.header.rcode)),
        resp.header.rcode
    );
    if resp.answers.is_empty() {
        println!("No answer records");
    }
    print!("{}", answer_text(&resp));
    Ok(())
}

fn answer_text(resp: &onetdns_proto::Message) -> String {
    resp.answers
        .iter()
        .map(onetdns_authority::record_to_master_line)
        .collect()
}

/// Runs no server, so it leaves the restart to the operator.
pub(crate) fn update(action: UpdateAction, config: Option<&Path>) -> Result<(), String> {
    let cfg = onetdns_config::Config::load_or_default(config)
        .map_err(|error| format!("Could not read the configuration: {error}"))?;
    let resolver = onetdns_resolver::host::blocklist_host_resolver(&cfg);
    match action {
        UpdateAction::Check => {
            let _running = begin(Task::Check)?;
            println!("{}", describe(&find(&resolver, cfg.update_channel)?));
        }
        UpdateAction::Apply { version } => {
            let running = begin(Task::Apply)?;
            let release = match find(&resolver, cfg.update_channel)? {
                Finding::Available(release) => release,
                Finding::UpToDate => {
                    println!("{}", describe(&Finding::UpToDate));
                    return Ok(());
                }
                manual @ Finding::Manual { .. } => return Err(describe(&manual)),
            };
            if let Some(version) = version.filter(|version| *version != release.version) {
                return Err(format!(
                    "The newest release is version {}, not {version}",
                    release.version
                ));
            }
            let swapped = install_release(&running, &release, &resolver, config, &|| Ok(()))?;
            println!(
                "Installed version {} in place of version {}.",
                swapped.to, swapped.from
            );
            println!(
                "Restart OnetDNS to start it. It is tried out when it starts, and version {} is put back if it does not become ready.",
                swapped.from
            );
        }
        UpdateAction::Rollback => {
            let running = begin(Task::Rollback)?;
            let swapped = rollback(&running, config)?;
            println!(
                "Reinstalled version {} in place of version {}.",
                swapped.to, swapped.from
            );
            println!("Restart OnetDNS to start it.");
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/cli/commands.rs"]
mod tests;
