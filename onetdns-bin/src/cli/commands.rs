//! Commands that run in this process and exit: checking a config, hashing a dashboard
//! password, asking the upstreams, listing blockable services, printing the licenses, and
//! installing the service.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use onetdns_config::{BackendKind, BlockResponseKind, Config, CookieMode, EcsMode, Mode};

use super::ServiceAction;
use crate::config::preflight::runtime_preflight;
use crate::error::{BoxResult, Context};
use crate::generation::unlisted_client_policy;
use crate::native::config::parse_qtype;
use crate::resolver::upstream::forward_strategy;
use crate::zones::check_zone_files;
use crate::CONFIG_FILE_NAME;
use crate::{filters, filters::service_catalog, native, resolver::upstream};

/// Prints a config snippet with a hashed dashboard account. Reads a single line, since reading
/// stdin to EOF looks like a hang when typed by hand, and says first what to type. `name`
/// defaults to admin.
pub(crate) fn gen_passwd(name: Option<String>) -> BoxResult<()> {
    let login = name.unwrap_or_else(|| "admin".to_string());
    if login.trim().is_empty() || login.len() > 64 {
        return Err(crate::anyhow!("The login name must be 1 to 64 characters"));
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
    let hash = onetdns_control::hash_password(pw).map_err(|error| crate::anyhow!("{error}"))?;

    eprintln!();
    eprintln!(
        "Paste the lines below at the end of the configuration file ({CONFIG_FILE_NAME}) and restart the server."
    );
    eprintln!("If you can open the dashboard, you can create the account on its first screen without this command.");
    eprintln!();
    print!("{}", user_snippet(&login, &hash));
    Ok(())
}

/// The `[[users]]` entry `gen_passwd` prints. The name is quoted, since a login may hold any
/// character.
fn user_snippet(login: &str, hash: &str) -> String {
    let name = crate::config::edit::toml_quote(login);
    format!("[[users]]\nname = {name}\npassword_hash = \"{hash}\"\nrole = \"admin\"\n")
}

/// Also lists settings that are valid but will not work under current conditions; otherwise
/// they would show up only in the logs after startup.
#[expect(clippy::too_many_lines)]
pub(crate) fn check_config(config: Option<PathBuf>) -> BoxResult<()> {
    let cfg = Config::load_or_default(config.as_deref())?;
    service_catalog::load_cache(
        filters::runtime::blocklist_cache_dir(config.as_deref()).as_deref(),
    );
    runtime_preflight(&cfg)
        .and_then(|()| check_zone_files(&cfg))
        .map_err(|error| crate::anyhow!(error))?;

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

    match &config {
        Some(path) => {
            println!("The configuration file is valid.");
            println!("  File: {}", path.display());
        }
        None => println!("No configuration file was found; the built-in defaults are valid."),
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
        "  Resources: cache entries {}, concurrent queries {inflight}, query timeout {} s",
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
    ext.extend(upstream_summary(&cfg));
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
    if cfg.matches_by_mac() {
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

/// The upstreams the forwarder asks: the URLs and the plain addresses beside them.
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
                println!("{}", crate::os::service::install_elevating(config)?);
                Ok(())
            }
            ServiceAction::Uninstall => {
                println!("{}", crate::os::service::uninstall_elevating()?);
                Ok(())
            }
            ServiceAction::Run { config } => crate::os::service::run_dispatcher(config),
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        match action {
            ServiceAction::Install { config } => {
                println!("{}", crate::os::service_unix::install(config)?);
                Ok(())
            }
            ServiceAction::Uninstall => {
                println!("{}", crate::os::service_unix::uninstall()?);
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

/// Asks the upstreams in `config` directly, not the running server, so access control, filters,
/// cache and backends are bypassed; send a real query to the listen address to see what the
/// server answers. `qtype` defaults to A.
pub(crate) fn query(name: String, qtype: Option<String>, config: Option<PathBuf>) -> BoxResult<()> {
    let cfg = Config::load_or_default(config.as_deref())?;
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
    print!("{}", answer_text(&resp));
    Ok(())
}

/// The answers as zone file lines, so a type reads back through `--type`.
fn answer_text(resp: &onetdns_proto::Message) -> String {
    resp.answers
        .iter()
        .map(onetdns_authority::record_to_master_line)
        .collect()
}

#[cfg(test)]
mod tests {
    use onetdns_core::test_scratch::ScratchDir;

    use super::*;

    #[test]
    /// The defaults are public resolvers, so a query that reaches this upstream read the file.
    fn query_asks_the_upstreams_in_the_config_file() {
        let dir = ScratchDir::new();
        let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        upstream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let path = dir.join("query.toml");
        let addr = upstream.local_addr().unwrap();
        std::fs::write(&path, format!("upstream_urls = [\"udp://{addr}\"]\n")).unwrap();
        let asked = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = upstream.recv_from(&mut buf).ok()?;
            let request = onetdns_proto::Message::parse(&buf[..n]).ok()?;
            let mut reply = onetdns_proto::Message::default();
            reply.header.id = request.header.id;
            reply.header.response = true;
            reply.questions = request.questions.clone();
            upstream.send_to(&reply.try_encode().ok()?, from).ok()?;
            let name = request.questions.first()?.name.to_string();
            Some(name.to_ascii_lowercase())
        });

        let result = query("asked.test".to_string(), None, Some(path.clone()));

        assert!(result.is_ok(), "질의가 실패했습니다: {result:?}");
        assert_eq!(
            asked.join().unwrap().as_deref(),
            Some("asked.test."),
            "설정 파일의 upstream 에 묻지 않았습니다"
        );
    }

    #[test]
    /// A start from the config would end on it.
    fn the_check_reads_the_zone_files_the_config_names() {
        let dir = ScratchDir::new();
        let config = dir.join("OnetDNS.toml");
        let zone = dir.join("torn.zone");
        let text = "[[zones]]\norigin = \"torn.test\"\nfile = ";
        let file = zone.display().to_string().replace('\\', "/");
        std::fs::write(&config, format!("{text}\"{file}\"\n")).unwrap();
        let check = || check_config(Some(config.clone())).map_err(|error| error.to_string());

        std::fs::write(&zone, "@ IN SOA ns ad").unwrap();
        let error = check().unwrap_err();
        assert!(error.contains("Could not parse DNS zone file"), "{error}");
        let whole = "@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n";
        std::fs::write(&zone, whole).unwrap();
        assert_eq!(check(), Ok(()));
    }

    #[test]
    /// Each answer's type is printed the way `--type` reads it.
    fn answer_types_read_back_as_query_types() {
        let mut resp = onetdns_proto::Message::default();
        for text in [
            "a.test. 60 IN A 192.0.2.1",
            "a.test. 60 IN HTTPS 1 . alpn=h2",
            "a.test. 60 IN TYPE65280 \\# 2 abcd",
        ] {
            resp.answers
                .extend(onetdns_authority::parse_records(&format!("{text}\n"), ".").unwrap());
        }
        let printed = answer_text(&resp);
        let types: Vec<&str> = printed
            .lines()
            .map(|line| line.split_whitespace().nth(3).unwrap())
            .collect();
        assert_eq!(types, ["A", "HTTPS", "TYPE65280"], "{printed}");
        for (rtype, record) in types.iter().zip(&resp.answers) {
            assert_eq!(parse_qtype(Some(rtype)).unwrap(), record.rtype, "{printed}");
        }
    }

    #[test]
    /// The forwarder asks the plain addresses beside the URLs, whether or not encrypted ones are
    /// among them.
    fn the_check_counts_every_upstream_the_forwarder_asks() {
        let mut cfg = Config::default();
        cfg.upstream_urls = vec!["udp://192.0.2.1:53".to_string()];
        cfg.upstreams = vec!["192.0.2.2".parse().unwrap()];
        assert_eq!(
            upstream_summary(&cfg).as_deref(),
            Some("upstream DNS servers: 2 plain")
        );
        cfg.upstream_urls.push("tls://192.0.2.3".to_string());
        assert_eq!(
            upstream_summary(&cfg).as_deref(),
            Some("upstream DNS servers: 1 encrypted + 2 plain")
        );
        cfg.upstream_urls.clear();
        assert_eq!(
            upstream_summary(&cfg).as_deref(),
            Some("upstream DNS servers: 1 plain")
        );
        cfg.upstreams.clear();
        assert_eq!(upstream_summary(&cfg), None);
    }

    #[test]
    fn a_printed_account_reads_back_whatever_its_name_holds() {
        let login = "a\"b\\c\td";
        let parsed = onetdns_config::toml::parse(&user_snippet(login, "hash")).unwrap();
        let users = parsed.get("users").and_then(|users| users.as_array());
        let name = users.and_then(|users| users.first()?.get("name")?.as_str());
        assert_eq!(
            name,
            Some(login),
            "출력한 계정의 이름이 그대로 읽히지 않습니다"
        );
    }
}
