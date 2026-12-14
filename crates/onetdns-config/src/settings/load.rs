//! Reading a config from a file or TOML text, and the errors that stop it.

use onetdns_core::SecretString;

use super::nested::validate_nested_config;
use crate::key::Problem;
use crate::keys::{Config, KEYS};
use crate::mode::Mode;
use crate::toml::Value;

pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

impl Config {
    /// Refuses unknown keys.
    pub fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        let cfg = Self::from_toml_str_unvalidated(s)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// `from_toml_str` without `validate`: the size, the TOML and the type of every key, which is
    /// all a config needs to be stored and read back. For a caller that keeps a config whose values
    /// do not fit together.
    pub fn from_toml_str_unvalidated(s: &str) -> Result<Self, ConfigError> {
        check_size(s)?;
        let value = crate::toml::parse(s).map_err(ConfigError::Parse)?;
        decode_config(&value)
    }

    /// Per-key differences between two config texts, shown by the dashboard before applying. Judges
    /// no value: a caller that needs a valid config parses it.
    pub fn diff_toml(
        current: &str,
        proposed: &str,
    ) -> Result<(Vec<String>, Vec<String>, Vec<String>), ConfigError> {
        check_size(proposed)?;
        let cur = crate::toml::parse(current)
            .unwrap_or(crate::toml::Value::Table(std::collections::BTreeMap::new()));
        let new = crate::toml::parse(proposed).map_err(ConfigError::Parse)?;
        let empty = std::collections::BTreeMap::new();
        let ct = cur.as_table().unwrap_or(&empty);
        let nt = new.as_table().unwrap_or(&empty);
        let mut added = vec![];
        let mut removed = vec![];
        let mut changed = vec![];
        for k in nt.keys() {
            match ct.get(k) {
                None => added.push(k.clone()),
                Some(v) if v != &nt[k] => changed.push(k.clone()),
                _ => {}
            }
        }
        for k in ct.keys() {
            if !nt.contains_key(k) {
                removed.push(k.clone());
            }
        }
        Ok((added, removed, changed))
    }

    pub fn load_or_default(path: Option<&std::path::Path>) -> Result<Self, ConfigError> {
        match path {
            Some(p) => {
                let text = SecretString::from(Self::read_text(p)?);
                Self::from_toml_str(&text)
            }
            None => {
                let cfg = Self::default();
                cfg.validate()?;
                Ok(cfg)
            }
        }
    }

    /// Checks the size limit before parsing.
    pub fn read_text(path: &std::path::Path) -> Result<String, ConfigError> {
        let limit = MAX_CONFIG_BYTES as u64;
        let bytes = onetdns_core::fs::read_bytes_limited(path, limit).map_err(|e| {
            if e.kind() == std::io::ErrorKind::FileTooLarge {
                ConfigError::Invalid("The configuration file exceeds the size limit".into())
            } else {
                ConfigError::Io(format!("{}: {e}", path.display()))
            }
        })?;
        String::from_utf8(bytes)
            .map_err(|_| ConfigError::Parse("The configuration file is not valid UTF-8".into()))
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Parse(String),
    Invalid(String),
    Io(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Parse(s) => write!(f, "Could not parse the configuration: {s}"),
            ConfigError::Invalid(s) => write!(f, "Invalid configuration value: {s}"),
            ConfigError::Io(s) => write!(f, "Could not read the configuration file: {s}"),
        }
    }
}

impl std::error::Error for ConfigError {}

fn check_size(text: &str) -> Result<(), ConfigError> {
    if text.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::Invalid(
            "The configuration file exceeds the size limit".into(),
        ));
    }
    Ok(())
}

/// Refuses negative values in unsigned slots.
fn reject_negative_ints(v: &Value, path: &str) -> Result<(), ConfigError> {
    match v {
        Value::Int(i) if *i < 0 => Err(ConfigError::Invalid(format!(
            "{} must be a non-negative integer; got: {i}",
            if path.is_empty() { "<root>" } else { path }
        ))),
        Value::Array(a) => {
            for (idx, e) in a.iter().enumerate() {
                reject_negative_ints(e, &format!("{path}[{idx}]"))?;
            }
            Ok(())
        }
        Value::Table(t) => {
            for (k, e) in t {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                reject_negative_ints(e, &p)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Reads a parsed config file. Keys not in `KEYS` are refused, removed ones included, so an old
/// config shows at once what is gone.
pub fn decode_config(root: &Value) -> Result<Config, ConfigError> {
    let resolved = crate::units::resolve(root)?;
    let root: &Value = &resolved;
    reject_negative_ints(root, "")?;
    let table = root.as_table().ok_or_else(|| {
        ConfigError::Parse(
            "The top-level value of the configuration document must be a TOML table".into(),
        )
    })?;
    validate_nested_config(root)?;
    let mut config = Config::default();
    for (name, value) in table {
        let key = KEYS
            .iter()
            .find(|key| key.name == name)
            .ok_or_else(|| ConfigError::Invalid(format!("Unknown configuration key: {name}")))?;
        key.read(value, &mut config)?;
    }
    // The upstream default is the encrypted servers in `upstream_urls`. Keeping them for someone
    // who wrote only plain `upstreams` would send queries to servers never chosen and warn about
    // mixing. An unwritten list is not a choice, so writing one list drops the other's default.
    if table.contains_key("upstreams") && !table.contains_key("upstream_urls") {
        config.upstream_urls.clear();
    }
    // A public resolver serves everyone; only an allow list written down limits it.
    if config.mode == Mode::Public && !table.contains_key("acl_allow") {
        config.acl_allow.clear();
    }
    Ok(config)
}

/// An item of a table array. `validate_nested_config` has checked its fields already, so the
/// readers below only take them.
pub(super) fn table(value: &Value) -> Result<&Value, Problem> {
    match value {
        Value::Table(_) => Ok(value),
        _ => Err(Problem::new("must be a table")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::choices::{EcsMode, UpstreamStrategy};

    #[test]
    fn removed_udp_worker_overlap_is_rejected() {
        let error = Config::from_toml_str("udp_worker_overlap = 2\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("Unknown configuration key: udp_worker_overlap"));
        assert!(KEYS.iter().all(|key| key.name != "udp_worker_overlap"));
    }

    #[test]
    fn an_unrecognized_value_is_quoted_in_the_error() {
        let error = Config::from_toml_str("cache_size = nan\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("\"nan\""), "{error}");
        let error = Config::from_toml_str("cache_size =\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("Missing value"), "{error}");
    }

    #[test]
    fn removed_open_resolver_switch_is_unknown() {
        assert!(Config::from_toml_str("allow_open_resolver = true\n").is_err());
    }

    #[test]
    /// Ignoring them would leave the operator believing they are on.
    fn removed_recursive_auto_switch_keys_are_rejected() {
        for removed in [
            "recursive_auto_fallback = true\n",
            "recursive_probe_interval_secs = 30\n",
            "recursive_probe_max_backoff_secs = 300\n",
        ] {
            assert!(Config::from_toml_str(removed).is_err(), "removed={removed}");
        }
    }

    #[test]
    fn new_fields_parse() {
        let toml = r#"
upstream_urls = ["tls://1.1.1.1#cloudflare-dns.com"]
upstream_strategy = "round_robin"
ecs_mode = "strip"
safe_browsing = true
refused_domains = ["tracking.example"]
rewrites = [{ domain = "router.lan", answer = "192.168.1.1" }]
local_zones = [{ name = "lan", kind = "static", records = ["lan 10.0.0.1"] }]
stub_zones = [{ suffix = "corp.internal", servers = ["10.0.0.53"] }]
[[clients]]
name = "kid"
ids = ["192.168.1.50/32"]
tags = ["child"]
safe_search = true
blocked_services = ["youtube"]
"#;
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.upstream_urls.len(), 1);
        assert_eq!(cfg.upstream_strategy, UpstreamStrategy::RoundRobin);
        assert_eq!(cfg.ecs_mode, EcsMode::Strip);
        assert!(cfg.safe_browsing);
        assert_eq!(cfg.clients[0].tags, vec!["child".to_string()]);
    }

    #[test]
    fn strict_rejects_negative_unsigned() {
        assert!(Config::from_toml_str("cache_size = -1\n").is_err());
        assert!(Config::from_toml_str("rate_limit_per_sec = -100\n").is_err());

        assert!(Config::from_toml_str("cache_size = 0\n").is_ok());
        assert!(Config::from_toml_str("cache_size = 100000\n").is_ok());
    }

    #[test]
    fn removed_response_cache_size_is_rejected() {
        assert!(Config::from_toml_str("response_cache_size = 16\n").is_err());
    }

    #[test]
    /// Truncating would apply a value other than the one written.
    fn strict_rejects_narrow_integer_overflow() {
        assert!(Config::from_toml_str("recursion_limit = 256\n").is_err());
        assert!(Config::from_toml_str("cachedb_redis_port = 70000\n").is_err());
        assert!(Config::from_toml_str("rate_limit_per_sec = 4294967296\n").is_err());
        assert!(Config::from_toml_str("proxy_protocol_ports = [53, 70000]\n").is_err());
        assert!(Config::from_toml_str(
            "zones = [{ origin = \"example.\", dnssec_nsec3_iterations = 70000 }]\n"
        )
        .is_err());
        assert!(Config::from_toml_str("recursion_limit = 255\n").is_ok());
        assert!(Config::from_toml_str("cachedb_redis_port = 65535\n").is_ok());
    }

    #[test]
    fn strict_rejects_invalid_array_elements() {
        let e = Config::from_toml_str("acl_allow = [\"192.168.0.0/24\", \"not-a-cidr\"]\n");
        assert!(e.is_err());
        assert!(format!("{}", e.unwrap_err()).contains("acl_allow[1]"));

        assert!(Config::from_toml_str("listen = [\"127.0.0.1:53\", \"bad-addr\"]\n").is_err());

        assert!(Config::from_toml_str("upstreams = [\"1.1.1.1\", \"1.1.1.1:53\"]\n").is_err());

        assert!(Config::from_toml_str("upstream_urls = [\"no-scheme-here\"]\n").is_err());

        assert!(Config::from_toml_str("rate_limit_allow = [\"oops\"]\n").is_err());

        assert!(Config::from_toml_str(
            "acl_allow = [\"10.0.0.0/8\"]\nlisten = [\"0.0.0.0:53\"]\nupstreams = [\"1.1.1.1\"]\n"
        )
        .is_ok());
    }

    #[test]
    fn rejects_oversized_config_before_parsing() {
        let oversized = " ".repeat(MAX_CONFIG_BYTES + 1);
        assert!(Config::from_toml_str(&oversized).is_err());
    }

    #[test]
    fn config_diff_top_level_keys() {
        let cur = "cache_size = 1000\nmin_ttl = 5\n";
        let new = "cache_size = 2000\nmax_ttl = 60\n";
        let (added, removed, changed) = Config::diff_toml(cur, new).unwrap();
        assert_eq!(added, vec!["max_ttl".to_string()]);
        assert_eq!(removed, vec!["min_ttl".to_string()]);
        assert_eq!(changed, vec!["cache_size".to_string()]);

        let (added, _, _) = Config::diff_toml(cur, "no_such_key = 1").unwrap();
        assert_eq!(
            added,
            ["no_such_key"],
            "키를 판단하지 않고 비교만 해야 합니다"
        );
        let oversized = format!("min_ttl = 5\n{}", " ".repeat(MAX_CONFIG_BYTES));
        assert!(Config::diff_toml(cur, &oversized).is_err());
    }

    #[test]
    /// Values that do not fit together still read back; anything that would not read back is
    /// refused.
    fn unvalidated_reading_skips_only_validation() {
        let looping = "listen = [\"127.0.0.1:53\"]\nupstreams = [\"127.0.0.1\"]\n";
        assert!(Config::from_toml_str(looping).is_err());
        let cfg = Config::from_toml_str_unvalidated(looping).unwrap();
        assert_eq!(cfg.upstreams, [std::net::IpAddr::from([127, 0, 0, 1])]);
        let oversized = format!("{looping}{}", " ".repeat(MAX_CONFIG_BYTES));
        for text in [
            "no_such_key = 1\n",
            "listen = 1\n",
            "listen = [\n",
            oversized.as_str(),
        ] {
            assert!(
                Config::from_toml_str_unvalidated(text).is_err(),
                "읽을 수 없는 텍스트를 받아들였습니다: {}",
                &text[..text.len().min(40)]
            );
        }
    }
}
