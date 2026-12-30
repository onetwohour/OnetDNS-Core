//! Reading a config from a file or TOML text, and the errors that stop it.

use onetdns_core::SecretString;

use super::nested::validate_nested_config;
use crate::key::Problem;
use crate::keys::{Config, KEYS};
use crate::mode::Mode;
use crate::toml::Value;

impl Config {
    /// Refuses unknown keys.
    pub fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        let cfg = Self::from_toml_str_unvalidated(s)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// `from_toml_str` without `validate`: the TOML and the type of every key, which is all a
    /// config needs to be stored and read back. For a caller that keeps a config whose values do
    /// not fit together.
    pub fn from_toml_str_unvalidated(s: &str) -> Result<Self, ConfigError> {
        let value = crate::toml::parse(s).map_err(ConfigError::Parse)?;
        decode_config(&value)
    }

    /// Per-key differences between two config texts, shown by the dashboard before applying. Judges
    /// no value: a caller that needs a valid config parses it.
    pub fn diff_toml(
        current: &str,
        proposed: &str,
    ) -> Result<(Vec<String>, Vec<String>, Vec<String>), ConfigError> {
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

    /// Read whatever its size, since the operator writes it.
    pub fn read_text(path: &std::path::Path) -> Result<String, ConfigError> {
        let bytes = onetdns_core::fs::read_regular(path)
            .map_err(|e| ConfigError::Io(format!("{}: {e}", path.display())))?;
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
#[path = "../../tests/unit/settings/load.rs"]
mod tests;
