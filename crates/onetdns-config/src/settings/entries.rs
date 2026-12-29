//! Entries of table arrays such as `[[clients]]` and `[[zones]]`, and how each is read.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;

use onetdns_core::json::escape;
use onetdns_core::{IpNet, SecretString};

use super::formats::{normalized_dns_name, valid_dns_name};
use super::load::table;
use crate::key::{Item, Kind, Problem, Shown};
use crate::toml::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmPluginConfig {
    pub path: PathBuf,
    pub name: Option<String>,
    /// Overrides the global setting.
    pub fail_mode: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientConfig {
    pub name: String,

    pub ids: Vec<IpNet>,

    pub client_ids: Vec<String>,

    pub mac: Vec<String>,

    pub tags: Vec<String>,

    pub block: Vec<String>,

    pub allow: Vec<String>,

    pub disable_filtering: bool,

    /// `None` follows the global setting.
    pub safe_search: Option<bool>,

    pub blocked_services: Vec<String>,

    pub upstreams: Vec<String>,

    pub ignore_querylog: bool,

    pub ignore_stats: bool,
}

impl ClientConfig {
    /// The IDs that select this profile besides its networks: client IDs and MAC addresses.
    pub fn matched_ids(&self) -> impl Iterator<Item = &str> {
        self.client_ids.iter().chain(&self.mac).map(String::as_str)
    }

    /// The domains `block` names, each with its subdomains. An entry is a name, `*.name` or the
    /// rule spelling `||name^`; anything else names nothing.
    pub fn blocked_domains(&self) -> impl Iterator<Item = &str> {
        self.block
            .iter()
            .filter_map(|entry| listed_domain(entry, false))
    }

    /// As `blocked_domains`; an entry may also be the exception spelling `@@||name^`.
    pub fn allowed_domains(&self) -> impl Iterator<Item = &str> {
        self.allow
            .iter()
            .filter_map(|entry| listed_domain(entry, true))
    }
}

/// The domain a client's `block` or `allow` entry names.
pub(super) fn listed_domain(entry: &str, allow: bool) -> Option<&str> {
    let entry = entry.trim();
    let entry = match entry.strip_prefix("@@") {
        Some(rule) if allow => rule,
        _ => entry,
    };
    let name = match entry.strip_prefix("||") {
        Some(rule) => rule.strip_suffix('^')?,
        None => entry.strip_prefix("*.").unwrap_or(entry),
    };
    valid_dns_name(name).then_some(name)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViewConfig {
    pub name: String,
    pub clients: Vec<String>,
    pub local_a: Vec<(String, Ipv4Addr)>,
    pub local_aaaa: Vec<(String, Ipv6Addr)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserConfig {
    pub name: String,
    /// Never the plain password.
    pub password_hash: SecretString,
    pub role: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LocalZoneKind {
    #[default]
    Refuse,

    /// Answers with the configured block response; ordinary allow rules win.
    Deny,

    /// Only names with records answer; other names in the zone get NXDOMAIN.
    Static,

    /// The zone and every name under it get the same answer.
    Redirect,

    AlwaysNull,

    Transparent,
}

impl LocalZoneKind {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "refuse" => Self::Refuse,
            "deny" => Self::Deny,
            "static" => Self::Static,
            "redirect" => Self::Redirect,
            "always_null" => Self::AlwaysNull,
            "transparent" => Self::Transparent,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalZone {
    pub name: String,
    pub kind: LocalZoneKind,

    /// redirect takes bare IP addresses or DNS names; static takes "name value" so each name has
    /// its own answer.
    pub records: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalAnswer {
    Addresses(Vec<IpAddr>),
    /// Normalized name.
    Alias(String),
}

impl LocalZone {
    /// Groups `records` into answers per name. Validation and runtime both call this, so a value
    /// that passes validation is never refused at runtime or the other way round. Mixing addresses
    /// and CNAME on one name, or two CNAMEs, leaves no single answer and is refused. Empty unless
    /// static or redirect; an error names the position in `records` and the reason.
    pub fn answers(&self) -> Result<Vec<(String, LocalAnswer)>, String> {
        let per_name = match self.kind {
            LocalZoneKind::Static => true,
            LocalZoneKind::Redirect => false,
            _ => return Ok(Vec::new()),
        };
        let zone = if self.name.trim() == "." {
            String::new()
        } else {
            normalized_dns_name(&self.name)
                .ok_or_else(|| "name is not a valid DNS name".to_string())?
        };
        let mut grouped: Vec<(String, Vec<IpAddr>, Option<String>)> = Vec::new();
        for (item, raw) in self.records.iter().enumerate() {
            let mut fields = raw.split_whitespace();
            let (owner, value) = if per_name {
                let (Some(owner), Some(value), None) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    return Err(format!(
                        "records[{item}] must be 'name value' for static zones, for example \"www.corp.example 192.0.2.10\""
                    ));
                };
                let owner = normalized_dns_name(owner).ok_or_else(|| {
                    format!("records[{item}] name '{owner}' is not a valid DNS name")
                })?;
                let inside = zone.is_empty()
                    || owner == zone
                    || owner
                        .strip_suffix(zone.as_str())
                        .is_some_and(|head| head.ends_with('.'));
                if !inside {
                    return Err(format!(
                        "records[{item}] name '{owner}' is outside zone '{zone}'"
                    ));
                }
                (owner, value)
            } else {
                let (Some(value), None) = (fields.next(), fields.next()) else {
                    return Err(format!(
                        "For redirect, records[{item}] holds a single IP address or DNS name; to give each name a different answer, use kind static"
                    ));
                };
                (zone.clone(), value)
            };
            let index = match grouped.iter().position(|entry| entry.0 == owner) {
                Some(index) => index,
                None => {
                    grouped.push((owner, Vec::new(), None));
                    grouped.len() - 1
                }
            };
            let entry = &mut grouped[index];
            if let Ok(ip) = value.parse::<IpAddr>() {
                entry.1.push(ip);
            } else {
                let target = normalized_dns_name(value).ok_or_else(|| {
                    format!("records[{item}] needs a valid IP address or DNS name: '{value}'")
                })?;
                if entry.2.replace(target).is_some() {
                    return Err(format!(
                        "In records, '{}' can have only one CNAME target",
                        entry.0
                    ));
                }
            }
            if !entry.1.is_empty() && entry.2.is_some() {
                return Err(format!(
                    "In records, '{}' cannot have both IP addresses and a CNAME target",
                    entry.0
                ));
            }
        }
        if grouped.is_empty() {
            return Err("records needs at least one answer value".to_string());
        }
        Ok(grouped
            .into_iter()
            .map(|(owner, addresses, alias)| {
                let answer = match alias {
                    Some(target) => LocalAnswer::Alias(target),
                    None => LocalAnswer::Addresses(addresses),
                };
                (owner, answer)
            })
            .collect())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rewrite {
    pub domain: String,

    pub answer: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
/// Answers chosen by probing state.
pub struct DynamicRecord {
    pub name: String,
    pub qtype: String,
    /// How one of several values is chosen.
    pub mode: String,
    pub values: Vec<String>,
    pub ttl: u32,
    /// 0 disables probing.
    pub probe_port: u16,
    /// Only for failover with probing.
    pub when_down: WhenDown,
}

/// What failover answers while every address failed its last probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WhenDown {
    /// Answering nothing would take the name down on one failed probe.
    #[default]
    First,
    /// The addresses up at the latest round of probes that found any up; the first until one has.
    LastKnownHealthy,
    NoData,
    ServFail,
}

impl WhenDown {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "first" => Self::First,
            "last_known_healthy" => Self::LastKnownHealthy,
            "nodata" => Self::NoData,
            "servfail" => Self::ServFail,
            _ => return None,
        })
    }
}

/// An Oblivious HTTP relay resource (RFC 9458): requests POSTed to `path` on the DoH listeners go
/// to `gateway` and nowhere else.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OhttpRelay {
    pub path: String,
    /// `https://host[:port]/path[#sni]`.
    pub gateway: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StubZone {
    pub suffix: String,

    pub servers: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneConfig {
    pub origin: String,

    pub file: Option<PathBuf>,

    pub dnssec_sign: bool,

    /// Empty means ecdsap256 (algorithm 13). ed25519 (algorithm 15, RFC 8080) signs far cheaper,
    /// but validators that do not know algorithm 15 treat the zone as insecure rather than bogus,
    /// so the default stays. mldsa44 (algorithm 18) resists quantum attack, but its signatures
    /// move every signed answer to TCP, and few validators know it yet.
    pub dnssec_algorithm: String,

    pub dnssec_key: Option<PathBuf>,

    /// Key-signing key; only with a split key.
    pub dnssec_ksk: Option<PathBuf>,

    /// Next key, published ahead of a rollover.
    pub dnssec_key_next: Option<PathBuf>,

    /// NSEC3 hashes names in denial-of-existence proofs.
    pub dnssec_nsec3: bool,

    /// Higher counts cost validators more.
    pub dnssec_nsec3_iterations: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
/// Zone served from a transfer from another server.
pub struct SecondaryZone {
    pub origin: String,

    pub file: Option<PathBuf>,

    pub primary: Option<IpAddr>,

    pub primary_port: Option<u16>,

    pub tsig_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyTarget {
    pub address: SocketAddr,

    pub tsig_key: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TsigKeyConfig {
    /// Carried in requests.
    pub name: String,

    pub secret: SecretString,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScheduleWindow {
    pub days: Vec<String>,

    pub start: String,
    pub end: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyRule {
    pub action: String,
    pub clients: Vec<String>,
    pub suffixes: Vec<String>,

    pub qtypes: Vec<String>,

    pub rewrite: Option<String>,

    pub days: Vec<String>,
    pub start: Option<String>,
    pub end: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// One dynamic update permission rule.
pub struct UpdatePolicyRule {
    pub action: String,
    /// Matches only requests signed with this key.
    pub identity: String,
    pub name: String,
    /// Empty means every type.
    pub types: Vec<String>,
}

fn gstr(r: &Value, k: &str) -> Option<String> {
    r.get(k).and_then(|v| v.as_str()).map(String::from)
}
fn gbool(r: &Value, k: &str, d: bool) -> bool {
    r.get(k).and_then(|v| v.as_bool()).unwrap_or(d)
}
fn gi64(r: &Value, k: &str) -> Option<i64> {
    r.get(k).and_then(|v| v.as_int())
}
pub(super) fn garr<'a>(r: &'a Value, k: &str) -> &'a [Value] {
    r.get(k).and_then(|v| v.as_array()).unwrap_or_default()
}
fn gstrvec(r: &Value, k: &str) -> Vec<String> {
    garr(r, k)
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}
fn gparsevec<T: FromStr>(r: &Value, k: &str) -> Vec<T> {
    garr(r, k)
        .iter()
        .filter_map(|v| v.as_str()?.parse::<T>().ok())
        .collect()
}
fn gopt_parse<T: FromStr>(r: &Value, k: &str) -> Option<T> {
    gstr(r, k).and_then(|s| s.parse::<T>().ok())
}
fn gnamed_ip<T: FromStr>(r: &Value, k: &str) -> Vec<(String, T)> {
    garr(r, k)
        .iter()
        .filter_map(|pair| {
            let a = pair.as_array()?;
            let name = a.first()?.as_str()?.to_string();
            let ip = a.get(1)?.as_str()?.parse::<T>().ok()?;
            Some((name, ip))
        })
        .collect()
}

/// Fail open, or fail closed in two ways.
pub(crate) const WASM_FAIL_MODE_VALUES: [&str; 3] = ["closed-refuse", "closed-block", "open"];

impl Item for ClientConfig {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(ClientConfig {
            name: gstr(t, "name").unwrap_or_default(),
            ids: gparsevec(t, "ids"),
            client_ids: gstrvec(t, "client_ids"),
            mac: gstrvec(t, "mac"),
            tags: gstrvec(t, "tags"),
            block: gstrvec(t, "block"),
            allow: gstrvec(t, "allow"),
            disable_filtering: gbool(t, "disable_filtering", false),
            safe_search: t.get("safe_search").and_then(Value::as_bool),
            blocked_services: gstrvec(t, "blocked_services"),
            upstreams: gstrvec(t, "upstreams"),
            ignore_querylog: gbool(t, "ignore_querylog", false),
            ignore_stats: gbool(t, "ignore_stats", false),
        })
    }
}

impl Item for UserConfig {
    const KIND: Kind = Kind::Table;
    const HOLDS_SECRETS: bool = true;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(UserConfig {
            name: gstr(t, "name").unwrap_or_default(),
            password_hash: gstr(t, "password_hash").unwrap_or_default().into(),
            role: gstr(t, "role").unwrap_or_default(),
        })
    }
}

impl Item for ViewConfig {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(ViewConfig {
            name: gstr(t, "name").unwrap_or_default(),
            clients: gstrvec(t, "clients"),
            local_a: gnamed_ip(t, "local_a"),
            local_aaaa: gnamed_ip(t, "local_aaaa"),
        })
    }
}

impl Item for PolicyRule {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(PolicyRule {
            action: gstr(t, "action").unwrap_or_default(),
            clients: gstrvec(t, "clients"),
            suffixes: gstrvec(t, "suffixes"),
            qtypes: gstrvec(t, "qtypes"),
            rewrite: gstr(t, "rewrite"),
            days: gstrvec(t, "days"),
            start: gstr(t, "start"),
            end: gstr(t, "end"),
        })
    }
}

impl Item for UpdatePolicyRule {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(UpdatePolicyRule {
            action: gstr(t, "action").unwrap_or_default(),
            identity: gstr(t, "identity").unwrap_or_default(),
            name: gstr(t, "name").unwrap_or_default(),
            types: gstrvec(t, "types"),
        })
    }
}

impl Item for OhttpRelay {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(OhttpRelay {
            path: gstr(t, "path").unwrap_or_default(),
            gateway: gstr(t, "gateway").unwrap_or_default(),
        })
    }
}

impl Item for Rewrite {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(Rewrite {
            domain: gstr(t, "domain").unwrap_or_default(),
            answer: gstr(t, "answer").unwrap_or_default(),
        })
    }
}

impl Item for DynamicRecord {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(DynamicRecord {
            name: gstr(t, "name").unwrap_or_default(),
            qtype: gstr(t, "qtype").unwrap_or_else(|| "A".to_string()),
            mode: gstr(t, "mode").unwrap_or_else(|| "random".to_string()),
            values: gstrvec(t, "values"),
            ttl: gi64(t, "ttl")
                .map(|v| v.clamp(0, u32::MAX as i64) as u32)
                .unwrap_or(60),
            probe_port: gi64(t, "probe_port")
                .map(|v| v.clamp(0, u16::MAX as i64) as u16)
                .unwrap_or(0),
            when_down: gstr(t, "when_down")
                .and_then(|value| WhenDown::parse(&value))
                .unwrap_or_default(),
        })
    }
}

impl Item for LocalZone {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(LocalZone {
            name: gstr(t, "name").unwrap_or_default(),
            kind: gstr(t, "kind")
                .and_then(|value| LocalZoneKind::parse(&value))
                .unwrap_or_default(),
            records: gstrvec(t, "records"),
        })
    }
}

impl Item for ScheduleWindow {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(ScheduleWindow {
            days: gstrvec(t, "days"),
            start: gstr(t, "start").unwrap_or_default(),
            end: gstr(t, "end").unwrap_or_default(),
        })
    }
}

impl Item for StubZone {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(StubZone {
            suffix: gstr(t, "suffix").unwrap_or_default(),
            servers: gstrvec(t, "servers"),
        })
    }
}

impl Item for ZoneConfig {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(ZoneConfig {
            origin: gstr(t, "origin").unwrap_or_default(),
            file: gstr(t, "file").map(PathBuf::from),
            dnssec_sign: gbool(t, "dnssec_sign", false),
            dnssec_algorithm: gstr(t, "dnssec_algorithm").unwrap_or_default(),
            dnssec_key: gstr(t, "dnssec_key").map(PathBuf::from),
            dnssec_ksk: gstr(t, "dnssec_ksk").map(PathBuf::from),
            dnssec_key_next: gstr(t, "dnssec_key_next").map(PathBuf::from),
            dnssec_nsec3: gbool(t, "dnssec_nsec3", false),
            dnssec_nsec3_iterations: gi64(t, "dnssec_nsec3_iterations").unwrap_or(0) as u16,
        })
    }

    fn show(zones: &[Self], key: &str, out: &mut Shown) {
        out.texts(key, zones.iter().map(|zone| &zone.origin));
    }
}

impl Item for SecondaryZone {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(SecondaryZone {
            origin: gstr(t, "origin").unwrap_or_default(),
            file: gstr(t, "file").map(PathBuf::from),
            primary: gopt_parse(t, "primary"),
            primary_port: gi64(t, "primary_port").map(|i| i as u16),
            tsig_key: gstr(t, "tsig_key"),
        })
    }

    fn show(zones: &[Self], key: &str, out: &mut Shown) {
        out.texts(key, zones.iter().map(|zone| &zone.origin));
    }
}

impl Item for NotifyTarget {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(NotifyTarget {
            address: gopt_parse(t, "address")
                .ok_or_else(|| Problem::new("must be address:port").field("address"))?,
            tsig_key: gstr(t, "tsig_key"),
        })
    }

    fn show(targets: &[Self], key: &str, out: &mut Shown) {
        out.texts(key, targets.iter().map(|target| target.address));
    }
}

impl Item for TsigKeyConfig {
    const KIND: Kind = Kind::Table;
    const HOLDS_SECRETS: bool = true;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(TsigKeyConfig {
            name: gstr(t, "name").unwrap_or_default(),
            secret: gstr(t, "secret").unwrap_or_default().into(),
        })
    }

    fn show(keys: &[Self], key: &str, out: &mut Shown) {
        out.texts(key, keys.iter().map(|tsig| &tsig.name));
    }
}

impl Item for WasmPluginConfig {
    const KIND: Kind = Kind::Strings;

    /// Never ignores a field: a typo silently dropping a setting would leave the operator
    /// believing it is on.
    fn read(value: &Value) -> Result<Self, Problem> {
        let Value::Table(table) = value else {
            return match value.as_str() {
                Some("") => Err(Problem::new("empty path")),
                Some(path) => Ok(WasmPluginConfig {
                    path: PathBuf::from(path),
                    name: None,
                    fail_mode: None,
                }),
                None => Err(Problem::new(
                    "must be a file path or a table of the form { path, name, fail_mode }",
                )),
            };
        };
        if let Some(key) = table
            .keys()
            .find(|key| !matches!(key.as_str(), "path" | "name" | "fail_mode"))
        {
            return Err(Problem::new(format_args!("unknown key '{key}'")));
        }
        let path = table
            .get("path")
            .and_then(Value::as_str)
            .filter(|path| !path.is_empty())
            .ok_or_else(|| Problem::new("needs a non-empty file path").field("path"))?;
        let name = match table.get("name") {
            Some(name) => Some(
                name.as_str()
                    .ok_or_else(|| Problem::new("must be a string").field("name"))?
                    .to_string(),
            ),
            None => None,
        };
        let fail_mode = match table.get("fail_mode") {
            Some(mode) => Some(
                mode.as_str()
                    .filter(|mode| WASM_FAIL_MODE_VALUES.contains(mode))
                    .ok_or_else(|| {
                        Problem::new(format_args!("must be one of: {WASM_FAIL_MODE_VALUES:?}"))
                            .field("fail_mode")
                    })?
                    .to_string(),
            ),
            None => None,
        };
        Ok(WasmPluginConfig {
            path: PathBuf::from(path),
            name,
            fail_mode,
        })
    }

    fn show(plugins: &[Self], key: &str, out: &mut Shown) {
        let plugins: Vec<String> = plugins
            .iter()
            .map(|plugin| {
                let mut object =
                    format!("{{\"path\":{}", escape(&plugin.path.display().to_string()));
                if let Some(name) = &plugin.name {
                    object.push_str(&format!(",\"name\":{}", escape(name)));
                }
                if let Some(mode) = &plugin.fail_mode {
                    object.push_str(&format!(",\"fail_mode\":{}", escape(mode)));
                }
                object.push('}');
                object
            })
            .collect();
        out.raw(key, format_args!("[{}]", plugins.join(",")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Config;

    #[test]
    fn client_lists_read_names_and_the_rule_spelling_of_names() {
        let client = ClientConfig {
            block: [
                "ads.example",
                " *.track.example ",
                "||Spy.Example^",
                "@@||ok.example^",
                "||prefix.example",
                "||x.example^$important",
                "/ads/",
            ]
            .map(String::from)
            .to_vec(),
            allow: [
                "safe.example",
                "@@||ok.example^",
                "||fine.example^",
                "@@/ok/",
            ]
            .map(String::from)
            .to_vec(),
            ..Default::default()
        };
        assert_eq!(
            client.blocked_domains().collect::<Vec<_>>(),
            ["ads.example", "track.example", "Spy.Example"],
            "차단 목록의 예외 표기, ^ 로 끝나지 않는 규칙, 수식어, 정규식은 도메인으로 읽지 않아야 합니다"
        );
        assert_eq!(
            client.allowed_domains().collect::<Vec<_>>(),
            ["safe.example", "ok.example", "fine.example"],
            "허용 목록은 예외 표기도 도메인으로 읽어야 합니다"
        );
    }

    #[test]
    fn wasm_plugins_accepts_paths_and_tables() {
        let cfg = Config::from_toml_str(
            "upstreams = [\"1.1.1.1\"]\n\
             wasm_plugins = [\n\
               \"a.wasm\",\n\
               { path = \"b.wasm\", name = \"guard\", fail_mode = \"open\" },\n\
             ]\n",
        )
        .unwrap();
        assert_eq!(cfg.wasm_plugins.len(), 2);
        assert_eq!(cfg.wasm_plugins[0].path, PathBuf::from("a.wasm"));
        assert_eq!(cfg.wasm_plugins[0].fail_mode, None);
        assert_eq!(cfg.wasm_plugins[1].name.as_deref(), Some("guard"));
        assert_eq!(cfg.wasm_plugins[1].fail_mode.as_deref(), Some("open"));
    }

    #[test]
    fn wasm_plugins_invalid_entries_rejected() {
        for text in [
            "wasm_plugins = [1]\n",
            "wasm_plugins = [\"\"]\n",
            "wasm_plugins = [{ name = \"x\" }]\n",
            "wasm_plugins = [{ path = \"a.wasm\", oops = 1 }]\n",
            "wasm_plugins = [{ path = \"a.wasm\", fail_mode = \"whatever\" }]\n",
        ] {
            assert!(
                Config::from_toml_str(&format!("upstreams = [\"1.1.1.1\"]\n{text}")).is_err(),
                "거부해야 함: {text:?}"
            );
        }
    }

    #[test]
    fn wasm_failure_modes_accept_only_current_spellings() {
        for mode in ["open", "closed-block", "closed-refuse"] {
            let text = format!("wasm_fail_mode = \"{mode}\"\n");
            assert!(Config::from_toml_str(&text).is_ok(), "mode={mode}");
        }
        for mode in ["closed", "closed_block", "closed_refuse", "block", "refuse"] {
            let text = format!("wasm_fail_mode = \"{mode}\"\n");
            assert!(Config::from_toml_str(&text).is_err(), "mode={mode}");
        }
    }

    #[test]
    fn dynamic_record_modes_accept_only_canonical_names() {
        for mode in ["random", "weighted", "round_robin", "failover"] {
            let value = if mode == "weighted" {
                "192.0.2.1|1"
            } else {
                "192.0.2.1"
            };
            let text = format!(
                "dynamic_records = [{{ name = \"pool.example\", mode = \"{mode}\", values = [\"{value}\"] }}]\n"
            );
            assert!(Config::from_toml_str(&text).is_ok(), "{mode}");
        }
        for removed_alias in ["roundrobin", "ifportup"] {
            let text = format!(
                "dynamic_records = [{{ name = \"pool.example\", mode = \"{removed_alias}\", values = [\"192.0.2.1\"] }}]\n"
            );
            assert!(Config::from_toml_str(&text).is_err(), "{removed_alias}");
        }
    }

    #[test]
    fn service_schedule_days_accept_only_canonical_names() {
        for day in ["sun", "mon", "tue", "wed", "thu", "fri", "sat", "all"] {
            let text = format!(
                "service_schedule = [{{ days = [\"{day}\"], start = \"08:00\", end = \"09:00\" }}]\n"
            );
            assert!(Config::from_toml_str(&text).is_ok(), "{day}");
        }
        for removed_alias in ["sunday", "monday", "daily", "everyday"] {
            let text = format!(
                "service_schedule = [{{ days = [\"{removed_alias}\"], start = \"08:00\", end = \"09:00\" }}]\n"
            );
            assert!(Config::from_toml_str(&text).is_err(), "{removed_alias}");
        }
    }

    #[test]
    fn a_schedule_time_out_of_range_is_refused() {
        for (start, end) in [
            ("24:00", "09:00"),
            ("08:60", "09:00"),
            ("08:00", "65535:65535"),
        ] {
            let text = format!(
                "service_schedule = [{{ days = [\"all\"], start = \"{start}\", end = \"{end}\" }}]\n"
            );
            assert!(Config::from_toml_str(&text).is_err(), "{start}-{end}");
        }
    }
}
