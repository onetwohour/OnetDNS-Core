//! Config structure and validation. Validation fails closed: risky combinations refuse to start
//! unless the operator opts in explicitly. Unknown and removed keys are refused rather than
//! ignored, so a typo cannot silently drop a setting.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use onetdns_core::{HttpsOrigin, IpNet, SecretString};

use onetdns_core::json::escape;

use crate::key::{Item, Kind, Problem, Shown};
use crate::keys::{Config, KEYS};
use crate::mode::Mode;

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
/// Every upstream adds work per query.
const MAX_UPSTREAMS_PER_RESOLVER: usize = 256;
const MAX_DYNAMIC_RECORD_VALUES: usize = 64;
/// Larger values are read as this cap rather than refused, since a released version accepted them.
const MAX_QUERYLOG_SIZE: usize = 1_000_000;
/// Below this, segments would be deleted about as fast as they fill.
const MIN_QUERYLOG_MAX_BYTES: u64 = 16 << 20;
/// Hard security limit on NSEC3 iterations the validator accepts.
const MAX_VALIDATOR_NSEC3_ITERATIONS: u16 = 150;
/// DNS-over-HTTP/3 servers used when no upstream is configured. Some networks intercept plain
/// UDP 53 and answer from their own resolver; encrypted transport on 443 cannot be intercepted
/// and the certificate proves the peer. Addresses are IP literals with a certificate name, so no
/// bootstrap is needed.
pub(crate) const DEFAULT_UPSTREAM_URLS: [&str; 2] = [
    "h3://1.1.1.1/dns-query#cloudflare-dns.com",
    "h3://1.0.0.1/dns-query#cloudflare-dns.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
/// Forward, recurse, or split by name.
pub enum BackendKind {
    #[default]
    Forward,

    /// Follows referrals from the root.
    Recurse,

    /// Forwards or recurses by name.
    Split,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
/// Which releases an update check offers.
pub enum UpdateChannel {
    #[default]
    Stable,

    /// Pre-releases as well as stable releases.
    Alpha,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Alpha => "alpha",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SplitTarget {
    #[default]
    Forward,
    Recurse,
}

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
pub enum BlockResponseKind {
    #[default]
    Nxdomain,
    ZeroIp,
    Refused,

    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CookieMode {
    Off,

    #[default]
    Lenient,

    Strict,
}

impl CookieMode {
    pub fn is_enabled(self) -> bool {
        !matches!(self, CookieMode::Off)
    }
    pub fn is_strict(self) -> bool {
        matches!(self, CookieMode::Strict)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
/// Applies only with an allow list; without one, every client is accepted.
pub enum AclUnlisted {
    #[default]
    Deny,
    /// Reveals nothing, not even that a server is there.
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpstreamStrategy {
    #[default]
    /// Prefers upstreams with better statistics.
    QueryStatistics,

    UserOrder,

    RoundRobin,

    /// Asks several at once and uses the first answer.
    Parallel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EcsMode {
    #[default]
    Off,

    /// Removes client subnet options that came with the query.
    Strip,

    Send,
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
    /// so the default stays.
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

/// Keeps the address, which diagnostics need; only the user name and password are hidden.
pub fn redact_url_credentials(input: &str) -> String {
    let Some(scheme_end) = input.find("://") else {
        return "<redacted-url>".to_string();
    };
    let authority_start = scheme_end + 3;
    let authority_end = input[authority_start..]
        .find(['/', '?', '#'])
        .map_or(input.len(), |offset| authority_start + offset);
    let authority = &input[authority_start..authority_end];
    let Some(at) = authority.rfind('@') else {
        return input.to_string();
    };
    let userinfo = &authority[..at];
    let Some(colon) = userinfo.find(':') else {
        return input.to_string();
    };

    let mut out = String::with_capacity(input.len().min(256));
    out.push_str(&input[..authority_start]);
    out.push_str(&userinfo[..colon]);
    out.push_str(":***@");
    out.push_str(&authority[at + 1..]);
    out.push_str(&input[authority_end..]);
    out
}

impl Config {
    /// Refuses unknown keys.
    pub fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        if s.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::Invalid(
                "The configuration file exceeds the size limit".into(),
            ));
        }
        let value = crate::toml::parse(s).map_err(ConfigError::Parse)?;
        let cfg = decode_config(&value)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Per-key differences between two config texts, shown by the dashboard before applying.
    pub fn diff_toml(
        current: &str,
        proposed: &str,
    ) -> Result<(Vec<String>, Vec<String>, Vec<String>), ConfigError> {
        Self::from_toml_str(proposed)?;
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
        let file = std::fs::File::open(path)
            .map_err(|e| ConfigError::Io(format!("{}: {e}", path.display())))?;
        let len = file
            .metadata()
            .map_err(|e| ConfigError::Io(format!("{}: {e}", path.display())))?
            .len();
        if len > MAX_CONFIG_BYTES {
            return Err(ConfigError::Invalid(
                "The configuration file exceeds the size limit".into(),
            ));
        }
        let mut bytes = Vec::with_capacity(len as usize);
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| ConfigError::Io(format!("{}: {e}", path.display())))?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::Invalid(
                "The configuration file exceeds the size limit".into(),
            ));
        }
        String::from_utf8(bytes)
            .map_err(|_| ConfigError::Parse("The configuration file is not valid UTF-8".into()))
    }

    /// Checks relations between values; formats were checked while parsing. Fails closed: not
    /// starting beats running with a dangerous config.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.check(&mut Vec::new())
    }

    /// Table names go into queries as written, so they take only the characters the store accepts;
    /// otherwise a value passing validation would fail on every zone load.
    fn check_authority_values(&self) -> Result<(), ConfigError> {
        let invalid = |message: String| Err(ConfigError::Invalid(message));
        for (key, table) in [
            ("zones_db_table", &self.zones_db_table),
            ("zones_sql_table", &self.zones_sql_table),
        ] {
            if table.is_empty()
                || !table
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
            {
                return invalid(format!(
                    "{key} needs a table name made of letters, digits, underscores, and dots: {table:?}"
                ));
            }
        }
        if self.zones_etcd_prefix.is_empty() {
            return invalid(
                "zones_etcd_prefix cannot be empty; an empty prefix would read every etcd key as a zone"
                    .into(),
            );
        }
        if self
            .zones_lmdb
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return invalid("zones_lmdb cannot be an empty path".into());
        }
        if self.zones_etcd_user.is_some() != self.zones_etcd_password.is_some() {
            return invalid("Set both zones_etcd_user and zones_etcd_password, or neither".into());
        }
        if let Some(name) = &self.catalog_serve {
            if !valid_dns_name(name) {
                return invalid(format!("catalog_serve needs a valid DNS name: {name:?}"));
            }
        }
        let mut key_names = std::collections::HashSet::new();
        for key in &self.tsig_keys {
            let name = key.name.trim().trim_end_matches('.').to_ascii_lowercase();
            if !key_names.insert(name.clone()) {
                return invalid(format!("The same TSIG key name is set twice: {name}"));
            }
        }
        for (index, rule) in self.update_policy.iter().enumerate() {
            let identity = rule.identity.trim_end_matches('.').to_ascii_lowercase();
            if identity != "*" && !key_names.contains(&identity) {
                return invalid(format!(
                    "update_policy[{index}] identity '{}' is not in [[tsig_keys]]",
                    rule.identity
                ));
            }
        }
        if self.zonemd_reject_absence && !self.zonemd_check {
            return invalid(
                "zonemd_reject_absence can be turned on only while zonemd_check is on; turn on zonemd_check first"
                    .into(),
            );
        }
        Ok(())
    }

    /// Forwarding, listener and ACME values that would be stored but could not work; kept, they
    /// would leave the default behavior running or fail only when turned on.
    fn check_protocol_values(&self) -> Result<(), ConfigError> {
        let invalid = |message: String| Err(ConfigError::Invalid(message));
        if self.edns_tcp_keepalive_secs > 6_553 {
            return invalid(
                "edns_tcp_keepalive_secs must be at most 6553 seconds; the EDNS TCP keepalive option is a 16-bit value in units of 100 ms"
                    .into(),
            );
        }
        if self.ecs_mode == EcsMode::Send && self.ecs_custom_ip.is_none() {
            return invalid(
                "When ecs_mode is send, set the subnet to send upstream in ecs_custom_ip".into(),
            );
        }
        if !valid_doh_path(&self.doh_path) {
            return invalid(format!(
                "doh_path must start with / and contain no spaces, ?, or #: {:?}",
                self.doh_path
            ));
        }
        if self.odoh_target && self.listen_doh.is_empty() {
            return invalid(
                "odoh_target needs a DoH listener in listen_doh; Oblivious DoH is served there"
                    .into(),
            );
        }
        if !self.odoh_proxy_targets.is_empty() && self.listen_doh.is_empty() {
            return invalid(
                "odoh_proxy_targets needs a DoH listener in listen_doh; the Oblivious DoH proxy runs there"
                    .into(),
            );
        }
        if self.ohttp_gateway && self.listen_doh.is_empty() {
            return invalid(
                "ohttp_gateway needs a DoH listener in listen_doh; the Oblivious HTTP gateway runs there"
                    .into(),
            );
        }
        if !self.ohttp_relays.is_empty() && self.listen_doh.is_empty() {
            return invalid(
                "ohttp_relays needs a DoH listener in listen_doh; the Oblivious HTTP relay runs there"
                    .into(),
            );
        }
        let doh_prefix = self.doh_path.trim_end_matches('/');
        for (index, relay) in self.ohttp_relays.iter().enumerate() {
            let path = relay.path.as_str();
            // Paths the DoH listener already answers: DoH with or without a client ID, and the
            // gateway and ODoH key configurations.
            let taken = path == self.doh_path
                || path
                    .strip_prefix(doh_prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
                || matches!(
                    path,
                    "/.well-known/ohttp-gateway" | "/.well-known/odohconfigs"
                );
            if !valid_doh_path(path) || taken {
                return invalid(format!(
                    "ohttp_relays[{index}].path needs a path starting with / that the DoH listener does not already serve: {path:?}"
                ));
            }
            if self.ohttp_relays[..index]
                .iter()
                .any(|earlier| earlier.path == path)
            {
                return invalid(format!("ohttp_relays lists the path {path:?} twice"));
            }
            if !valid_odoh_proxy_target(&relay.gateway) {
                return invalid(format!(
                    "ohttp_relays[{index}].gateway needs https://host[:port]/path[#sni] with the gateway's path: {:?}",
                    relay.gateway
                ));
            }
        }
        for (index, target) in self.odoh_proxy_targets.iter().enumerate() {
            if !valid_odoh_proxy_target(target) {
                return invalid(format!(
                    "odoh_proxy_targets needs https://host[:port]/path[#sni] with the target's path: {target:?}"
                ));
            }
            if self.odoh_proxy_targets[..index]
                .iter()
                .any(|earlier| earlier.eq_ignore_ascii_case(target))
            {
                return invalid(format!("odoh_proxy_targets lists {target:?} twice"));
            }
        }
        if !valid_dns_name(&self.dnscrypt_provider_name) {
            return invalid(format!(
                "dnscrypt_provider_name needs a valid DNS name such as 2.dnscrypt-cert.example.com: {:?}",
                self.dnscrypt_provider_name
            ));
        }
        validate_acme_request(
            self.acme_directory_url.as_deref(),
            &self.acme_domains,
            self.acme_contact_email.as_deref(),
            &self.acme_challenge,
        )
        .map_err(ConfigError::Invalid)?;
        for (key, path) in [
            ("acme_account_key_file", &self.acme_account_key_file),
            ("acme_cert_file", &self.acme_cert_file),
            ("acme_key_file", &self.acme_key_file),
        ] {
            if path.as_deref().is_some_and(|p| p.trim().is_empty()) {
                return invalid(format!(
                    "{key} cannot be an empty path; remove the setting if you do not use it"
                ));
            }
        }
        if self.acme_cert_file.is_some() != self.acme_key_file.is_some() {
            return invalid("Set both acme_cert_file and acme_key_file, or neither".into());
        }
        Ok(())
    }

    /// A forwarding upstream the proxy cannot carry is refused rather than sent around it, since
    /// the proxy is there to hide where queries go.
    fn check_upstream_proxy(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        let invalid = |message: String| Err(ConfigError::Invalid(message));
        let username = self.upstream_proxy_username.as_deref();
        let password = self.upstream_proxy_password.as_deref();
        if username.is_some() != password.is_some() {
            return invalid(
                "Set `upstream_proxy_username` and `upstream_proxy_password` together".into(),
            );
        }
        for (key, value) in [
            ("upstream_proxy_username", username),
            ("upstream_proxy_password", password),
        ] {
            if value.is_some_and(|value| !(1..=255).contains(&value.len())) {
                return invalid(format!(
                    "`{key}` must be 1 to 255 bytes, the most SOCKS5 can carry"
                ));
            }
        }
        if self.upstream_proxy.is_none() {
            if username.is_some() {
                soft.push("`upstream_proxy_username` and `upstream_proxy_password` are used only with `upstream_proxy`, which is not set".into());
            }
            return Ok(());
        }
        if self.backend == BackendKind::Recurse {
            return invalid("`upstream_proxy` carries forwarded queries, but `backend = \"recurse\"` does not forward, so queries would leave without the proxy; remove `upstream_proxy` or use the forward backend".into());
        }
        if !self.upstreams.is_empty() {
            return invalid("`upstream_proxy` carries only tls:// and https:// upstreams, and `upstreams` lists plain DNS servers, which would bypass the proxy; list the servers in `upstream_urls` as tls:// or https://".into());
        }
        let urls = self
            .upstream_urls
            .iter()
            .map(|url| ("upstream_urls".to_string(), url))
            .chain(
                self.fallback_upstreams
                    .iter()
                    .map(|url| ("fallback_upstreams".to_string(), url)),
            )
            .chain(self.clients.iter().flat_map(|client| {
                client
                    .upstreams
                    .iter()
                    .map(|url| (format!("upstreams of client '{}'", client.name), url))
            }));
        for (label, url) in urls {
            let scheme = url
                .trim()
                .split_once("://")
                .map(|(scheme, _)| scheme.to_ascii_lowercase());
            match scheme.as_deref() {
                Some("tls" | "https") => {}
                Some("sdns") => {
                    return invalid(format!(
                        "{label} has a DNSCrypt server, but DNSCrypt runs over UDP and cannot go through `upstream_proxy`; use tls:// or https://"
                    ));
                }
                Some("odoh" | "ohttp") => {
                    return invalid(format!(
                        "{label} has {url}, but Oblivious DoH and Oblivious HTTP upstreams cannot go through `upstream_proxy`; use tls:// or https://"
                    ));
                }
                Some("quic" | "h3") => {
                    return invalid(format!(
                        "{label} has {url}, but QUIC cannot go through `upstream_proxy`: SOCKS5 carries only TCP, and proxying QUIC over HTTP/3 (CONNECT-UDP) is not supported; use tls:// or https://"
                    ));
                }
                _ => {
                    return invalid(format!(
                        "{label} has {url}, which is plain DNS and cannot go through `upstream_proxy`; use tls:// or https://"
                    ));
                }
            }
        }
        if self.backend == BackendKind::Split {
            soft.push("With `backend = \"split\"`, names resolved by recursion are looked up directly from this server, not through `upstream_proxy`".into());
        }
        if self.tls_revocation != "off" {
            soft.push("Certificate revocation checks set by `tls_revocation` connect to OCSP and CRL servers directly, not through `upstream_proxy`, which shows those servers which upstream certificates this server checks".into());
        }
        Ok(())
    }

    /// Checked even with the service off, so turning it on cannot keep the server from starting.
    /// Subnet and range checks that combine values are left to service startup.
    fn check_edge_service_values(&self) -> Result<(), ConfigError> {
        let invalid = |message: String| Err(ConfigError::Invalid(message));
        if !self.dhcp_local_domain.is_empty() && !valid_dns_name(&self.dhcp_local_domain) {
            return invalid(format!(
                "dhcp_local_domain needs a valid DNS name: {}",
                self.dhcp_local_domain
            ));
        }
        if let Some(server) = &self.dhcp_tftp_server {
            if server.parse::<std::net::Ipv4Addr>().is_err() {
                return invalid(format!("dhcp_tftp_server needs an IPv4 address: {server}"));
            }
        }
        if let Some(file) = &self.dhcp_boot_file {
            if file.is_empty() || file.len() > 255 || file.bytes().any(|b| b == 0) {
                return invalid(
                    "dhcp_boot_file must be a 1 to 255 byte name that fits in one DHCP option"
                        .into(),
                );
            }
        }
        for server in &self.dhcp6_dns {
            if server.parse::<std::net::Ipv6Addr>().is_err() {
                return invalid(format!(
                    "dhcp6_dns entries must be IPv6 addresses: {server}"
                ));
            }
        }
        for server in &self.ra_dns {
            if server.parse::<std::net::Ipv6Addr>().is_err() {
                return invalid(format!("ra_dns entries must be IPv6 addresses: {server}"));
            }
        }
        // With the other options, 64 servers still fit an advertisement in the IPv6 minimum MTU.
        if self.ra_dns.len() > 64 {
            return invalid("ra_dns holds at most 64 addresses".into());
        }
        if let Some(prefix) = &self.ra_prefix {
            let parsed = prefix.split_once('/').and_then(|(address, length)| {
                let address = address.trim().parse::<std::net::Ipv6Addr>().ok()?;
                let length = length.trim().parse::<u8>().ok().filter(|l| *l <= 128)?;
                Some((address, length))
            });
            let Some((address, length)) = parsed else {
                return invalid(format!(
                    "ra_prefix needs an IPv6 address and prefix length, such as fd00:1::/64: {prefix}"
                ));
            };
            let host_bits = u128::from(address)
                .checked_shl(u32::from(length))
                .unwrap_or(0);
            if address.is_unspecified() || host_bits != 0 {
                return invalid(format!(
                    "ra_prefix must be a network address with every bit after the prefix length set to 0: {prefix}"
                ));
            }
        }
        if !(4..=1_800).contains(&self.ra_interval) {
            return invalid(
                "ra_interval must be within the RFC 4861 router advertisement range of 4 to 1800 seconds".into(),
            );
        }
        let lifetime = u64::from(self.ra_router_lifetime);
        if lifetime != 0 && !(self.ra_interval..=9_000).contains(&lifetime) {
            return invalid(
                "ra_router_lifetime must be 0, or at least ra_interval and at most 9000 seconds; if it is shorter than the advertisement interval, the default route disappears before the next advertisement"
                    .into(),
            );
        }
        if self.ra_mtu != 0 && self.ra_mtu < 1_280 {
            return invalid("ra_mtu must be 0 or at least 1280, the IPv6 minimum MTU".into());
        }
        Ok(())
    }

    /// Settings that will not work under current conditions, and risky choices. Not refused: the
    /// operator decides. Shown in the startup log and the dashboard.
    pub fn advisories(&self) -> Vec<String> {
        let mut out = Vec::new();
        let _ = self.check(&mut out);
        out
    }

    /// Entries the query log keeps in memory.
    pub fn querylog_capacity(&self) -> usize {
        self.querylog_size.clamp(1, MAX_QUERYLOG_SIZE)
    }

    /// The most the query log directory may hold.
    pub fn querylog_store_bytes(&self) -> u64 {
        self.querylog_max_bytes.max(MIN_QUERYLOG_MAX_BYTES)
    }

    /// The AD bit set by an upstream is never trusted: recursion validates along referrals, and
    /// forwarding builds the chain by asking upstreams for DNSKEY and DS. Everything reporting
    /// validation as on must use this, or operators would trust unvalidated answers.
    pub fn dnssec_validation_active(&self) -> bool {
        self.dnssec
    }

    /// Refuses only values that are wrong in themselves; settings that will not work under current
    /// conditions go to `soft`.
    fn check(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        for (key, value, max) in [
            (
                "anonymize_client_ip_v4_prefix",
                self.anonymize_client_ip_v4_prefix,
                31,
            ),
            (
                "anonymize_client_ip_v6_prefix",
                self.anonymize_client_ip_v6_prefix,
                64,
            ),
        ] {
            if value > max {
                return Err(ConfigError::Invalid(format!(
                    "Set `{key}` to a value from 0 to {max}"
                )));
            }
        }
        if matches!(self.backend, BackendKind::Forward | BackendKind::Split)
            && self.upstreams.is_empty()
            && self.upstream_urls.is_empty()
        {
            return Err(ConfigError::Invalid(
                "Queries are set to be forwarded to upstream DNS servers, but no server address is set; add at least one to `upstreams` or `upstream_urls`".into(),
            ));
        }
        if !matches!(self.backend, BackendKind::Split)
            && (!self.local_a.is_empty()
                || !self.local_aaaa.is_empty()
                || !self.split_recurse.is_empty()
                || !self.split_forward.is_empty())
        {
            soft.push("`local_a`, `local_aaaa`, `split_recurse`, and `split_forward` work only with the split backend; set `backend = \"split\"` or remove those settings".into(),);
        }
        if self.cookies.is_strict() && self.do_udp && !self.do_tcp && !self.listen.is_empty() {
            soft.push("`cookies = \"strict\"` sends UDP queries without a cookie to TCP, but `do_tcp` is off, so clients that send no cookie get no answer on `listen`; turn on `do_tcp` or set `cookies = \"lenient\"`".into());
        }
        match (self.run_as_user.as_deref(), self.run_as_group.as_deref()) {
            (None, Some(_)) => {
                soft.push("`run_as_group` also needs `run_as_user`".into());
            }
            (Some(user), group) => {
                let user = user.trim();
                if user.is_empty() {
                    return Err(ConfigError::Invalid(
                        "Set `run_as_user` to the user that should run the server".into(),
                    ));
                }
                if user.eq_ignore_ascii_case("root") || user.parse::<u32>() == Ok(0) {
                    return Err(ConfigError::Invalid(
                        "Set `run_as_user` to a user other than root".into(),
                    ));
                }
                if let Some(group) = group {
                    let group = group.trim();
                    if group.is_empty() {
                        return Err(ConfigError::Invalid(
                            "Set `run_as_group` to the group that should run the server".into(),
                        ));
                    }
                    if group.eq_ignore_ascii_case("root") || group.parse::<u32>() == Ok(0) {
                        return Err(ConfigError::Invalid(
                            "Set `run_as_group` to a group other than root".into(),
                        ));
                    }
                }
                if !cfg!(target_os = "linux") {
                    soft.push("`run_as_user` and `run_as_group` work only on Linux; on this operating system the server keeps running as the current account".into());
                }
            }
            (None, None) => {}
        }
        if !self.recurse_allow_answers.is_empty() && self.recurse_deny_answers.is_empty() {
            soft.push("`recurse_allow_answers` lists exceptions to `recurse_deny_answers`; the deny list is empty, so it has no effect".into());
        }
        if self.acl_unlisted == AclUnlisted::Drop && self.acl_default_allow() {
            soft.push("`acl_unlisted = \"drop\"` applies to clients outside `acl_allow` and `acl_allow_ids`; both are empty, so every client is allowed and nothing is dropped".into());
        }
        if self.querylog_size > MAX_QUERYLOG_SIZE {
            soft.push(format!(
                "`querylog_size` is above {MAX_QUERYLOG_SIZE}; the query log keeps the newest {MAX_QUERYLOG_SIZE} entries"
            ));
        }
        if self.querylog_max_bytes < MIN_QUERYLOG_MAX_BYTES {
            soft.push(format!(
                "`querylog_max_bytes` is below {MIN_QUERYLOG_MAX_BYTES}; the query log directory may hold {MIN_QUERYLOG_MAX_BYTES} bytes"
            ));
        }
        for (key, name) in [
            ("ipset_name_v4", &self.ipset_name_v4),
            ("ipset_name_v6", &self.ipset_name_v6),
        ] {
            if let Some(name) = name {
                // ipset refuses longer names and reads a leading `-` as an option.
                if name.is_empty() || name.len() > 31 || name.starts_with('-') {
                    soft.push(format!(
                        "`{key}` must be a set name of 1 to 31 bytes that does not start with `-`; ipset refuses {name:?}, so no addresses are added"
                    ));
                }
            }
        }
        let ipset_named = self.ipset_name_v4.is_some() || self.ipset_name_v6.is_some();
        if ipset_named == self.ipset_domains.is_empty() {
            soft.push(
                "ipset needs `ipset_name_v4` or `ipset_name_v6` together with `ipset_domains`"
                    .into(),
            );
        } else if ipset_named && !cfg!(target_os = "linux") {
            soft.push("ipset works only on Linux; on this operating system answer addresses are not added to address sets".into());
        }
        if self.min_ttl > self.max_ttl {
            return Err(ConfigError::Invalid(
                "The minimum TTL cannot be greater than the maximum TTL".into(),
            ));
        }
        if self.val_nsec3_max_iterations > MAX_VALIDATOR_NSEC3_ITERATIONS {
            return Err(ConfigError::Invalid(format!(
                "`val_nsec3_max_iterations` must be at most {MAX_VALIDATOR_NSEC3_ITERATIONS} to prevent CPU exhaustion"
            )));
        }
        if !(512..=4096).contains(&self.edns_buffer_size) {
            return Err(ConfigError::Invalid(format!(
                "edns_buffer_size must be within 512..=4096 (got {})",
                self.edns_buffer_size
            )));
        }
        if !(1..=u64::from(u32::MAX)).contains(&self.dhcp_lease_secs) {
            return Err(ConfigError::Invalid(
                "`dhcp_lease_secs` must be within 1..=4294967295 seconds, the range the DHCP wire format can carry"
                    .into(),
            ));
        }
        self.check_edge_service_values()?;
        self.check_protocol_values()?;
        self.check_authority_values()?;
        self.check_upstream_proxy(soft)?;
        if !(1..=3_600).contains(&self.query_timeout_secs) {
            return Err(ConfigError::Invalid(
                "Set `query_timeout_secs` between 1 and 3,600 seconds".into(),
            ));
        }
        if self.serve_stale_secs > 31_536_000 {
            return Err(ConfigError::Invalid(
                "Set `serve_stale_secs` to at most 31,536,000 seconds (1 year)".into(),
            ));
        }
        if self.serve_expired_client_timeout_ms > 3_600_000 {
            return Err(ConfigError::Invalid(
                "Set `serve_expired_client_timeout_ms` to at most 3,600,000 milliseconds (1 hour)"
                    .into(),
            ));
        }
        if self.prefetch && !(1..=3_600).contains(&self.prefetch_interval_secs) {
            return Err(ConfigError::Invalid(
                "With prefetch on, set `prefetch_interval_secs` between 1 and 3,600 seconds".into(),
            ));
        }
        let response_cache_available =
            self.cache_enabled && self.max_ttl > 0 && self.cache_size > 0;
        if self.prefetch && !response_cache_available {
            soft.push("`prefetch` needs an enabled response cache with a TTL above 0".into());
        }
        if self.serve_stale_secs > 0 && !response_cache_available {
            soft.push(
                "`serve_stale_secs` needs an enabled response cache with a TTL above 0".into(),
            );
        }
        if !(10..=99).contains(&self.prefetch_ttl_pct) {
            return Err(ConfigError::Invalid(
                "Set `prefetch_ttl_pct` between 10 and 99".into(),
            ));
        }
        if (self.aggressive_nsec || self.harden_below_nxdomain)
            && !(self.dnssec && self.backend != BackendKind::Forward)
        {
            soft.push(
                "`aggressive_nsec` and `harden_below_nxdomain` work only with recursive or split resolution using local DNSSEC validation; they have no effect with the current settings"
                    .into(),
            );
        }

        if self.recurse_opportunistic_encryption && self.backend == BackendKind::Forward {
            soft.push(
                "`recurse_opportunistic_encryption` works only with recursive or split resolution; it has no effect with forwarding"
                    .into(),
            );
        }

        if self.dnssec
            && self.backend == BackendKind::Forward
            && self.val_nsec3_max_iterations != 150
        {
            soft.push(
                "`val_nsec3_max_iterations` works only with recursive or split resolution; validation in forwarding mode uses a limit of 150 iterations"
                    .into(),
            );
        }

        if self.mixes_plain_and_encrypted_upstreams() {
            soft.push(
                "Both encrypted and plain upstream DNS servers are set. Upstreams are chosen by round-trip time, so the plain ones almost always win and most queries actually leave unencrypted. To use encryption only, empty `upstreams` and remove the `udp://` and `tcp://` entries from `upstream_urls`"
                    .into(),
            );
        }

        if self.dnssec_anchor_file.is_some() && !self.dnssec_validation_active() {
            soft.push(
                "`dnssec_anchor_file` needs `dnssec` turned on; it has no effect with the current settings"
                    .into(),
            );
        }

        let reject_upstream_count = |label: &str, count: usize| -> Result<(), ConfigError> {
            if count > MAX_UPSTREAMS_PER_RESOLVER {
                return Err(ConfigError::Invalid(format!(
                    "{label} can have at most {MAX_UPSTREAMS_PER_RESOLVER} upstream DNS servers; {count} are set"
                )));
            }
            Ok(())
        };
        reject_upstream_count(
            "default forwarding path",
            self.upstreams
                .len()
                .saturating_add(self.upstream_urls.len()),
        )?;
        reject_upstream_count(
            "fallback forwarding path used when the default path fails",
            self.fallback_upstreams.len(),
        )?;
        reject_upstream_count(
            "address lookup path for encrypted DNS servers",
            self.bootstrap.len(),
        )?;
        reject_upstream_count("root DNS server list", self.root_hints.len())?;
        for zone in &self.stub_zones {
            reject_upstream_count(&format!("stub zone '{}'", zone.suffix), zone.servers.len())?;
        }
        for client in &self.clients {
            reject_upstream_count(
                &format!("dedicated forwarding path of client '{}'", client.name),
                client.upstreams.len(),
            )?;
        }
        if let Some(record) = self
            .dynamic_records
            .iter()
            .find(|record| record.values.len() > MAX_DYNAMIC_RECORD_VALUES)
        {
            return Err(ConfigError::Invalid(format!(
                "Dynamic record '{}' can have at most {MAX_DYNAMIC_RECORD_VALUES} values; {} are set",
                record.name,
                record.values.len()
            )));
        }
        for (index, rule) in self.update_policy.iter().enumerate() {
            validate_update_policy_values(
                index,
                &rule.action,
                &rule.identity,
                &rule.name,
                rule.types.iter().map(String::as_str),
            )?;
        }
        if self.neg_min_ttl > self.neg_max_ttl {
            return Err(ConfigError::Invalid(
                "The minimum negative-response TTL cannot be greater than the maximum negative-response TTL".into(),
            ));
        }

        if self.block_response == BlockResponseKind::Custom
            && self.block_ipv4.is_none()
            && self.block_ipv6.is_none()
        {
            soft.push("With the custom block response, set `block_ipv4` or `block_ipv6`; until then blocked names are answered with NXDOMAIN".into(),);
        }

        if let Some(z) = self.stub_zones.iter().find(|z| z.servers.is_empty()) {
            return Err(ConfigError::Invalid(format!(
                "Add at least one DNS server to the `servers` list of stub zone '{}'",
                z.suffix
            )));
        }

        if let Some(c) = self.clients.iter().find(|c| {
            !c.upstreams.is_empty()
                && c.ids.is_empty()
                && c.client_ids.is_empty()
                && c.mac.is_empty()
        }) {
            return Err(ConfigError::Invalid(format!(
                "Client '{}' has dedicated upstream DNS servers but nothing to match it by; set at least one of `ids`, `client_ids`, or `mac`",
                c.name
            )));
        }
        if self.listen.is_empty()
            && self.listen_dot.is_empty()
            && self.listen_doh.is_empty()
            && self.listen_doq.is_empty()
            && self.listen_doh3.is_empty()
            && self.listen_dnscrypt.is_empty()
        {
            soft.push("There are no listening addresses, so no queries are received".into());
        }

        if !self.ddr_name.is_empty() {
            // Advertising without encrypted listeners sends clients to an upgrade they cannot
            // reach.
            if !self.tls_enabled() {
                return Err(ConfigError::Invalid(
                    "ddr_name is set but there is no encrypted listening address to announce; open at least one of listen_dot, listen_doh, listen_doq, or listen_doh3".into(),
                ));
            }
            if !valid_dns_name(&self.ddr_name) {
                return Err(ConfigError::Invalid(format!(
                    "ddr_name '{}' is not a valid DNS name",
                    self.ddr_name
                )));
            }
        }

        for name in &self.domain_insecure {
            let trimmed = name.trim();
            if trimmed != "." && !valid_dns_name(trimmed) {
                return Err(ConfigError::Invalid(format!(
                    "'{name}' in domain_insecure is not a valid DNS name"
                )));
            }
        }
        for name in &self.rebind_allow {
            let trimmed = name.trim();
            if !valid_dns_name(trimmed.strip_prefix("*.").unwrap_or(trimmed)) {
                return Err(ConfigError::Invalid(format!(
                    "'{name}' in rebind_allow is not a valid DNS name"
                )));
            }
        }
        for (key, value) in [
            ("nsid", &self.nsid),
            ("identity", &self.identity),
            ("version", &self.version),
        ] {
            if value.as_ref().is_some_and(|text| text.len() > 255) {
                return Err(ConfigError::Invalid(format!(
                    "{key} cannot exceed 255 bytes; the server name and version are sent in a single TXT string"
                )));
            }
        }
        if !(1..=127).contains(&self.name_ratelimit_labels) {
            return Err(ConfigError::Invalid(
                "name_ratelimit_labels must be between 1 and 127".into(),
            ));
        }
        for (key, urls) in [
            ("blocklist_urls", &self.blocklist_urls),
            ("rpz_urls", &self.rpz_urls),
        ] {
            if let Some(url) = urls.iter().find(|url| !valid_http_url(url)) {
                return Err(ConfigError::Invalid(format!(
                    "'{url}' in {key} must be an http:// or https:// URL"
                )));
            }
        }
        if !self.do_ip4 && !self.do_ip6 {
            return Err(ConfigError::Invalid(
                "With both do_ip4 and do_ip6 off, there is no address to send recursive queries from".into(),
            ));
        }
        if self.prefer_ip4 && self.prefer_ip6 {
            return Err(ConfigError::Invalid(
                "prefer_ip4 and prefer_ip6 cannot both be on".into(),
            ));
        }
        let mut split_names = std::collections::HashSet::new();
        for (key, names) in [
            ("split_recurse", &self.split_recurse),
            ("split_forward", &self.split_forward),
        ] {
            for name in names {
                let Some(normalized) = normalized_dns_name(name) else {
                    return Err(ConfigError::Invalid(format!(
                        "'{name}' in {key} is not a valid DNS name"
                    )));
                };
                if key == "split_recurse" {
                    split_names.insert(normalized);
                } else if split_names.contains(&normalized) {
                    return Err(ConfigError::Invalid(format!(
                        "'{name}' cannot be in both split_recurse and split_forward"
                    )));
                }
            }
        }
        let mut local_names: Vec<(String, Vec<&String>)> = vec![
            (
                "local_a".into(),
                self.local_a.iter().map(|(name, _)| name).collect(),
            ),
            (
                "local_aaaa".into(),
                self.local_aaaa.iter().map(|(name, _)| name).collect(),
            ),
        ];
        for (index, view) in self.views.iter().enumerate() {
            local_names.push((
                format!("views[{index}].local_a"),
                view.local_a.iter().map(|(name, _)| name).collect(),
            ));
            local_names.push((
                format!("views[{index}].local_aaaa"),
                view.local_aaaa.iter().map(|(name, _)| name).collect(),
            ));
        }
        let mut zone_names = std::collections::HashSet::new();
        for (index, zone) in self.local_zones.iter().enumerate() {
            let normalized = if zone.name.trim() == "." {
                Some(String::new())
            } else {
                normalized_dns_name(&zone.name)
            };
            let Some(normalized) = normalized else {
                return Err(ConfigError::Invalid(format!(
                    "local_zones[{index}].name '{}' is not a valid DNS name",
                    zone.name
                )));
            };
            if !zone_names.insert(normalized) {
                return Err(ConfigError::Invalid(format!(
                    "Zone '{}' appears twice in local_zones; a zone can have only one kind",
                    zone.name
                )));
            }
            if !zone.records.is_empty()
                && !matches!(zone.kind, LocalZoneKind::Static | LocalZoneKind::Redirect)
            {
                return Err(ConfigError::Invalid(format!(
                    "local_zones[{index}].records is used only when kind is static or redirect"
                )));
            }
            zone.answers()
                .map_err(|error| ConfigError::Invalid(format!("local_zones[{index}].{error}")))?;
        }
        for (key, names) in local_names {
            let mut seen = std::collections::HashSet::new();
            for name in names {
                let Some(normalized) = normalized_dns_name(name) else {
                    return Err(ConfigError::Invalid(format!(
                        "'{name}' in {key} is not a valid DNS name"
                    )));
                };
                if !seen.insert(normalized) {
                    return Err(ConfigError::Invalid(format!(
                        "'{name}' appears twice in {key}"
                    )));
                }
            }
        }
        if self.cachedb_redis_port == 0 {
            return Err(ConfigError::Invalid(
                "cachedb_redis_port must be between 1 and 65535".into(),
            ));
        }
        if self.cachedb_redis_host.is_some() && self.cachedb_redis_secret.len() < 32 {
            return Err(ConfigError::Invalid(
                "With a shared Redis cache, set `cachedb_redis_secret` to at least 32 bytes".into(),
            ));
        }
        if self.cachedb_redis_username.is_some() && self.cachedb_redis_password.is_none() {
            return Err(ConfigError::Invalid(
                "Set `cachedb_redis_password` together with `cachedb_redis_username`".into(),
            ));
        }
        if self.cachedb_redis_tls_ca.is_some() && !self.cachedb_redis_tls {
            return Err(ConfigError::Invalid(
                "Set `cachedb_redis_tls = true` to use `cachedb_redis_tls_ca`".into(),
            ));
        }
        for (index, rewrite) in self.rewrites.iter().enumerate() {
            let answer = rewrite.answer.trim();
            if answer.parse::<IpAddr>().is_err() && !valid_dns_name(answer) {
                return Err(ConfigError::Invalid(format!(
                    "rewrites[{index}].answer needs an IP address or DNS name: '{answer}'"
                )));
            }
        }

        let listeners: Vec<SocketAddr> = self
            .listen
            .iter()
            .chain(self.listen_dot.iter())
            .chain(self.listen_doh.iter())
            .chain(self.listen_doq.iter())
            .chain(self.listen_doh3.iter())
            .chain(self.listen_dnscrypt.iter())
            .copied()
            .collect();
        let reject_loop = |label: &str, target: SocketAddr| -> Result<(), ConfigError> {
            if listener_conflicts(&listeners, target) {
                return Err(ConfigError::Invalid(format!(
                    "{label}={target} points back to this server's own DNS listening address, which would create a query loop"
                )));
            }
            Ok(())
        };
        for ip in &self.upstreams {
            reject_loop("default upstream DNS server", SocketAddr::new(*ip, 53))?;
        }
        for ip in &self.bootstrap {
            reject_loop(
                "address lookup server for encrypted DNS",
                SocketAddr::new(*ip, 53),
            )?;
        }
        for ip in &self.root_hints {
            reject_loop("root DNS server", SocketAddr::new(*ip, 53))?;
        }
        for raw in &self.fallback_upstreams {
            for target in numeric_upstream_endpoints(raw) {
                reject_loop("fallback upstream DNS server", target)?;
            }
        }
        for raw in &self.upstream_urls {
            for target in numeric_upstream_endpoints(raw) {
                reject_loop("encrypted upstream DNS server", target)?;
            }
        }
        for zone in &self.stub_zones {
            for raw in &zone.servers {
                for target in numeric_upstream_endpoints(raw) {
                    reject_loop(&format!("stub zone '{}'", zone.suffix), target)?;
                }
            }
        }
        for client in &self.clients {
            for raw in &client.upstreams {
                for target in numeric_upstream_endpoints(raw) {
                    reject_loop(
                        &format!("dedicated upstream DNS server of client '{}'", client.name),
                        target,
                    )?;
                }
            }
        }
        let configured_tsig_keys: std::collections::HashSet<String> = self
            .tsig_keys
            .iter()
            .map(|key| key.name.trim().trim_end_matches('.').to_ascii_lowercase())
            .collect();
        let mut notify_addresses = std::collections::HashSet::new();
        for target in &self.notify {
            if target.address.port() == 0 {
                return Err(ConfigError::Invalid(
                    "A notify target port cannot be 0".into(),
                ));
            }
            reject_loop("NOTIFY target", target.address)?;
            if !notify_addresses.insert(target.address) {
                return Err(ConfigError::Invalid(format!(
                    "The same NOTIFY target is set twice: {}",
                    target.address
                )));
            }
            if let Some(key) = &target.tsig_key {
                let key = key.trim().trim_end_matches('.').to_ascii_lowercase();
                if !configured_tsig_keys.contains(&key) {
                    return Err(ConfigError::Invalid(format!(
                        "TSIG key '{key}' given for NOTIFY target '{}' is not in `[[tsig_keys]]`",
                        target.address
                    )));
                }
            }
        }
        let mut zone_origins = std::collections::HashMap::<String, &'static str>::new();
        let normalize_origin = |origin: &str| {
            let normalized = origin.trim().trim_end_matches('.').to_ascii_lowercase();
            if normalized.is_empty() {
                ".".to_string()
            } else {
                normalized
            }
        };
        let mut zone_files = std::collections::HashMap::<PathBuf, String>::new();
        for zone in &self.zones {
            if zone.origin.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "Enter the DNS zone name (`origin`) in the `zones` entry".into(),
                ));
            }
            if !zone.dnssec_algorithm.is_empty()
                && !matches!(zone.dnssec_algorithm.as_str(), "ecdsap256" | "ed25519")
            {
                return Err(ConfigError::Invalid(format!(
                    "`dnssec_algorithm` for DNS zone '{}' must be `ecdsap256` or `ed25519`; got: {}",
                    zone.origin, zone.dnssec_algorithm
                )));
            }
            if zone.dnssec_nsec3_iterations != 0 {
                soft.push(format!(
                    "Set `dnssec_nsec3_iterations` for DNS zone '{}' to 0 per RFC 9276",
                    zone.origin
                ));
            }
            let origin = normalize_origin(&zone.origin);
            if let Some(path) = &zone.file {
                if let Some(previous) = zone_files.insert(path.clone(), origin.clone()) {
                    return Err(ConfigError::Invalid(format!(
                        "Zones {previous} and {origin} use the same file: {}",
                        path.display()
                    )));
                }
            }
            if zone_origins.insert(origin.clone(), "zones").is_some() {
                return Err(ConfigError::Invalid(format!(
                    "The same authoritative DNS zone is set twice: {origin}"
                )));
            }
        }
        for (kind, zones) in [("secondary", &self.secondary), ("catalog", &self.catalog)] {
            for zone in zones {
                if zone.origin.trim().is_empty() {
                    return Err(ConfigError::Invalid(format!(
                        "Enter the zone name (`origin`) in the {kind} zone entry"
                    )));
                }
                let origin = normalize_origin(&zone.origin);
                if kind == "catalog" && zone.file.is_some() {
                    return Err(ConfigError::Invalid(
                        "Catalog zones cannot use the secondary zone file cache".into(),
                    ));
                }
                if let Some(path) = &zone.file {
                    if let Some(previous) = zone_files.insert(path.clone(), origin.clone()) {
                        return Err(ConfigError::Invalid(format!(
                            "Zones {previous} and {origin} use the same file: {}",
                            path.display()
                        )));
                    }
                }
                if let Some(previous) = zone_origins.insert(origin.clone(), kind) {
                    return Err(ConfigError::Invalid(format!(
                        "Zone {origin} is set both in {previous} and in {kind}"
                    )));
                }
                let primary = zone.primary.ok_or_else(|| {
                    ConfigError::Invalid(format!(
                        "Set the primary DNS server (`primary`) for {kind} zone '{origin}'"
                    ))
                })?;
                let port = zone.primary_port.unwrap_or(53);
                if port == 0 {
                    return Err(ConfigError::Invalid(format!(
                        "The primary DNS server port (`primary_port`) of {kind} zone '{origin}' cannot be 0"
                    )));
                }
                reject_loop(
                    &format!("{kind} '{origin}' primary"),
                    SocketAddr::new(primary, port),
                )?;
                if let Some(key) = &zone.tsig_key {
                    let key = key.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !configured_tsig_keys.contains(&key) {
                        return Err(ConfigError::Invalid(format!(
                            "TSIG key '{key}' given for {kind} zone '{origin}' is not in `[[tsig_keys]]`"
                        )));
                    }
                }
            }
        }

        let mut tcp_addrs: Vec<(SocketAddr, &str)> = Vec::new();
        let mut udp_addrs: Vec<(SocketAddr, &str)> = Vec::new();
        if self.do_tcp {
            tcp_addrs.extend(self.listen.iter().map(|a| (*a, "listen(TCP)")));
        }
        if self.do_udp {
            udp_addrs.extend(self.listen.iter().map(|a| (*a, "listen(UDP)")));
        }
        tcp_addrs.extend(self.listen_dot.iter().map(|a| (*a, "listen_dot")));
        tcp_addrs.extend(self.listen_doh.iter().map(|a| (*a, "listen_doh")));
        udp_addrs.extend(self.listen_doq.iter().map(|a| (*a, "listen_doq")));
        udp_addrs.extend(self.listen_doh3.iter().map(|a| (*a, "listen_doh3")));
        // DNSCrypt opens each address for both UDP and TCP; comparing one side would let a config
        // pass and then silently lose a listener at startup.
        udp_addrs.extend(self.listen_dnscrypt.iter().map(|a| (*a, "listen_dnscrypt")));
        tcp_addrs.extend(self.listen_dnscrypt.iter().map(|a| (*a, "listen_dnscrypt")));
        if let Some(addr) = self.control_listen {
            tcp_addrs.push((addr, "control_listen"));
        }
        // A shared address is opened by the DoH listener.
        if let Some(addr) = self
            .control_listen_https
            .filter(|_| self.shared_dashboard_addr().is_none())
        {
            tcp_addrs.push((addr, "control_listen_https"));
        }
        for (addr, label) in tcp_addrs.iter().chain(udp_addrs.iter()) {
            if addr.port() == 0 {
                return Err(ConfigError::Invalid(format!(
                    "{label} listening addresses cannot use port 0: {addr}"
                )));
            }
        }
        if let Some(msg) =
            first_bind_conflict(&tcp_addrs).or_else(|| first_bind_conflict(&udp_addrs))
        {
            return Err(ConfigError::Invalid(msg));
        }
        if let Some(addr) = self.shared_dashboard_addr() {
            check_shared_dashboard(self, addr)?;
        }

        if !self.proxy_protocol_ports.is_empty() && self.proxy_protocol_trusted.is_empty() {
            soft.push("With PROXY protocol ports set, also set the trusted proxy address ranges in `proxy_protocol_trusted`".into(),);
        }
        if self.workers > 256 {
            return Err(ConfigError::Invalid("Set `workers` to at most 256".into()));
        }
        if self.max_inflight > 1_000_000 {
            return Err(ConfigError::Invalid(
                "Set `max_inflight` to at most 1,000,000".into(),
            ));
        }
        if self.cache_size > 10_000_000 {
            return Err(ConfigError::Invalid(
                "Set `cache_size` to at most 10,000,000".into(),
            ));
        }

        if self.ns_cache_size > 1_000_000 {
            return Err(ConfigError::Invalid(
                "Set `ns_cache_size` to at most 1,000,000".into(),
            ));
        }
        if self.use_caps_for_id && self.lowercase_outgoing {
            return Err(ConfigError::Invalid(
                "`use_caps_for_id` and `lowercase_outgoing` cannot both be on; turn off `use_caps_for_id` to send lowercase names".into(),
            ));
        }
        if self.cache_shards > 4096 {
            return Err(ConfigError::Invalid(
                "Set `cache_shards` to at most 4,096".into(),
            ));
        }
        if self.upstream_concurrency > MAX_UPSTREAMS_PER_RESOLVER {
            return Err(ConfigError::Invalid(format!(
                "Set `upstream_concurrency` to at most {MAX_UPSTREAMS_PER_RESOLVER}"
            )));
        }

        if self.rate_limit_burst != 0 && self.rate_limit_burst < self.rate_limit_per_sec {
            return Err(ConfigError::Invalid(
                "The burst allowance cannot be smaller than the per-second rate".into(),
            ));
        }

        if self.tls_enabled() && !self.has_cert_source() {
            soft.push("DoT or DoH listening addresses need tls_cert and tls_key, or a self-signed certificate from tls_self_signed_host".into(),);
        }
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            soft.push("tls_cert and tls_key must be set together".into());
        }

        if self.tls_client_ca.is_some() && !self.tls_enabled() {
            soft.push(
                "tls_client_ca (mTLS) needs at least one DoT, DoH, DoQ, or DoH3 listening address"
                    .into(),
            );
        }

        let mut admin_tokens = std::collections::HashSet::new();
        let mut readonly_tokens = std::collections::HashSet::new();
        for (field, tokens, readonly) in [
            (
                "control_token",
                std::slice::from_ref(&self.control_token),
                false,
            ),
            (
                "control_admin_tokens",
                self.control_admin_tokens.as_slice(),
                false,
            ),
            (
                "control_readonly_tokens",
                self.control_readonly_tokens.as_slice(),
                true,
            ),
        ] {
            for token in tokens.iter().filter(|token| !token.is_empty()) {
                if token.chars().count() < 24 {
                    soft.push(format!(
                        "Set the control token (`{field}`) to at least 24 characters"
                    ));
                }
                if readonly {
                    readonly_tokens.insert(token.as_str());
                } else {
                    admin_tokens.insert(token.as_str());
                }
            }
        }
        if admin_tokens.intersection(&readonly_tokens).next().is_some() {
            soft.push("The same token cannot have both administrator and read-only access".into());
        }
        if let Some(addr) = self.control_listen {
            if !addr.ip().is_loopback() {
                return Err(ConfigError::Invalid(format!(
                    "control_listen serves plain HTTP, so it can listen only on a local address; use control_listen_https to reach the dashboard from other machines: {addr}"
                )));
            }
        }
        validate_control_proxy(
            &self.control_trusted_proxies,
            &self.control_public_origins,
            &self.control_allow,
            self.control_listen_https.is_some(),
        )?;
        if self.control_listen_https.is_some() && !self.has_cert_source() {
            return Err(ConfigError::Invalid(
                "control_listen_https needs tls_cert and tls_key, or a self-signed certificate from tls_self_signed_host".into(),
            ));
        }

        if self.tftp_enable
            && !self.tftp_listen.ip().is_loopback()
            && self.tftp_read_allow.is_empty()
        {
            return Err(ConfigError::Invalid(format!(
                "TFTP on {} answers anyone who can send it a packet; set the client CIDRs allowed to read boot files in tftp_read_allow",
                self.tftp_listen
            )));
        }
        if self.tftp_enable
            && self.tftp_writable
            && !self.tftp_listen.ip().is_loopback()
            && self.tftp_write_allow.is_empty()
        {
            soft.push("To allow TFTP writes from outside addresses, set the allowed source CIDRs in tftp_write_allow".into(),);
        }

        if let Some(raw) = &self.dns64_prefix {
            validate_dns64_prefix(raw)?;
        }

        for peer in &self.cluster_peers {
            validate_cluster_peer_url(peer)?;
        }

        if self.cluster_raft {
            if self.cluster_node_id == 0 {
                return Err(ConfigError::Invalid(
                    "With Raft, set `cluster_node_id` to a nonzero node number".into(),
                ));
            }
            if self
                .cluster_raft_listen
                .as_deref()
                .and_then(|address| address.trim().parse::<SocketAddr>().ok())
                .is_none()
            {
                return Err(ConfigError::Invalid(
                    "Set `cluster_raft_listen` to a numeric IP address and port that need no operating system DNS lookup"
                        .into(),
                ));
            }
            if self.cluster_raft_secret.len() < 32 {
                return Err(ConfigError::Invalid(
                    "With Raft, set `cluster_raft_secret` to at least 32 bytes".into(),
                ));
            }
            if !is_hex_len(&self.cluster_raft_node_key, 64) {
                return Err(ConfigError::Invalid(
                    "cluster_raft needs a 64-digit hex Ed25519 seed in cluster_raft_node_key"
                        .into(),
                ));
            }
            let mut peer_ids = std::collections::HashSet::new();
            let mut peer_pubkeys = std::collections::HashSet::new();
            for peer in &self.cluster_raft_peers {
                let Some((id, rest)) = peer.split_once('@') else {
                    return Err(ConfigError::Invalid(format!(
                        "Write each `cluster_raft_peers` entry as `node-number@IP-address:port#public-key`: '{peer}'"
                    )));
                };
                let Some((addr, pubkey)) = rest.split_once('#') else {
                    return Err(ConfigError::Invalid(format!(
                        "Each cluster_raft_peers entry needs a 64-digit hex public key for node authentication: '{peer}'"
                    )));
                };
                let Ok(id) = id.trim().parse::<u64>() else {
                    return Err(ConfigError::Invalid(format!(
                        "Invalid node ID in cluster_raft_peers: '{peer}'"
                    )));
                };
                if id == 0
                    || id == self.cluster_node_id
                    || addr.trim().parse::<SocketAddr>().is_err()
                {
                    return Err(ConfigError::Invalid(format!(
                        "Write `cluster_raft_peers` entries as `node-number@numeric-IP:port#public-key`, which needs no operating system DNS lookup: '{peer}'"
                    )));
                }
                if !is_hex_len(pubkey.trim(), 64) {
                    return Err(ConfigError::Invalid(format!(
                        "The public key in `cluster_raft_peers` must be a 64-digit hex Ed25519 public key: '{peer}'"
                    )));
                }
                if !peer_ids.insert(id) {
                    return Err(ConfigError::Invalid(format!(
                        "The same node ID appears twice in cluster_raft_peers: {id}"
                    )));
                }

                if !peer_pubkeys.insert(pubkey.trim().to_ascii_lowercase()) {
                    return Err(ConfigError::Invalid(format!(
                        "Several nodes in cluster_raft_peers use the same public key: '{peer}'"
                    )));
                }
            }
        }

        for u in &self.users {
            if u.name.is_empty() {
                return Err(ConfigError::Invalid(
                    "A [[users]] entry needs a name".into(),
                ));
            }
            if u.password_hash.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "User '{}' needs a password_hash",
                    u.name
                )));
            }
            if !matches!(u.role.as_str(), "admin" | "readonly") {
                return Err(ConfigError::Invalid(format!(
                    "The role of user '{}' must be admin or readonly; got: '{}'",
                    u.name, u.role
                )));
            }
        }
        if self.users.iter().any(|u| !u.name.is_empty()) {
            let mut names: Vec<&str> = self.users.iter().map(|u| u.name.as_str()).collect();
            names.sort_unstable();
            if names.windows(2).any(|w| w[0] == w[1]) {
                return Err(ConfigError::Invalid(
                    "The same user name appears twice in [[users]]".into(),
                ));
            }
        }

        if let Some(ep) = &self.zones_etcd {
            if !ep.starts_with("http://") && !ep.starts_with("https://") {
                return Err(ConfigError::Invalid(
                    "zones_etcd must be an http:// or https:// endpoint".into(),
                ));
            }
            if ep.starts_with("https://") && self.zones_etcd_ca.is_none() {
                return Err(ConfigError::Invalid(
                    "An https zones_etcd needs a CA PEM file in zones_etcd_ca; etcd connections do not use the system trust store".into(),
                ));
            }
        }

        if self.xfr_tsig_required && self.tsig_keys.is_empty() {
            soft.push(
                "xfr_tsig_required is on but there are no [[tsig_keys]], so every zone transfer request is refused; set at least one [[tsig_keys]] entry to allow transfers"
                    .into(),
            );
        }
        if self.update_tsig_required && self.tsig_keys.is_empty() {
            soft.push(
                "update_tsig_required is on but there are no [[tsig_keys]], so every dynamic update request is refused; set at least one [[tsig_keys]] entry to allow updates"
                    .into(),
            );
        }
        for k in &self.tsig_keys {
            if k.name.trim().is_empty() || !valid_base64_secret(&k.secret, 16) {
                return Err(ConfigError::Invalid(
                    "A [[tsig_keys]] entry needs a name and a valid Base64 secret of at least 16 bytes"
                        .into(),
                ));
            }
        }

        Ok(())
    }

    pub fn acl_default_allow(&self) -> bool {
        self.acl_allow.is_empty() && self.acl_allow_ids.is_empty()
    }

    /// `None` when there is no allow list and every client is accepted; `acl_unlisted` has no
    /// effect then.
    pub fn acl_unlisted_effect(&self) -> Option<AclUnlisted> {
        (!self.acl_default_allow()).then_some(self.acl_unlisted)
    }

    /// Amplification and reflection need a listener other hosts can reach.
    pub fn reachable_from_other_hosts(&self) -> bool {
        [
            &self.listen,
            &self.listen_dot,
            &self.listen_doh,
            &self.listen_doq,
            &self.listen_doh3,
            &self.listen_dnscrypt,
        ]
        .into_iter()
        .flatten()
        .any(|addr| !addr.ip().is_loopback())
    }

    /// Judged by actual exposure, not the mode name: reachable from other hosts with an empty allow
    /// list is an open resolver even in Personal mode. Rate limits are the operator's choice, so
    /// this does not refuse to start; the warnings are logged at every start.
    pub fn open_resolver_warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.reachable_from_other_hosts() && self.acl_default_allow() {
            if self.rate_limit_per_sec == 0 || self.rate_limit_burst == 0 {
                out.push(
                    "This server is reachable from other hosts and accepts queries from every source with no per-client rate limit. It could be abused for DNS amplification and reflection attacks; set rate_limit_per_sec and rate_limit_burst.".into(),
                );
            }
            out.push(
                "This server is reachable from other hosts and accepts requests from every source address. Set acl_allow to only the address ranges you actually serve.".into(),
            );
        }
        out
    }

    /// Selection goes by round-trip time, so plain upstreams nearly always win and most queries
    /// leave in plain text.
    pub fn mixes_plain_and_encrypted_upstreams(&self) -> bool {
        let (encrypted, plain) = self.upstream_url_counts();
        self.backend != BackendKind::Recurse
            && encrypted > 0
            && (plain > 0 || !self.upstreams.is_empty())
    }

    /// Entries of `upstream_urls` that leave encrypted, then those that leave in plain text.
    pub fn upstream_url_counts(&self) -> (usize, usize) {
        let encrypted = self
            .upstream_urls
            .iter()
            .filter(|url| upstream_url_is_encrypted(url))
            .count();
        (encrypted, self.upstream_urls.len() - encrypted)
    }

    pub fn tls_enabled(&self) -> bool {
        !self.listen_dot.is_empty()
            || !self.listen_doh.is_empty()
            || !self.listen_doq.is_empty()
            || !self.listen_doh3.is_empty()
    }

    /// `control_listen_https` when it is also a `listen_doh` address.
    pub fn shared_dashboard_addr(&self) -> Option<SocketAddr> {
        self.control_listen_https
            .filter(|addr| self.listen_doh.contains(addr))
    }

    pub fn has_cert_source(&self) -> bool {
        (self.tls_cert.is_some() && self.tls_key.is_some()) || self.tls_self_signed_host.is_some()
    }

    pub fn tls_authenticated(&self) -> bool {
        self.tls_client_ca.is_some()
    }

    /// Secrets are masked.
    pub fn effective_json(&self) -> String {
        let mut out = Shown::default();
        for key in KEYS {
            (key.show)(self, &mut out);
        }
        out.raw("mtls_enforced", self.tls_authenticated());
        out.finish()
    }
}

fn upstream_url_is_encrypted(url: &str) -> bool {
    url.trim().split_once("://").is_some_and(|(scheme, _)| {
        matches!(
            scheme.to_ascii_lowercase().as_str(),
            "tls" | "https" | "quic" | "h3" | "odoh" | "ohttp" | "sdns"
        )
    })
}

/// `socks5://IP[:port]`, port 1080 when left out. Credentials in the URL are refused so they stay in
/// the keys that are kept secret.
pub(crate) fn parse_upstream_proxy(raw: &str) -> Option<SocketAddr> {
    let (scheme, authority) = raw.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case("socks5") {
        return None;
    }
    let addr = authority.parse::<SocketAddr>().ok().or_else(|| {
        let host = authority
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(authority);
        host.parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 1080))
    })?;
    (addr.port() != 0).then_some(addr)
}

pub(crate) fn valid_upstream_spec(raw: &str, allow_plain_ip: bool) -> bool {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return false;
    }
    if allow_plain_ip && (raw.parse::<IpAddr>().is_ok() || raw.parse::<SocketAddr>().is_ok()) {
        return true;
    }
    if raw.starts_with("sdns://") {
        return crate::stamp::dnscrypt_upstream(raw).is_some();
    }

    let Some((scheme, rest)) = raw.split_once("://") else {
        return false;
    };
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "udp" | "tcp" | "tls" | "https" | "quic" | "h3" | "odoh" | "ohttp"
    ) {
        return false;
    }
    if rest.is_empty() || rest.matches('#').count() > 1 {
        return false;
    }

    let (endpoint, sni) = match rest.split_once('#') {
        Some((endpoint, sni)) if !sni.trim().is_empty() => (endpoint, Some(sni)),
        Some(_) => return false,
        None => (rest, None),
    };
    if sni.is_some_and(|value| value.chars().any(char::is_whitespace)) {
        return false;
    }

    let (authority, path) = endpoint.split_at(endpoint.find('/').unwrap_or(endpoint.len()));
    valid_authority(authority.trim())
        && (!matches!(scheme.as_str(), "odoh" | "ohttp")
            || parse_oblivious_upstream_path(path).is_some())
}

/// The proxy or relay path and the target of an `odoh://` or `ohttp://` upstream.
#[derive(Debug, PartialEq, Eq)]
pub struct ObliviousUpstreamPath<'a> {
    pub relay_path: &'a str,
    /// `host[:port]`, as written in `targethost`.
    pub target_host: &'a str,
    pub target_path: &'a str,
}

/// Reads `/relay-path?targethost=HOST[:PORT]&targetpath=/path`, what follows the authority of an
/// `odoh://` or `ohttp://` upstream. The values are taken as written, not percent-decoded.
pub fn parse_oblivious_upstream_path(path: &str) -> Option<ObliviousUpstreamPath<'_>> {
    let (relay_path, query) = path.split_once('?')?;
    let (mut target_host, mut target_path) = (None, None);
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=')?;
        let slot = match name {
            "targethost" => &mut target_host,
            "targetpath" => &mut target_path,
            _ => return None,
        };
        if slot.replace(value).is_some() {
            return None;
        }
    }
    let parsed = ObliviousUpstreamPath {
        relay_path,
        target_host: target_host?,
        target_path: target_path?,
    };
    (valid_doh_path(parsed.relay_path)
        && valid_doh_path(parsed.target_path)
        && valid_odoh_target_host(parsed.target_host))
    .then_some(parsed)
}

/// A DNS name or an IP, with an optional port; an IPv6 address in brackets.
fn valid_odoh_target_host(authority: &str) -> bool {
    if authority.starts_with('[') {
        return valid_authority(authority);
    }
    let host = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    authority.matches(':').count() <= 1
        && valid_authority(authority)
        && (host.parse::<Ipv4Addr>().is_ok() || valid_dns_name(host))
}

/// `host[:port]` or `[ipv6][:port]`, with a nonzero port.
fn valid_authority(authority: &str) -> bool {
    if authority.is_empty() {
        return false;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(close) = bracketed.find(']') else {
            return false;
        };
        if bracketed[..close].parse::<IpAddr>().is_err() {
            return false;
        }
        let tail = &bracketed[close + 1..];
        return tail.is_empty()
            || tail
                .strip_prefix(':')
                .and_then(|value| value.parse::<u16>().ok())
                .is_some_and(|port| port != 0);
    }

    if authority.matches(':').count() == 1 {
        let Some((host, value)) = authority.rsplit_once(':') else {
            return false;
        };
        return !host.trim().is_empty() && value.parse::<u16>().ok().is_some_and(|port| port != 0);
    }

    !authority.chars().any(char::is_whitespace)
}

/// An `https://` upstream URL with the path proxy requests must name exactly.
fn valid_odoh_proxy_target(raw: &str) -> bool {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return false;
    };
    let endpoint = rest.split('#').next().unwrap_or_default();
    let Some((_, path)) = endpoint.split_once('/') else {
        return false;
    };
    scheme.eq_ignore_ascii_case("https")
        && valid_upstream_spec(raw, false)
        && valid_doh_path(&format!("/{path}"))
}

fn listener_conflicts(listeners: &[SocketAddr], target: SocketAddr) -> bool {
    listeners
        .iter()
        .any(|listener| dns_endpoint_conflicts(*listener, target))
}

/// Pointing at itself would loop queries forever. Addresses are normalized, since the answer
/// depends on the bound family.
pub fn dns_endpoint_conflicts(listener: SocketAddr, target: SocketAddr) -> bool {
    if listener.port() != target.port() {
        return false;
    }
    let listener_ip = normalized_ip(listener.ip());
    let target_ip = normalized_ip(target.ip());
    listener_ip == target_ip
        || listener_ip.is_unspecified()
            && (target_ip.is_loopback() || target_ip.is_unspecified())
            && (listener_ip.is_ipv6() || listener_ip.is_ipv4() == target_ip.is_ipv4())
}

/// Unwraps IPv4-mapped IPv6.
fn normalized_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        ip => ip,
    }
}

fn first_bind_conflict(addrs: &[(SocketAddr, &str)]) -> Option<String> {
    for i in 0..addrs.len() {
        for j in (i + 1)..addrs.len() {
            let (a, la) = addrs[i];
            let (b, lb) = addrs[j];
            if a.port() != b.port() {
                continue;
            }
            let a_ip = normalized_ip(a.ip());
            let b_ip = normalized_ip(b.ip());
            let same_family = a_ip.is_ipv4() == b_ip.is_ipv4();
            let dual_stack_wildcard =
                a_ip.is_ipv6() && a_ip.is_unspecified() || b_ip.is_ipv6() && b_ip.is_unspecified();
            let overlap = a_ip == b_ip
                || (a_ip.is_unspecified() || b_ip.is_unspecified())
                    && (same_family || dual_stack_wildcard);
            if overlap {
                if a_ip == b_ip {
                    return Some(format!(
                        "Listening address conflict: {la}={a} and {lb}={b} are the same address"
                    ));
                }
                let a_covers_b =
                    a_ip.is_unspecified() && (a_ip.is_ipv6() || !b_ip.is_unspecified());
                let ((wide, wide_label), (narrow, narrow_label)) = if a_covers_b {
                    ((a, la), (b, lb))
                } else {
                    ((b, lb), (a, la))
                };
                return Some(format!(
                    "Listening address conflict: {wide_label}={wide} already covers {narrow_label}={narrow}; keep only one of them"
                ));
            }
        }
    }
    None
}

/// The upstream's numeric endpoints. An `odoh://` or `ohttp://` upstream has two, the proxy or
/// relay and the target, and either one pointing here would loop.
fn numeric_upstream_endpoints(raw: &str) -> impl Iterator<Item = SocketAddr> {
    let target = raw
        .trim()
        .split_once("://")
        .filter(|(scheme, _)| {
            scheme.eq_ignore_ascii_case("odoh") || scheme.eq_ignore_ascii_case("ohttp")
        })
        .and_then(|(_, rest)| {
            let endpoint = rest.split('#').next().unwrap_or_default();
            parse_oblivious_upstream_path(&endpoint[endpoint.find('/')?..])
        })
        .and_then(|odoh| numeric_upstream_endpoint(&format!("https://{}", odoh.target_host)));
    numeric_upstream_endpoint(raw).into_iter().chain(target)
}

/// `None` for a name.
fn numeric_upstream_endpoint(raw: &str) -> Option<SocketAddr> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with("sdns://") {
        return crate::stamp::dnscrypt_upstream(raw).map(|stamp| stamp.addr);
    }
    let (scheme, rest) = raw
        .split_once("://")
        .map(|(scheme, rest)| (scheme.to_ascii_lowercase(), rest))
        .unwrap_or_else(|| ("udp".to_string(), raw));
    let default_port = match scheme.as_str() {
        "udp" | "tcp" => 53,
        "tls" | "quic" => 853,
        "https" | "h3" | "odoh" | "ohttp" => 443,
        _ => return None,
    };
    let authority = rest
        .split('#')
        .next()
        .unwrap_or(rest)
        .split('/')
        .next()
        .unwrap_or(rest)
        .trim();
    if authority.eq_ignore_ascii_case("localhost") {
        return Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            default_port,
        ));
    }
    if let Some((host, value)) = authority.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") {
            let port = value.parse::<u16>().ok().filter(|port| *port != 0)?;
            return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        }
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed.find(']')?;
        let ip = bracketed[..close].parse::<IpAddr>().ok()?;
        let tail = &bracketed[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else {
            tail.strip_prefix(':')?
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)?
        };
        return Some(SocketAddr::new(ip, port));
    }
    if let Ok(ip) = authority.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, default_port));
    }
    let (host, port) = authority.rsplit_once(':')?;
    let ip = host.parse::<IpAddr>().ok()?;
    let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
    Some(SocketAddr::new(ip, port))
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

use crate::toml::Value;
use std::str::FromStr;

fn gstr(r: &Value, k: &str) -> Option<String> {
    r.get(k).and_then(|v| v.as_str()).map(String::from)
}
fn gbool(r: &Value, k: &str, d: bool) -> bool {
    r.get(k).and_then(|v| v.as_bool()).unwrap_or(d)
}
fn gi64(r: &Value, k: &str) -> Option<i64> {
    r.get(k).and_then(|v| v.as_int())
}
fn garr<'a>(r: &'a Value, k: &str) -> &'a [Value] {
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

fn validate_nested_config(root: &Value) -> Result<(), ConfigError> {
    const NESTED_FIELDS: &[(&str, &[&str])] = &[
        (
            "clients",
            &[
                "name",
                "ids",
                "client_ids",
                "mac",
                "tags",
                "block",
                "allow",
                "disable_filtering",
                "safe_search",
                "blocked_services",
                "upstreams",
                "ignore_querylog",
                "ignore_stats",
            ],
        ),
        (
            "dynamic_records",
            &["name", "qtype", "mode", "values", "ttl", "probe_port"],
        ),
        ("local_zones", &["name", "kind", "records"]),
        (
            "policy",
            &[
                "action", "clients", "suffixes", "qtypes", "rewrite", "days", "start", "end",
            ],
        ),
        ("ohttp_relays", &["path", "gateway"]),
        ("rewrites", &["domain", "answer"]),
        (
            "secondary",
            &["origin", "file", "primary", "primary_port", "tsig_key"],
        ),
        ("notify", &["address", "tsig_key"]),
        ("service_schedule", &["days", "start", "end"]),
        ("stub_zones", &["suffix", "servers"]),
        ("tsig_keys", &["name", "secret"]),
        ("update_policy", &["action", "identity", "name", "types"]),
        ("users", &["name", "password_hash", "role"]),
        ("views", &["name", "clients", "local_a", "local_aaaa"]),
        (
            "zones",
            &[
                "origin",
                "file",
                "dnssec_sign",
                "dnssec_algorithm",
                "dnssec_key",
                "dnssec_ksk",
                "dnssec_key_next",
                "dnssec_nsec3",
                "dnssec_nsec3_iterations",
            ],
        ),
        (
            "catalog",
            &["origin", "file", "primary", "primary_port", "tsig_key"],
        ),
    ];
    for (array, fields) in NESTED_FIELDS {
        for (index, table) in garr(root, array).iter().enumerate() {
            check_nested_fields(table, array, index, fields)?;
        }
    }

    for (index, table) in garr(root, "clients").iter().enumerate() {
        required_nested_str(table, "clients", index, "name")?;
        check_nested_string_array(table, "clients", index, "client_ids", false)?;
        check_nested_string_array(table, "clients", index, "mac", false)?;
        check_nested_string_array(table, "clients", index, "tags", false)?;
        check_nested_string_array(table, "clients", index, "block", false)?;
        check_nested_string_array(table, "clients", index, "allow", false)?;
        check_nested_string_array(table, "clients", index, "blocked_services", false)?;
        check_nested_string_array(table, "clients", index, "upstreams", false)?;
        check_nested_typed_array::<IpNet>(
            table,
            "clients",
            index,
            "ids",
            "CIDR (for example 192.168.0.0/24)",
            false,
        )?;
        for field in [
            "disable_filtering",
            "safe_search",
            "ignore_querylog",
            "ignore_stats",
        ] {
            check_nested_bool(table, "clients", index, field)?;
        }
        if let Some(upstreams) = nested_array(table, "clients", index, "upstreams", false)? {
            for (item, value) in upstreams.iter().enumerate() {
                let Some(raw) = value.as_str() else {
                    continue;
                };
                if !valid_upstream_spec(raw, true) {
                    return Err(ConfigError::Invalid(format!(
                        "clients[{index}].upstreams[{item}]: expected an IP or udp|tcp|tls|https|quic|h3|odoh|ohttp://host[:port] or an sdns:// DNSCrypt stamp"
                    )));
                }
            }
        }
    }

    for (index, table) in garr(root, "policy").iter().enumerate() {
        let action = required_nested_str(table, "policy", index, "action")?;
        if !matches!(action, "block" | "allow" | "refuse" | "rewrite") {
            return Err(ConfigError::Invalid(format!(
                "Set `policy[{index}].action` to one of `block`, `allow`, `refuse`, or `rewrite`"
            )));
        }
        if action == "rewrite" {
            let raw = required_nested_str(table, "policy", index, "rewrite")?;
            if raw.parse::<Ipv4Addr>().is_err() {
                return Err(ConfigError::Invalid(format!(
                    "Set `policy[{index}].rewrite` to a valid IPv4 address"
                )));
            }
        }
        check_nested_typed_array::<IpNet>(table, "policy", index, "clients", "CIDR", true)?;
        check_nested_string_array(table, "policy", index, "suffixes", true)?;
        if let Some(values) = nested_array(table, "policy", index, "qtypes", true)? {
            for (item, value) in values.iter().enumerate() {
                let Some(raw) = value.as_str() else {
                    return Err(ConfigError::Invalid(format!(
                        "`policy[{index}].qtypes[{item}]` must be a DNS record type written as a string"
                    )));
                };
                if !valid_qtype(raw) {
                    return Err(ConfigError::Invalid(format!(
                        "`policy[{index}].qtypes[{item}]` has an unknown DNS record type: '{raw}'"
                    )));
                }
            }
        }
        if let Some(values) = nested_array(table, "policy", index, "days", true)? {
            for (item, value) in values.iter().enumerate() {
                let Some(raw) = value.as_str() else {
                    return Err(ConfigError::Invalid(format!(
                        "`policy[{index}].days[{item}]` must be a day of the week written as a string"
                    )));
                };
                if !valid_day(raw) {
                    return Err(ConfigError::Invalid(format!(
                        "`policy[{index}].days[{item}]` has an unknown day of the week: '{raw}'"
                    )));
                }
            }
        }
        validate_optional_time_pair(table, "policy", index)?;
    }

    for (index, table) in garr(root, "update_policy").iter().enumerate() {
        let action = required_nested_str(table, "update_policy", index, "action")?;
        let identity = required_nested_str(table, "update_policy", index, "identity")?;
        let name = required_nested_str(table, "update_policy", index, "name")?;
        let types = nested_array(table, "update_policy", index, "types", true)?
            .map(|values| {
                values
                    .iter()
                    .enumerate()
                    .map(|(item, value)| {
                        value.as_str().ok_or_else(|| {
                            ConfigError::Invalid(format!(
                                "`update_policy[{index}].types[{item}]` must be a DNS record type written as a string"
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        validate_update_policy_values(index, action, identity, name, types)?;
    }

    for (index, table) in garr(root, "users").iter().enumerate() {
        required_nested_str(table, "users", index, "name")?;
        required_nested_str(table, "users", index, "password_hash")?;
        let role = required_nested_str(table, "users", index, "role")?;
        if !matches!(role, "admin" | "readonly") {
            return Err(ConfigError::Invalid(format!(
                "Set users[{index}].role to exactly `admin` or `readonly`"
            )));
        }
    }

    for (index, table) in garr(root, "views").iter().enumerate() {
        required_nested_str(table, "views", index, "name")?;
        let Some(_) = nested_array(table, "views", index, "clients", true)? else {
            return Err(ConfigError::Invalid(format!(
                "views[{index}].clients needs at least one target"
            )));
        };
        check_nested_string_array(table, "views", index, "clients", true)?;
        check_nested_named_ip_array::<Ipv4Addr>(table, "views", index, "local_a", "IPv4")?;
        check_nested_named_ip_array::<Ipv6Addr>(table, "views", index, "local_aaaa", "IPv6")?;
    }

    for (index, table) in garr(root, "rewrites").iter().enumerate() {
        required_nested_str(table, "rewrites", index, "domain")?;
        required_nested_str(table, "rewrites", index, "answer")?;
    }

    for (index, table) in garr(root, "local_zones").iter().enumerate() {
        required_nested_str(table, "local_zones", index, "name")?;
        check_nested_str(table, "local_zones", index, "kind")?;
        let kind = table
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("refuse");
        if !matches!(
            kind,
            "deny" | "refuse" | "static" | "redirect" | "always_null" | "transparent"
        ) {
            return Err(ConfigError::Invalid(format!(
                "local_zones[{index}].kind has an unknown value: '{kind}'"
            )));
        }
        let records_required = matches!(kind, "static" | "redirect");
        check_nested_string_array(table, "local_zones", index, "records", records_required)?;
        if records_required && table.get("records").is_none() {
            return Err(ConfigError::Invalid(format!(
                "local_zones[{index}].records needs at least one answer value"
            )));
        }
    }

    for (index, table) in garr(root, "ohttp_relays").iter().enumerate() {
        required_nested_str(table, "ohttp_relays", index, "path")?;
        required_nested_str(table, "ohttp_relays", index, "gateway")?;
    }

    for (index, table) in garr(root, "stub_zones").iter().enumerate() {
        required_nested_str(table, "stub_zones", index, "suffix")?;
        let Some(servers) = nested_array(table, "stub_zones", index, "servers", true)? else {
            return Err(ConfigError::Invalid(format!(
                "stub_zones[{index}].servers needs at least one upstream DNS server"
            )));
        };
        for (item, value) in servers.iter().enumerate() {
            let raw = value.as_str().ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "stub_zones[{index}].servers[{item}]: must be a string"
                ))
            })?;
            if !valid_upstream_spec(raw, true) {
                return Err(ConfigError::Invalid(format!(
                    "stub_zones[{index}].servers[{item}]: expected an IP or udp|tcp|tls|https|quic|h3|odoh|ohttp://host[:port] or an sdns:// DNSCrypt stamp"
                )));
            }
        }
    }

    for (index, table) in garr(root, "tsig_keys").iter().enumerate() {
        required_nested_str(table, "tsig_keys", index, "name")?;
        required_nested_str(table, "tsig_keys", index, "secret")?;
    }

    for (index, table) in garr(root, "notify").iter().enumerate() {
        let address = required_nested_str(table, "notify", index, "address")?;
        if address.parse::<SocketAddr>().is_err() {
            return Err(ConfigError::Invalid(format!(
                "notify[{index}].address must be address:port"
            )));
        }
        check_nested_str(table, "notify", index, "tsig_key")?;
    }

    for (index, table) in garr(root, "zones").iter().enumerate() {
        required_nested_str(table, "zones", index, "origin")?;
        for field in [
            "file",
            "dnssec_key",
            "dnssec_ksk",
            "dnssec_key_next",
            "dnssec_algorithm",
        ] {
            check_nested_str(table, "zones", index, field)?;
        }
        for field in ["dnssec_sign", "dnssec_nsec3"] {
            check_nested_bool(table, "zones", index, field)?;
        }
    }

    for array in ["secondary", "catalog"] {
        for (index, table) in garr(root, array).iter().enumerate() {
            required_nested_str(table, array, index, "origin")?;
            let primary = required_nested_str(table, array, index, "primary")?;
            if primary.parse::<IpAddr>().is_err() {
                return Err(ConfigError::Invalid(format!(
                    "{array}[{index}].primary must be a numeric IP address"
                )));
            }
            for field in ["file", "tsig_key"] {
                check_nested_str(table, array, index, field)?;
            }
        }
    }

    for (index, table) in garr(root, "service_schedule").iter().enumerate() {
        let Some(days) = nested_array(table, "service_schedule", index, "days", true)? else {
            return Err(ConfigError::Invalid(format!(
                "service_schedule[{index}].days needs at least one day"
            )));
        };
        for (item, value) in days.iter().enumerate() {
            let Some(raw) = value.as_str() else {
                return Err(ConfigError::Invalid(format!(
                    "service_schedule[{index}].days[{item}]: must be a string"
                )));
            };
            if !valid_day(raw) && raw != "all" {
                return Err(ConfigError::Invalid(format!(
                    "service_schedule[{index}].days[{item}]: unknown day '{raw}'"
                )));
            }
        }
        let start = required_nested_str(table, "service_schedule", index, "start")?;
        let end = required_nested_str(table, "service_schedule", index, "end")?;
        let start_min = parse_hhmm_checked(start).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "service_schedule[{index}].start: expected HH:MM (00:00..23:59)"
            ))
        })?;
        let end_min = parse_hhmm_checked(end).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "service_schedule[{index}].end: expected HH:MM (00:00..23:59)"
            ))
        })?;
        if start_min == end_min {
            return Err(ConfigError::Invalid(format!(
                "service_schedule[{index}] start and end must differ"
            )));
        }
    }

    for (index, table) in garr(root, "dynamic_records").iter().enumerate() {
        required_nested_str(table, "dynamic_records", index, "name")?;
        check_nested_str(table, "dynamic_records", index, "qtype")?;
        check_nested_str(table, "dynamic_records", index, "mode")?;
        let qtype = table.get("qtype").and_then(Value::as_str).unwrap_or("A");
        if !matches!(qtype, "A" | "AAAA") {
            return Err(ConfigError::Invalid(format!(
                "dynamic_records[{index}].qtype: only A or AAAA is allowed"
            )));
        }
        let mode = table
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("random");
        if !matches!(mode, "random" | "weighted" | "round_robin" | "failover") {
            return Err(ConfigError::Invalid(format!(
                "dynamic_records[{index}].mode: unknown value '{mode}'"
            )));
        }
        let Some(values) = nested_array(table, "dynamic_records", index, "values", true)? else {
            return Err(ConfigError::Invalid(format!(
                "dynamic_records[{index}].values needs at least one value"
            )));
        };
        for (item, value) in values.iter().enumerate() {
            let raw = value.as_str().ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "dynamic_records[{index}].values[{item}]: must be a string"
                ))
            })?;
            let (ip_raw, weight_raw) = raw
                .split_once('|')
                .map_or((raw, None), |(ip, weight)| (ip, Some(weight)));
            let ip: IpAddr = ip_raw.trim().parse().map_err(|_| {
                ConfigError::Invalid(format!(
                    "dynamic_records[{index}].values[{item}] needs a valid IP address"
                ))
            })?;
            if (qtype == "A" && !ip.is_ipv4()) || (qtype == "AAAA" && !ip.is_ipv6()) {
                return Err(ConfigError::Invalid(format!(
                    "dynamic_records[{index}].values[{item}]: IP family does not match qtype"
                )));
            }
            if let Some(weight) = weight_raw {
                if mode != "weighted" || weight.trim().parse::<u32>().is_err() {
                    return Err(ConfigError::Invalid(format!(
                        "dynamic_records[{index}].values[{item}].weight is malformed"
                    )));
                }
            }
        }
    }

    check_nested_int_range::<u32>(root, "dynamic_records", "ttl")?;
    check_nested_int_range::<u16>(root, "dynamic_records", "probe_port")?;
    check_nested_int_range::<u16>(root, "zones", "dnssec_nsec3_iterations")?;
    check_nested_int_range::<u16>(root, "secondary", "primary_port")?;
    check_nested_int_range::<u16>(root, "catalog", "primary_port")?;
    Ok(())
}

fn check_nested_fields(
    table: &Value,
    array: &str,
    index: usize,
    allowed: &[&str],
) -> Result<(), ConfigError> {
    let fields = table
        .as_table()
        .ok_or_else(|| ConfigError::Invalid(format!("{array}[{index}]: must be a table")))?;
    for field in fields.keys() {
        if !allowed.contains(&field.as_str()) {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}]: unknown key '{field}'"
            )));
        }
    }
    Ok(())
}

fn validate_update_policy_values<'a>(
    index: usize,
    action: &str,
    identity: &str,
    name: &str,
    types: impl IntoIterator<Item = &'a str>,
) -> Result<(), ConfigError> {
    if !matches!(action, "grant" | "deny") {
        return Err(ConfigError::Invalid(format!(
            "Set `update_policy[{index}].action` to exactly `grant` or `deny`"
        )));
    }
    if identity.is_empty()
        || identity != identity.trim()
        || (identity != "*" && identity.contains('*'))
    {
        return Err(ConfigError::Invalid(format!(
            "Set `update_policy[{index}].identity` to an exact TSIG name or `*`"
        )));
    }
    let name_valid = if name == "*" {
        true
    } else if let Some(suffix) = name.strip_prefix("*.") {
        !suffix.is_empty() && !suffix.starts_with('.') && !suffix.contains('*')
    } else {
        !name.starts_with('.') && !name.contains('*')
    };
    if name.is_empty() || name != name.trim() || !name_valid {
        return Err(ConfigError::Invalid(format!(
            "Set `update_policy[{index}].name` to an exact DNS name, `*.subdomain`, or `*`"
        )));
    }
    for (item, rtype) in types.into_iter().enumerate() {
        if parse_update_rtype(rtype).is_none() {
            return Err(ConfigError::Invalid(format!(
                "`update_policy[{index}].types[{item}]` has a DNS record type that is not allowed: '{rtype}'"
            )));
        }
    }
    Ok(())
}

fn required_nested_str<'a>(
    table: &'a Value,
    array: &str,
    index: usize,
    field: &str,
) -> Result<&'a str, ConfigError> {
    table
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            ConfigError::Invalid(format!("{array}[{index}].{field} needs a non-empty string"))
        })
}

fn check_nested_str(
    table: &Value,
    array: &str,
    index: usize,
    field: &str,
) -> Result<(), ConfigError> {
    if let Some(value) = table.get(field) {
        if value.as_str().is_none() {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}].{field}: must be a string"
            )));
        }
    }
    Ok(())
}

fn check_nested_bool(
    table: &Value,
    array: &str,
    index: usize,
    field: &str,
) -> Result<(), ConfigError> {
    if let Some(value) = table.get(field) {
        if value.as_bool().is_none() {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}].{field}: must be true or false"
            )));
        }
    }
    Ok(())
}

fn check_nested_named_ip_array<T: FromStr>(
    table: &Value,
    array: &str,
    index: usize,
    field: &str,
    address_kind: &str,
) -> Result<(), ConfigError> {
    let Some(values) = nested_array(table, array, index, field, false)? else {
        return Ok(());
    };
    for (item, value) in values.iter().enumerate() {
        let pair = value.as_array().ok_or_else(|| {
            ConfigError::Invalid(format!(
                "{array}[{index}].{field}[{item}]: must be a [name, address] array"
            ))
        })?;
        let valid = pair.len() == 2
            && pair[0].as_str().is_some_and(|name| !name.trim().is_empty())
            && pair[1]
                .as_str()
                .is_some_and(|address| address.parse::<T>().is_ok());
        if !valid {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}].{field}[{item}]: expected [DNS name, {address_kind} address]"
            )));
        }
    }
    Ok(())
}

fn nested_array<'a>(
    table: &'a Value,
    array: &str,
    index: usize,
    field: &str,
    reject_empty: bool,
) -> Result<Option<&'a [Value]>, ConfigError> {
    let Some(raw) = table.get(field) else {
        return Ok(None);
    };
    let values = raw.as_array().ok_or_else(|| {
        ConfigError::Invalid(format!("{array}[{index}].{field}: must be an array"))
    })?;
    if reject_empty && values.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{array}[{index}].{field}: an empty array could be mistaken for matching everything; remove the field or give at least one value"
        )));
    }
    Ok(Some(values))
}

fn check_nested_string_array(
    table: &Value,
    array: &str,
    index: usize,
    field: &str,
    reject_empty: bool,
) -> Result<(), ConfigError> {
    let Some(values) = nested_array(table, array, index, field, reject_empty)? else {
        return Ok(());
    };
    for (item, value) in values.iter().enumerate() {
        if value.as_str().is_none_or(|raw| raw.trim().is_empty()) {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}].{field}[{item}]: must be a non-empty string"
            )));
        }
    }
    Ok(())
}

fn check_nested_typed_array<T: FromStr>(
    table: &Value,
    array: &str,
    index: usize,
    field: &str,
    hint: &str,
    reject_empty: bool,
) -> Result<(), ConfigError> {
    let Some(values) = nested_array(table, array, index, field, reject_empty)? else {
        return Ok(());
    };
    for (item, value) in values.iter().enumerate() {
        let valid = value.as_str().is_some_and(|raw| raw.parse::<T>().is_ok());
        if !valid {
            return Err(ConfigError::Invalid(format!(
                "{array}[{index}].{field}[{item}]: expected {hint}"
            )));
        }
    }
    Ok(())
}

fn valid_qtype(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_uppercase().as_str(),
        "A" | "NS"
            | "CNAME"
            | "SOA"
            | "PTR"
            | "MX"
            | "TXT"
            | "AAAA"
            | "SRV"
            | "SVCB"
            | "HTTPS"
            | "ANY"
    ) || raw.trim().parse::<u16>().is_ok()
}

/// In a request line a space ends the path and `?` and `#` start the query and fragment, so a
/// path containing them matches no request.
fn valid_doh_path(path: &str) -> bool {
    path.starts_with('/')
        && !path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'?' || b == b'#')
}

/// Shared by config validation and ACME requests through the control API. RFC 8555 fetches the
/// directory over HTTPS, so http is allowed only for a test CA on this machine. Wildcard names
/// can be proven only with DNS-01.
pub fn validate_acme_request(
    directory_url: Option<&str>,
    domains: &[String],
    contact_email: Option<&str>,
    challenge: &str,
) -> Result<(), String> {
    if !matches!(challenge, "http01" | "dns01") {
        return Err(format!(
            "acme_challenge must be http01 or dns01: {challenge:?}"
        ));
    }
    if let Some(url) = directory_url {
        if !valid_acme_directory_url(url) {
            return Err(format!(
                "acme_directory_url must be an https:// URL; http:// is allowed only for localhost and loopback addresses: {url:?}"
            ));
        }
    }
    for domain in domains {
        let (wildcard, name) = match domain.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, domain.as_str()),
        };
        if !valid_dns_name(name) || name.contains('_') {
            return Err(format!(
                "acme_domains needs host names to put in the certificate: {domain:?}"
            ));
        }
        if wildcard && challenge != "dns01" {
            return Err(format!(
                "Wildcard names can be issued only with dns01: {domain}"
            ));
        }
    }
    if let Some(email) = contact_email {
        let valid = email.split_once('@').is_some_and(|(local, host)| {
            !local.is_empty()
                && !local
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'@')
                && valid_dns_name(host)
                && host.contains('.')
        });
        if !valid {
            return Err(format!(
                "acme_contact_email needs an email address such as ops@example.com: {email:?}"
            ));
        }
    }
    Ok(())
}

fn valid_acme_directory_url(url: &str) -> bool {
    let (secure, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || rest
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((inner, port)) = bracketed.split_once(']') else {
            return false;
        };
        if !port.is_empty()
            && port
                .strip_prefix(':')
                .is_none_or(|p| p.parse::<u16>().is_err())
        {
            return false;
        }
        inner
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                if port.parse::<u16>().is_err() {
                    return false;
                }
                host
            }
            None => authority,
        }
    };
    let ip = host.parse::<IpAddr>().ok();
    if ip.is_none() && !valid_dns_name(host) {
        return false;
    }
    secure || host.eq_ignore_ascii_case("localhost") || ip.is_some_and(|ip| ip.is_loopback())
}

/// Accepts one trailing dot; labels up to 63 octets, the whole name up to 255.
pub(crate) fn valid_dns_name(raw: &str) -> bool {
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Without the trailing dot, lowercased; `None` when not a valid name.
fn normalized_dns_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    valid_dns_name(trimmed).then(|| trimmed.trim_end_matches('.').to_ascii_lowercase())
}

/// The downloader knows only http and https; anything else would be stored and then fail on
/// every refresh.
fn valid_http_url(raw: &str) -> bool {
    let rest = raw
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw.trim().strip_prefix("http://"));
    rest.and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| !authority.is_empty())
}

fn valid_day(raw: &str) -> bool {
    matches!(raw, "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun")
}

pub fn parse_update_rtype(raw: &str) -> Option<u16> {
    let code = match raw {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "NAPTR" => 35,
        "SSHFP" => 44,
        "TLSA" => 52,
        "SVCB" => 64,
        "HTTPS" => 65,
        "URI" => 256,
        "CAA" => 257,
        "ANY" => 255,
        numeric => {
            let code = numeric.parse::<u16>().ok()?;
            if code.to_string() != numeric {
                return None;
            }
            code
        }
    };
    (!matches!(code, 0 | 41 | 249..=254)).then_some(code)
}

/// Minutes since midnight; `None` when out of range.
fn parse_hhmm_checked(raw: &str) -> Option<u16> {
    let (hour, minute) = raw.split_once(':')?;
    let hour: u16 = hour.trim().parse().ok()?;
    let minute: u16 = minute.trim().parse().ok()?;
    (hour < 24 && minute < 60).then_some(hour * 60 + minute)
}

fn validate_optional_time_pair(
    table: &Value,
    array: &str,
    index: usize,
) -> Result<(), ConfigError> {
    let start = table.get("start");
    let end = table.get("end");
    match (start, end) {
        (None, None) => Ok(()),
        (Some(start), Some(end)) => {
            let start = start.as_str().and_then(parse_hhmm_checked).ok_or_else(|| {
                ConfigError::Invalid(format!("{array}[{index}].start must be HH:MM"))
            })?;
            let end = end.as_str().and_then(parse_hhmm_checked).ok_or_else(|| {
                ConfigError::Invalid(format!("{array}[{index}].end must be HH:MM"))
            })?;
            if start == end {
                return Err(ConfigError::Invalid(format!(
                    "{array}[{index}] start and end must differ"
                )));
            }
            Ok(())
        }
        _ => Err(ConfigError::Invalid(format!(
            "{array}[{index}]: start and end must be set together"
        ))),
    }
}

/// Fail open, or fail closed in two ways.
pub(crate) const WASM_FAIL_MODE_VALUES: [&str; 3] = ["closed-refuse", "closed-block", "open"];

fn check_nested_int_range<T>(root: &Value, array_key: &str, field: &str) -> Result<(), ConfigError>
where
    T: TryFrom<i64>,
{
    for (idx, value) in garr(root, array_key).iter().enumerate() {
        if let Some(raw_field) = value.get(field) {
            let i = raw_field.as_int().ok_or_else(|| {
                ConfigError::Invalid(format!("{array_key}[{idx}].{field}: must be an integer"))
            })?;
            T::try_from(i).map_err(|_| {
                ConfigError::Invalid(format!(
                    "{array_key}[{idx}].{field}: integer out of range (={i})"
                ))
            })?;
        }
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

/// The two keys go together; either alone does nothing. The control server listens only on
/// loopback, so the proxy connects from loopback too.
/// `https` is whether `control_listen_https` is set; it answers only at a public origin.
/// DoH and the dashboard split a shared address by path, so their paths must not overlap.
/// Browsers send no client certificate, so `tls_client_ca` is refused there.
fn check_shared_dashboard(cfg: &Config, addr: SocketAddr) -> Result<(), ConfigError> {
    if cfg.tls_client_ca.is_some() {
        return Err(ConfigError::Invalid(format!(
            "tls_client_ca cannot be used while control_listen_https shares {addr} with listen_doh: browsers send no client certificate. Give the dashboard its own address or remove tls_client_ca"
        )));
    }
    let taken = onetdns_core::dashboard_path_overlap(&cfg.doh_path, true)
        .map(|dashboard| ("doh_path", cfg.doh_path.as_str(), dashboard))
        .or_else(|| {
            cfg.ohttp_relays.iter().find_map(|relay| {
                onetdns_core::dashboard_path_overlap(&relay.path, false)
                    .map(|dashboard| ("ohttp_relays", relay.path.as_str(), dashboard))
            })
        });
    if let Some((key, path, dashboard)) = taken {
        return Err(ConfigError::Invalid(format!(
            "{key} path {path:?} overlaps the dashboard path {dashboard} on {addr}, which control_listen_https shares with listen_doh; choose another path"
        )));
    }
    Ok(())
}

fn validate_control_proxy(
    proxies: &[IpNet],
    origins: &[HttpsOrigin],
    allow: &[IpNet],
    https: bool,
) -> Result<(), ConfigError> {
    if !allow.is_empty() && !https && proxies.is_empty() {
        return Err(ConfigError::Invalid(
            "control_allow needs control_listen_https or control_trusted_proxies".into(),
        ));
    }
    if origins.is_empty() && (https || !proxies.is_empty()) {
        return Err(ConfigError::Invalid(
            "Set control_public_origins to the HTTPS address the dashboard is reached at, like https://admin.example.com; control_listen_https and control_trusted_proxies answer only there".into(),
        ));
    }
    if !origins.is_empty() && proxies.is_empty() && !https {
        return Err(ConfigError::Invalid(
            "control_public_origins needs control_listen_https, or control_trusted_proxies with the address of the reverse proxy serving the dashboard".into(),
        ));
    }
    for net in proxies {
        let loopback = net.network().is_loopback()
            && match net.network() {
                IpAddr::V4(_) => net.prefix_len() >= 8,
                IpAddr::V6(_) => net.prefix_len() == 128,
            };
        if !loopback {
            return Err(ConfigError::Invalid(format!(
                "control_trusted_proxies can hold only local addresses, because the management server listens only on a local address: {net}"
            )));
        }
    }
    Ok(())
}

fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_cluster_peer_url(raw: &str) -> Result<(), ConfigError> {
    let peer = raw.trim();
    let Some(host_port) = peer
        .strip_prefix("https://")
        .or_else(|| peer.strip_prefix("http://"))
    else {
        return Err(ConfigError::Invalid(format!(
            "`cluster_peers` entries must be `https://host[:port]`: '{raw}'"
        )));
    };
    let authority = host_port.split(['/', '?', '#']).next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    if host.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "A `cluster_peers` entry has no host: '{raw}'"
        )));
    }
    if peer.starts_with("http://") {
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
        if !loopback {
            return Err(ConfigError::Invalid(format!(
                "`cluster_peers` receive the control plane token, so use `https://` for peers that are not on loopback: '{raw}'"
            )));
        }
    }
    Ok(())
}

fn validate_dns64_prefix(raw: &str) -> Result<(), ConfigError> {
    let (address, prefix) = raw.split_once('/').ok_or_else(|| {
        ConfigError::Invalid("dns64_prefix must be IPv6/prefix (for example 64:ff9b::/96)".into())
    })?;
    address.parse::<Ipv6Addr>().map_err(|_| {
        ConfigError::Invalid(format!("Invalid IPv6 address in dns64_prefix: '{address}'"))
    })?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| ConfigError::Invalid(format!("Invalid dns64_prefix length: '{prefix}'")))?;
    if prefix != 96 {
        return Err(ConfigError::Invalid(format!(
            "The DNS64 synthesizer supports only the RFC 6052 /96 prefix (got /{prefix})"
        )));
    }
    Ok(())
}

/// Base64 decoding to at least `min_decoded` bytes.
fn valid_base64_secret(raw: &str, min_decoded: usize) -> bool {
    let value = raw.trim();
    if value.is_empty() || value.len() % 4 != 0 {
        return false;
    }
    let mut padding = 0usize;
    for (index, byte) in value.bytes().enumerate() {
        let is_padding = byte == b'=';
        if is_padding {
            padding += 1;
            if index < value.len().saturating_sub(2) || padding > 2 {
                return false;
            }
        } else if padding != 0 || !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')) {
            return false;
        }
    }
    value.len() / 4 * 3 - padding >= min_decoded
}

fn dec_lzkind(s: &str) -> LocalZoneKind {
    match s {
        "deny" => LocalZoneKind::Deny,
        "static" => LocalZoneKind::Static,
        "redirect" => LocalZoneKind::Redirect,
        "always_null" => LocalZoneKind::AlwaysNull,
        "transparent" => LocalZoneKind::Transparent,
        _ => LocalZoneKind::Refuse,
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
fn table(value: &Value) -> Result<&Value, Problem> {
    match value {
        Value::Table(_) => Ok(value),
        _ => Err(Problem::new("must be a table")),
    }
}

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
        })
    }
}

impl Item for LocalZone {
    const KIND: Kind = Kind::Table;

    fn read(value: &Value) -> Result<Self, Problem> {
        let t = table(value)?;
        Ok(LocalZone {
            name: gstr(t, "name").unwrap_or_default(),
            kind: dec_lzkind(gstr(t, "kind").as_deref().unwrap_or("refuse")),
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

    /// Conditions that do not hold are not refused; the operator decides what to enable, and the
    /// server only says it will not work.
    fn saved_with_advisory(toml: &str) -> bool {
        Config::from_toml_str(toml)
            .map(|cfg| !cfg.advisories().is_empty())
            .unwrap_or(false)
    }

    #[test]
    fn defaults_validate() {
        let config = Config::default();
        config.validate().unwrap();
        assert!(config.dnssec_strict, "DNSSEC 활성화 시 기본은 fail-closed");
        assert_eq!(
            config.cookies,
            CookieMode::Lenient,
            "쿠키를 모르는 클라이언트는 허용하되 지원하는 클라이언트에는 기본으로 발급"
        );
    }

    #[test]
    fn dhcp6_interface_index_is_bounded_and_visible() {
        let config = Config::from_toml_str("dhcp6_interface_index = 17\n").unwrap();
        assert_eq!(config.dhcp6_interface_index, 17);
        assert!(config
            .effective_json()
            .contains("\"dhcp6_interface_index\":17"));
        assert!(Config::from_toml_str("dhcp6_interface_index = 4294967296\n").is_err());
    }

    #[test]
    fn dhcp_lease_lifetime_must_fit_the_wire() {
        assert!(Config::from_toml_str("dhcp_lease_secs = 0\n").is_err());
        assert!(Config::from_toml_str("dhcp_lease_secs = 4294967296\n").is_err());
        assert_eq!(
            Config::from_toml_str("dhcp_lease_secs = 4294967295\n")
                .unwrap()
                .dhcp_lease_secs,
            u64::from(u32::MAX)
        );
    }

    #[test]
    fn cookie_default_and_explicit_modes_are_distinct() {
        assert_eq!(
            Config::from_toml_str("").unwrap().cookies,
            CookieMode::Lenient
        );
        assert_eq!(
            Config::from_toml_str("cookies = \"off\"\n")
                .unwrap()
                .cookies,
            CookieMode::Off
        );
        assert_eq!(
            Config::from_toml_str("cookies = \"strict\"\n")
                .unwrap()
                .cookies,
            CookieMode::Strict
        );
    }

    #[test]
    fn strict_cookies_without_tcp_are_flagged() {
        let flagged = |toml: &str| {
            Config::from_toml_str(toml)
                .unwrap()
                .advisories()
                .iter()
                .any(|warning| warning.contains("`cookies = \"strict\"`"))
        };
        let listen = "listen = [\"127.0.0.1:15353\"]\ncookies = \"strict\"\n";
        assert!(flagged(&format!("{listen}do_tcp = false\n")));
        assert!(!flagged(listen));
        assert!(!flagged(&format!(
            "{listen}do_tcp = false\ndo_udp = false\n"
        )));
        assert!(!flagged(
            "listen = []\ncookies = \"strict\"\ndo_tcp = false\n"
        ));
    }

    #[test]
    fn removed_udp_worker_overlap_is_rejected() {
        let error = Config::from_toml_str("udp_worker_overlap = 2\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("Unknown configuration key: udp_worker_overlap"));
        assert!(KEYS.iter().all(|key| key.name != "udp_worker_overlap"));
    }

    #[test]
    fn tsig_secret_is_shared_and_redacted() {
        let secret = "MDEyMzQ1Njc4OWFiY2RlZg==";
        let config = Config::from_toml_str(&format!(
            "[[tsig_keys]]\nname = \"transfer.example\"\nsecret = \"{secret}\"\n"
        ))
        .unwrap();
        let cloned = config.clone();
        assert_eq!(
            config.tsig_keys[0].secret.as_ptr(),
            cloned.tsig_keys[0].secret.as_ptr()
        );
        assert!(!format!("{:?}", config.tsig_keys[0]).contains(secret));
    }

    #[test]
    fn raft_secrets_are_shared_and_redacted() {
        let shared: SecretString = "cluster-shared-secret-32-bytes!!".to_string().into();
        let node: SecretString = "0123456789abcdef0123456789abcdef".to_string().into();
        let shared_clone = shared.clone();
        let node_clone = node.clone();

        assert_eq!(shared.as_ptr(), shared_clone.as_ptr());
        assert_eq!(node.as_ptr(), node_clone.as_ptr());
        assert_eq!(format!("{shared:?}"), "<redacted>");
        assert_eq!(format!("{node:?}"), "<redacted>");
    }

    #[test]
    fn management_credentials_are_shared_and_redacted() {
        let config = Config::from_toml_str(
            "control_token = \"primary-token-secret\"\n\
             control_admin_tokens = [\"admin-token-secret\"]\n\
             control_readonly_tokens = [\"readonly-token-secret\"]\n\
             zones_etcd_user = \"dns\"\n\
             zones_etcd_password = \"etcd-password-secret\"\n\
             zones_postgres = \"postgres://dns:postgres-password-secret@127.0.0.1/zones\"\n\
             zones_mysql = \"mysql://dns:mysql-password-secret@127.0.0.1/zones\"\n\
             [[users]]\n\
             name = \"admin\"\n\
             password_hash = \"password-hash-secret\"\n\
             role = \"admin\"\n",
        )
        .unwrap();
        let cloned = config.clone();

        assert_eq!(config.control_token.as_ptr(), cloned.control_token.as_ptr());
        assert_eq!(
            config.control_admin_tokens[0].as_ptr(),
            cloned.control_admin_tokens[0].as_ptr()
        );
        assert_eq!(
            config.control_readonly_tokens[0].as_ptr(),
            cloned.control_readonly_tokens[0].as_ptr()
        );
        assert_eq!(
            config.users[0].password_hash.as_ptr(),
            cloned.users[0].password_hash.as_ptr()
        );
        assert_eq!(
            config.zones_etcd_password.as_ref().unwrap().as_ptr(),
            cloned.zones_etcd_password.as_ref().unwrap().as_ptr()
        );
        assert_eq!(
            config.zones_postgres.as_ref().unwrap().as_ptr(),
            cloned.zones_postgres.as_ref().unwrap().as_ptr()
        );
        assert_eq!(
            config.zones_mysql.as_ref().unwrap().as_ptr(),
            cloned.zones_mysql.as_ref().unwrap().as_ptr()
        );
        let debug = format!("{config:?}");
        for secret in [
            "primary-token-secret",
            "admin-token-secret",
            "readonly-token-secret",
            "password-hash-secret",
            "etcd-password-secret",
            "postgres-password-secret",
            "mysql-password-secret",
        ] {
            assert!(
                !debug.contains(secret),
                "디버그 출력에서 비밀값 가림: {secret}"
            );
        }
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
    /// A bad `rebind_allow` name is filtered at runtime and the exception vanishes; a bad
    /// `domain_insecure` name fails resolver setup. The server name goes in one TXT string, so over
    /// 255 bytes no answer can be built.
    fn values_dropped_or_fatal_at_runtime_are_rejected() {
        for text in [
            "rebind_allow = [\"bad name\"]\n",
            "domain_insecure = [\"a..b\"]\n",
            "name_ratelimit_labels = 0\n",
            "name_ratelimit_labels = 128\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        let long = format!("identity = \"{}\"\n", "x".repeat(256));
        assert!(Config::from_toml_str(&long).is_err());
        let long = format!("nsid = \"{}\"\n", "x".repeat(256));
        assert!(Config::from_toml_str(&long).is_err());
        Config::from_toml_str(
            "rebind_allow = [\"*.corp.example\", \"lan.\"]\ndomain_insecure = [\"test.example\"]\nidentity = \"ns1\"\n",
        )
        .expect("올바른 이름은 받아들인다");
    }

    #[test]
    /// Such values would be stored and then fail at service start, or, for router advertisements,
    /// turn off without a warning.
    fn unsendable_edge_service_values_are_rejected() {
        for text in [
            "dhcp_local_domain = \"bad domain\"\n",
            "dhcp_tftp_server = \"bogus\"\n",
            "dhcp_tftp_server = \"fd00::1\"\n",
            "dhcp6_dns = [\"10.0.0.1\"]\n",
            "ra_prefix = \"fd31:e5e5::\"\n",
            "ra_prefix = \"fd31:e5e5::/129\"\n",
            "ra_prefix = \"fd31:e5e5::1/64\"\n",
            "ra_prefix = \"10.0.0.0/8\"\n",
            "ra_interval = 0\n",
            "ra_interval = 100000\n",
            "ra_router_lifetime = 65535\n",
            "ra_interval = 600\nra_router_lifetime = 300\n",
            "ra_mtu = 100\n",
            "ra_dns = [\"10.0.0.53\"]\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        let long = format!("dhcp_boot_file = \"{}\"\n", "b".repeat(256));
        assert!(Config::from_toml_str(&long).is_err());
        Config::from_toml_str(
            "dhcp_local_domain = \"home.arpa\"\ndhcp_tftp_server = \"10.0.0.2\"\ndhcp6_dns = [\"fd00::53\"]\nra_prefix = \"fd31:e5e5::/64\"\nra_interval = 30\nra_router_lifetime = 0\nra_mtu = 1500\nra_dns = [\"fd00::53\"]\n",
        )
        .expect("쓸 수 있는 값은 받아들인다");
    }

    #[test]
    /// Such values pass validation and then fail on every zone load, or stay as rules matching no
    /// request.
    fn unusable_authority_values_are_rejected() {
        for text in [
            "zones_db_table = \"\"\n",
            "zones_sql_table = \"bad;drop\"\n",
            "zones_etcd_prefix = \"\"\n",
            "zones_lmdb = \"\"\n",
            "zones_etcd = \"http://127.0.0.1:2379\"\nzones_etcd_user = \"u\"\n",
            "zones_etcd = \"http://127.0.0.1:2379\"\nzones_etcd_password = \"p\"\n",
            "catalog_serve = \"bad..name\"\n",
            "zones_etcd = \"https://127.0.0.1:2379\"\n",
            "zonemd_reject_absence = true\n",
            "[[tsig_keys]]\nname = \"k1.\"\nsecret = \"c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ==\"\n[[tsig_keys]]\nname = \"K1\"\nsecret = \"c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ==\"\n",
            "[[update_policy]]\naction = \"grant\"\nidentity = \"nokey.\"\nname = \"*\"\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        Config::from_toml_str(
            "zones_sql_table = \"dns.zones\"\ncatalog_serve = \"catalog.example\"\n[[tsig_keys]]\nname = \"k1.\"\nsecret = \"c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ==\"\n[[update_policy]]\naction = \"grant\"\nidentity = \"K1\"\nname = \"*\"\n",
        )
        .expect("쓸 수 있는 값은 받아들인다");
    }

    #[test]
    /// A source address that fails to parse would turn into none, and an unknown ACME method would
    /// run as another, so the stored value and the behavior would disagree.
    fn unusable_protocol_values_are_rejected() {
        for text in [
            "query_source = \"not-an-ip\"\n",
            "query_source = \"::1\"\n",
            "query_source_v6 = \"127.0.0.1\"\n",
            "edns_padding_block = 70000\n",
            "edns_tcp_keepalive_secs = 100000\n",
            "ecs_mode = \"send\"\n",
            "doh_path = \"\"\n",
            "doh_path = \"no-slash\"\n",
            "doh_path = \"/a b\"\n",
            "odoh_target = true\n",
            "ohttp_gateway = true\n",
            "[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://gw.example/.well-known/ohttp-gateway\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/dns-query\"\ngateway = \"https://gw.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/dns-query/client\"\ngateway = \"https://gw.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/.well-known/ohttp-gateway\"\ngateway = \"https://gw.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"relay\"\ngateway = \"https://gw.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://gw.example\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"http://gw.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://gw.example/g\"\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://other.example/g\"\n",
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\n",
            "odoh_proxy_targets = [\"https://odoh.example/dns-query\"]\n",
            "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example\"]\n",
            "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"tls://odoh.example/q\"]\n",
            "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/a b\"]\n",
            "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/q?x=1\"]\n",
            "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/q\", \"https://ODOH.example/q\"]\n",
            "dnscrypt_provider_name = \"\"\n",
            "dnscrypt_provider_name = \"not a name!\"\n",
            "acme_challenge = \"tls-alpn-01\"\n",
            "update_channel = \"beta\"\n",
            "acme_directory_url = \"not a url\"\n",
            "acme_directory_url = \"http://ca.example/dir\"\n",
            "acme_contact_email = \"not-an-email\"\n",
            "acme_domains = [\"bad name!\"]\n",
            "acme_domains = [\"*.example.com\"]\n",
            "acme_cert_file = \"\"\n",
            "acme_cert_file = \"cert.pem\"\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        Config::from_toml_str("acme_directory_url = \"http://127.0.0.1:14000/dir\"\nacme_challenge = \"dns01\"\nacme_domains = [\"*.example.com\", \"dns.example.com\"]\nacme_contact_email = \"ops@example.com\"\nacme_cert_file = \"c.pem\"\nacme_key_file = \"k.pem\"\necs_mode = \"send\"\necs_custom_ip = \"203.0.113.0\"\nquery_source = \"127.0.0.1\"\nedns_tcp_keepalive_secs = 6553\n")
            .expect("쓸 수 있는 값은 받아들인다");
        Config::from_toml_str("listen_doh = [\"127.0.0.1:8443\"]\nodoh_target = true\n")
            .expect("an ODoH target with a DoH listener");
        Config::from_toml_str("listen_doh = [\"127.0.0.1:8443\"]\nohttp_gateway = true\n")
            .expect("an OHTTP gateway with a DoH listener");
        let relays = Config::from_toml_str(
            "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay/a\"\ngateway = \"https://gw.example/.well-known/ohttp-gateway\"\n[[ohttp_relays]]\npath = \"/dns-queryx\"\ngateway = \"https://[2001:db8::1]:8443/g#gw.example\"\n",
        )
        .expect("OHTTP relays with a DoH listener");
        assert_eq!(relays.ohttp_relays[0].path, "/relay/a");
        assert_eq!(
            relays.ohttp_relays[1].gateway,
            "https://[2001:db8::1]:8443/g#gw.example"
        );
        Config::from_toml_str("listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/dns-query\", \"https://[2001:db8::1]:8443/q#odoh.example\"]\n")
            .expect("ODoH proxy targets with a DoH listener");
    }

    #[test]
    fn update_channel_defaults_to_stable() {
        assert_eq!(Config::default().update_channel, UpdateChannel::Stable);
        let cfg = Config::from_toml_str("update_channel = \"alpha\"\n").expect("alpha");
        assert_eq!(cfg.update_channel, UpdateChannel::Alpha);
    }

    #[test]
    /// Such values pass validation, and the server then does not start.
    fn split_and_family_contradictions_are_rejected() {
        for text in [
            "do_ip4 = false\ndo_ip6 = false\n",
            "prefer_ip4 = true\nprefer_ip6 = true\n",
            "backend = \"split\"\nsplit_recurse = [\"bad name\"]\n",
            "backend = \"split\"\nsplit_recurse = [\"corp.example\"]\nsplit_forward = [\"Corp.Example.\"]\n",
            "backend = \"split\"\nlocal_a = [[\"host.lan\", \"192.0.2.1\"], [\"HOST.lan.\", \"192.0.2.2\"]]\n",
            "views = [{ name = \"lo\", clients = [\"127.0.0.1/32\"], local_a = [[\"bad..name\", \"192.0.2.1\"]] }]\n",
            "views = [{ name = \"lo\", clients = [\"127.0.0.1/32\"], local_aaaa = [[\"a b.lan\", \"2001:db8::1\"]] }]\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        Config::from_toml_str(
            "views = [{ name = \"lo\", clients = [\"127.0.0.1/32\"], local_a = [[\"host.lan\", \"192.0.2.1\"]] }]\n",
        )
        .expect("올바른 이름을 가진 뷰는 받아들인다");
    }

    #[test]
    /// A zone listed twice has no single action, and records outside static and redirect zones are
    /// used nowhere.
    fn ambiguous_or_unused_local_zone_values_are_rejected() {
        for text in [
            "local_zones = [{ name = \"corp.example\", kind = \"deny\" }, { name = \"Corp.Example.\", kind = \"transparent\" }]\n",
            "local_zones = [{ name = \"corp.example\", kind = \"deny\", records = [\"192.0.2.1\"] }]\n",
            "local_zones = [{ name = \"a.corp.example\", kind = \"transparent\", records = [\"192.0.2.1\"] }]\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        Config::from_toml_str(
            "local_zones = [{ name = \"corp.example\", kind = \"deny\" }, { name = \"api.corp.example\", kind = \"transparent\" }, { name = \".\", kind = \"refuse\" }]\n",
        )
        .expect("겹치는 영역과 루트 영역은 받아들인다");
        Config::from_toml_str(
            "backend = \"split\"\nsplit_recurse = [\"corp.example\"]\nsplit_forward = [\"public.example\"]\n",
        )
        .expect("겹치지 않는 분할 이름은 받아들인다");
    }

    #[test]
    /// A bare value in static, or a name outside the zone, has no name to answer for. A name on a
    /// redirect value suggests per-name answers, but the whole zone gets the same one.
    fn static_and_redirect_records_follow_their_kind() {
        for text in [
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"192.0.2.1\"] }]
",
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"www.other.example 192.0.2.1\"] }]
",
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"xcorp.example 192.0.2.1\"] }]
",
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"www.corp.example 192.0.2.1\", \"www.corp.example alias.example\"] }]
",
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"www.corp.example a.example\", \"www.corp.example b.example\"] }]
",
            "local_zones = [{ name = \"corp.example\", kind = \"redirect\", records = [\"www.corp.example 192.0.2.1\"] }]
",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        let cfg = Config::from_toml_str(
            "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"corp.example 192.0.2.1\", \"WWW.corp.example. 192.0.2.2\", \"www.corp.example 2001:db8::2\", \"mail.corp.example www.corp.example\"] }]
",
        )
        .unwrap();
        assert_eq!(
            cfg.local_zones[0].answers().unwrap(),
            vec![
                (
                    "corp.example".to_string(),
                    LocalAnswer::Addresses(vec!["192.0.2.1".parse().unwrap()])
                ),
                (
                    "www.corp.example".to_string(),
                    LocalAnswer::Addresses(vec![
                        "192.0.2.2".parse().unwrap(),
                        "2001:db8::2".parse().unwrap()
                    ])
                ),
                (
                    "mail.corp.example".to_string(),
                    LocalAnswer::Alias("www.corp.example".to_string())
                ),
            ]
        );
        let root = Config::from_toml_str(
            "local_zones = [{ name = \".\", kind = \"static\", records = [\"router.lan 192.0.2.9\"] }]
",
        )
        .unwrap();
        assert_eq!(root.local_zones[0].answers().unwrap()[0].0, "router.lan");
    }

    #[test]
    /// Unreachable URLs, port 0 and rewrite answers that are not names would show up only as
    /// failure logs or broken answers after start.
    fn unusable_urls_ports_and_rewrite_answers_are_rejected() {
        for text in [
            "blocklist_urls = [\"ftp://x/y\"]
",
            "rpz_urls = [\"notaurl\"]
",
            "rpz_urls = [\"https:///path\"]
",
            "cachedb_redis_port = 0
",
            "[[rewrites]]
domain = \"rw.example\"
answer = \"not valid answer!!\"
",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
        Config::from_toml_str(
            "blocklist_urls = [\"https://lists.example/a.txt\"]
rpz_urls = [\"http://rpz.example\"]
[[rewrites]]
domain = \"rw.example\"
answer = \"target.example\"
",
        )
        .expect("쓸 수 있는 값은 받아들인다");
    }

    #[test]
    /// Dropping to root would change nothing.
    fn privilege_drop_configuration_requires_non_root_user_and_group() {
        // Values wrong in themselves are refused: an empty name or root is no one to drop to.
        for text in [
            "run_as_user = \"\"\n",
            "run_as_user = \"root\"\n",
            "run_as_user = \"00\"\n",
            "run_as_user = \"dns\"\nrun_as_group = \"\"\n",
            "run_as_user = \"dns\"\nrun_as_group = \"root\"\n",
            "run_as_user = \"dns\"\nrun_as_group = \"0\"\n",
        ] {
            assert!(
                Config::from_toml_str(text).is_err(),
                "값이 틀렸으면 거절: {text:?}"
            );
        }
        // A missing pair is advised, not refused.
        assert!(saved_with_advisory("run_as_group = \"dns\"\n"));
        Config::from_toml_str("run_as_user = \"dns\"\nrun_as_group = \"dns\"\n")
            .expect("비-root 사용자/그룹은 허용");
        Config::from_toml_str("run_as_user = \"65534\"\nrun_as_group = \"65534\"\n")
            .expect("비-root 숫자 UID/GID는 허용");
        assert_eq!(
            saved_with_advisory("run_as_user = \"dns\"\n"),
            !cfg!(target_os = "linux"),
            "권한 낮추기가 없는 운영체제에서는 그대로 실행된다는 것을 알려야 한다"
        );
    }

    #[test]
    /// Name resolution there would loop during startup.
    fn raft_addresses_never_require_os_dns() {
        let pubkey = "b".repeat(64);
        let mut config = Config {
            cluster_raft: true,
            cluster_node_id: 1,
            cluster_raft_listen: Some("127.0.0.1:7001".into()),
            cluster_raft_peers: vec![format!("2@[::1]:7002#{pubkey}")],
            cluster_raft_secret: "x".repeat(32).into(),
            cluster_raft_node_key: "a".repeat(64).into(),
            ..Config::default()
        };
        assert!(config.validate().is_ok());

        config.cluster_raft_listen = Some("localhost:7001".into());
        assert!(config.validate().is_err());

        config.cluster_raft_listen = Some("127.0.0.1:7001".into());
        config.cluster_raft_peers = vec![format!("2@raft-peer.example:7002#{pubkey}")];
        assert!(config.validate().is_err());
    }

    #[test]
    /// Without them anyone could join consensus. As a warning the check would pass and the server
    /// still not start; a node without public keys drops out at runtime, so each such node would
    /// lead alone and consensus would split.
    fn raft_requires_node_key_and_peer_pubkeys() {
        let pubkey = "b".repeat(64);
        let base = Config {
            cluster_raft: true,
            cluster_node_id: 1,
            cluster_raft_listen: Some("127.0.0.1:7001".into()),
            cluster_raft_peers: vec![format!("2@127.0.0.1:7002#{pubkey}")],
            cluster_raft_secret: "x".repeat(32).into(),
            cluster_raft_node_key: "a".repeat(64).into(),
            ..Config::default()
        };
        assert!(base.validate().is_ok());

        let mut no_key = base.clone();
        no_key.cluster_raft_node_key = String::new().into();
        assert!(no_key.validate().is_err());

        let mut short_secret = base.clone();
        short_secret.cluster_raft_secret = "x".repeat(31).into();
        assert!(short_secret.validate().is_err());

        let mut no_peer_key = base.clone();
        no_peer_key.cluster_raft_peers = vec!["2@127.0.0.1:7002".into()];
        assert!(no_peer_key.validate().is_err());

        let mut dup_pubkey = base.clone();
        dup_pubkey.cluster_raft_peers = vec![
            format!("2@127.0.0.1:7002#{pubkey}"),
            format!("3@127.0.0.1:7003#{}", pubkey.to_uppercase()),
        ];
        assert!(dup_pubkey.validate().is_err(), "중복 peer 공개키는 거부");
    }

    #[test]
    /// Without the secret, anyone able to write to Redis could plant answers this server sends.
    fn shared_cache_requires_secret_and_masks_credentials() {
        let base = Config {
            cachedb_redis_host: Some("127.0.0.1".into()),
            cachedb_redis_secret: "s".repeat(32).into(),
            ..Config::default()
        };
        assert!(base.validate().is_ok());

        let mut short_secret = base.clone();
        short_secret.cachedb_redis_secret = "s".repeat(31).into();
        assert!(short_secret.validate().is_err());

        let mut without_cache = short_secret.clone();
        without_cache.cachedb_redis_host = None;
        assert!(without_cache.validate().is_ok(), "공유 캐시를 쓸 때만 요구");

        let mut username_only = base.clone();
        username_only.cachedb_redis_username = Some("dns".into());
        assert!(username_only.validate().is_err());

        let mut ca_without_tls = base.clone();
        ca_without_tls.cachedb_redis_tls_ca = Some("redis-ca.pem".into());
        assert!(ca_without_tls.validate().is_err());

        let toml = concat!(
            "cachedb_redis_host = \"127.0.0.1\"\n",
            "cachedb_redis_secret = \"shared-cache-secret-0123456789abcdef\"\n",
            "cachedb_redis_username = \"dns\"\n",
            "cachedb_redis_password = \"redis-password-secret\"\n",
            "cachedb_redis_tls = true\n",
            "cachedb_redis_tls_ca = \"redis-ca.pem\"\n",
        );
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.cachedb_redis_username.as_deref(), Some("dns"));
        assert!(cfg.cachedb_redis_tls);
        assert_eq!(
            cfg.cachedb_redis_tls_ca.as_deref(),
            Some(std::path::Path::new("redis-ca.pem"))
        );
        let json = cfg.effective_json();
        assert!(!json.contains("shared-cache-secret"), "비밀 키 마스킹");
        assert!(!json.contains("redis-password-secret"), "비밀번호 마스킹");
        assert!(json.contains("\"cachedb_redis_secret_set\":true"));
        assert!(json.contains("\"cachedb_redis_password_set\":true"));
    }

    #[test]
    fn upstream_proxy_is_parsed_and_its_password_kept_secret() {
        let cfg = Config::from_toml_str(concat!(
            "upstream_urls = [\"tls://dns.example#dns.example\", \"https://dns.example/dns-query\"]\n",
            "upstream_proxy = \"SOCKS5://[::1]:9050\"\n",
            "upstream_proxy_username = \"onet\"\n",
            "upstream_proxy_password = \"proxy-password-secret\"\n",
        ))
        .unwrap();
        assert_eq!(cfg.upstream_proxy, Some("[::1]:9050".parse().unwrap()));
        assert_eq!(cfg.upstream_proxy_username.as_deref(), Some("onet"));
        assert!(!format!("{cfg:?}").contains("proxy-password-secret"));
        let json = cfg.effective_json();
        assert!(!json.contains("proxy-password-secret"));
        assert!(json.contains("\"upstream_proxy\":\"socks5://[::1]:9050\""));
        assert!(json.contains("\"upstream_proxy_password_set\":true"));

        let default_port = Config::from_toml_str(concat!(
            "upstream_urls = [\"tls://192.0.2.1\"]\n",
            "upstream_proxy = \"socks5://127.0.0.1\"\n",
        ))
        .unwrap();
        assert_eq!(
            default_port.upstream_proxy,
            Some("127.0.0.1:1080".parse().unwrap())
        );

        for proxy in [
            "127.0.0.1:9050",
            "socks4://127.0.0.1:9050",
            "socks5h://127.0.0.1:9050",
            "socks5://localhost:9050",
            "socks5://user:pass@127.0.0.1:9050",
            "socks5://127.0.0.1:0",
            "socks5://127.0.0.1:9050/",
        ] {
            let toml =
                format!("upstream_urls = [\"tls://192.0.2.1\"]\nupstream_proxy = \"{proxy}\"\n");
            assert!(Config::from_toml_str(&toml).is_err(), "{proxy}");
        }
    }

    #[test]
    /// A query sent around the proxy would reveal what the proxy is there to hide.
    fn upstream_proxy_refuses_upstreams_it_cannot_carry() {
        let base = Config {
            upstreams: vec![],
            upstream_urls: vec!["tls://192.0.2.1#dns.example".into()],
            upstream_proxy: Some("127.0.0.1:9050".parse().unwrap()),
            ..Config::default()
        };
        base.validate().unwrap();

        let default_urls = Config {
            upstream_proxy: base.upstream_proxy,
            ..Config::default()
        };
        let error = default_urls.validate().unwrap_err().to_string();
        assert!(error.contains("CONNECT-UDP"), "{error}");

        let mut plain = base.clone();
        plain.upstreams = vec!["192.0.2.53".parse().unwrap()];
        assert!(plain.validate().is_err());

        for url in ["udp://192.0.2.1", "tcp://192.0.2.1", "192.0.2.1"] {
            let mut fallback = base.clone();
            fallback.fallback_upstreams = vec![url.into()];
            let error = fallback.validate().unwrap_err().to_string();
            assert!(error.contains("plain DNS"), "{url}: {error}");
        }

        let mut dnscrypt = base.clone();
        dnscrypt.upstream_urls = vec!["sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20".into()];
        let error = dnscrypt.validate().unwrap_err().to_string();
        assert!(error.contains("DNSCrypt"), "{error}");

        let mut odoh = base.clone();
        odoh.upstream_urls =
            vec!["odoh://192.0.2.1/proxy?targethost=198.51.100.2&targetpath=/dns-query".into()];
        let error = odoh.validate().unwrap_err().to_string();
        assert!(error.contains("Oblivious DoH"), "{error}");

        let mut ohttp = base.clone();
        ohttp.upstream_urls =
            vec!["ohttp://192.0.2.1/relay?targethost=198.51.100.2&targetpath=/dns-query".into()];
        let error = ohttp.validate().unwrap_err().to_string();
        assert!(error.contains("Oblivious HTTP"), "{error}");

        let mut client = base.clone();
        client.clients = vec![ClientConfig {
            name: "laptop".into(),
            upstreams: vec!["quic://192.0.2.1".into()],
            ..ClientConfig::default()
        }];
        let error = client.validate().unwrap_err().to_string();
        assert!(error.contains("client 'laptop'"), "{error}");

        let mut recurse = base.clone();
        recurse.backend = BackendKind::Recurse;
        assert!(recurse.validate().is_err());

        let mut split = base.clone();
        split.backend = BackendKind::Split;
        assert!(split
            .advisories()
            .iter()
            .any(|warning| warning.contains("upstream_proxy")));

        let mut revocation = base.clone();
        revocation.tls_revocation = "ocsp".into();
        revocation.validate().unwrap();
        assert!(revocation
            .advisories()
            .iter()
            .any(|warning| warning.contains("tls_revocation")));
        assert!(base.advisories().is_empty(), "{:?}", base.advisories());
    }

    #[test]
    fn upstream_proxy_credentials_go_together_and_fit_socks5() {
        let base = Config {
            upstream_urls: vec!["https://192.0.2.1/dns-query".into()],
            upstream_proxy: Some("127.0.0.1:9050".parse().unwrap()),
            upstream_proxy_username: Some("onet".into()),
            upstream_proxy_password: Some("secret".into()),
            ..Config::default()
        };
        base.validate().unwrap();

        let mut username_only = base.clone();
        username_only.upstream_proxy_password = None;
        assert!(username_only.validate().is_err());

        let mut long_password = base.clone();
        long_password.upstream_proxy_password = Some("p".repeat(256).into());
        assert!(long_password.validate().is_err());

        let mut empty_username = base.clone();
        empty_username.upstream_proxy_username = Some(String::new());
        assert!(empty_username.validate().is_err());

        let mut without_proxy = base.clone();
        without_proxy.upstream_proxy = None;
        without_proxy.validate().unwrap();
        assert!(without_proxy
            .advisories()
            .iter()
            .any(|warning| warning.contains("upstream_proxy_username")));
    }

    #[test]
    /// Without `control_listen_https` the two keys go together, proxies must be local and origins
    /// path-less HTTPS. Origins are normalized to the form browsers send in Origin.
    fn dashboard_reverse_proxy_settings_are_validated() {
        let parsed = Config::from_toml_str(
            "control_trusted_proxies = [\"127.0.0.1/32\"]\n\
             control_public_origins = [\"HTTPS://Admin.Example.com:443\"]\n",
        )
        .expect("정상 설정이 거부됨");
        assert_eq!(
            parsed.control_public_origins[0].to_string(),
            "https://admin.example.com"
        );
        assert!(parsed.validate().is_ok());

        for (proxies, origins) in [
            ("[\"127.0.0.1/32\"]", "[\"http://admin.example.com\"]"),
            ("[\"127.0.0.1/32\"]", "[\"https://admin.example.com/ui\"]"),
            ("[\"192.168.0.10/32\"]", "[\"https://admin.example.com\"]"),
            ("[\"::/0\"]", "[\"https://admin.example.com\"]"),
            ("[\"127.0.0.1/32\"]", "[]"),
            ("[]", "[\"https://admin.example.com\"]"),
        ] {
            let text = format!(
                "control_trusted_proxies = {proxies}\ncontrol_public_origins = {origins}\n"
            );
            assert!(
                Config::from_toml_str(&text)
                    .and_then(|cfg| cfg.validate())
                    .is_err(),
                "{text}"
            );
        }
    }

    #[test]
    /// Only the identical address is shared; an overlapping one is still a conflict.
    fn the_dashboard_shares_only_an_identical_doh_address() {
        const BASE: &str = "control_public_origins = [\"https://dns.example.com\"]\n\
                            tls_self_signed_host = \"dns.example.com\"\n";
        let config = |extra: &str| {
            Config::from_toml_str(&format!("{BASE}{extra}"))
                .and_then(|cfg| cfg.validate().map(|()| cfg))
        };
        let shared =
            config("listen_doh = [\"0.0.0.0:8443\"]\ncontrol_listen_https = \"0.0.0.0:8443\"\n")
                .expect("같은 주소를 나눠 쓰는 설정이 거부됨");
        assert_eq!(
            shared.shared_dashboard_addr(),
            Some("0.0.0.0:8443".parse().unwrap())
        );
        let apart =
            config("listen_doh = [\"0.0.0.0:8443\"]\ncontrol_listen_https = \"0.0.0.0:8444\"\n")
                .unwrap();
        assert_eq!(apart.shared_dashboard_addr(), None);

        let overlap =
            config("listen_doh = [\"127.0.0.1:8443\"]\ncontrol_listen_https = \"0.0.0.0:8443\"\n")
                .expect_err("겹치는 주소를 받음");
        assert!(overlap.to_string().contains("already covers"), "{overlap}");

        const SHARED: &str =
            "listen_doh = [\"0.0.0.0:8443\"]\ncontrol_listen_https = \"0.0.0.0:8443\"\n";
        let mtls = config(&format!("{SHARED}tls_client_ca = \"ca.pem\"\n"))
            .expect_err("공유 주소에서 클라이언트 인증서를 요구함");
        assert!(mtls.to_string().contains("tls_client_ca"), "{mtls}");
        for path in ["/", "/v1", "/v1/dns", "/healthz", "/.well-known"] {
            let error = config(&format!("{SHARED}doh_path = \"{path}\"\n"))
                .expect_err("대시보드 경로와 겹치는 doh_path를 받음");
            assert!(error.to_string().contains("doh_path"), "{path}: {error}");
        }
        assert!(config(&format!("{SHARED}doh_path = \"/v1x\"\n")).is_ok());
        let relay = config(&format!(
            "{SHARED}[[ohttp_relays]]\npath = \"/v1/relay\"\ngateway = \"https://gw.example/gateway\"\n"
        ))
        .expect_err("대시보드 API 경로를 가져가는 릴레이 경로를 받음");
        assert!(relay.to_string().contains("dashboard path /v1/"), "{relay}");
    }

    #[test]
    fn control_allow_needs_a_remote_listener() {
        const ALLOW: &str = "control_allow = [\"198.51.100.0/24\", \"2001:db8::7\"]\n";
        const PROXY: &str = "control_trusted_proxies = [\"127.0.0.1/32\"]\n\
                             control_public_origins = [\"https://admin.example.com\"]\n";
        const HTTPS: &str = "control_listen_https = \"0.0.0.0:8554\"\n\
                             control_public_origins = [\"https://admin.example.com:8554\"]\n\
                             tls_self_signed_host = \"admin.example.com\"\n";
        let valid = |text: String| Config::from_toml_str(&text).and_then(|cfg| cfg.validate());

        let parsed = Config::from_toml_str(&format!("{ALLOW}{PROXY}")).unwrap();
        assert_eq!(
            parsed.control_allow,
            vec![
                "198.51.100.0/24".parse().unwrap(),
                "2001:db8::7/128".parse().unwrap()
            ]
        );
        assert!(valid(format!("{ALLOW}{PROXY}")).is_ok());
        assert!(valid(format!("{ALLOW}{HTTPS}")).is_ok());
        let alone = valid(ALLOW.into()).expect_err("원격 수신 주소 없이 control_allow를 받음");
        assert!(alone.to_string().contains("control_allow"), "{alone}");
        assert!(valid(format!("control_allow = [\"nope\"]\n{PROXY}")).is_err());
    }

    #[test]
    /// The HTTPS listener may bind any address but needs a certificate and a public origin, the
    /// only Host it answers.
    fn the_https_dashboard_listener_needs_a_certificate_and_a_public_origin() {
        const CERT: &str = "tls_self_signed_host = \"admin.example.com\"\n";
        const ORIGIN: &str = "control_public_origins = [\"https://admin.example.com:8554\"]\n";
        const HTTPS: &str = "control_listen_https = \"0.0.0.0:8554\"\n";
        let valid = |text: String| Config::from_toml_str(&text).and_then(|cfg| cfg.validate());

        let parsed = Config::from_toml_str(&format!("{HTTPS}{ORIGIN}{CERT}")).unwrap();
        assert_eq!(
            parsed.control_listen_https,
            Some("0.0.0.0:8554".parse().unwrap())
        );
        assert!(parsed.validate().is_ok(), "{:?}", parsed.validate());

        for text in [
            format!("{HTTPS}{CERT}"),
            format!("{HTTPS}{ORIGIN}"),
            format!("{HTTPS}{ORIGIN}{CERT}control_listen = \"127.0.0.1:8554\"\n"),
            format!("control_listen_https = \"8554\"\n{ORIGIN}{CERT}"),
        ] {
            assert!(valid(text.clone()).is_err(), "{text}");
        }
    }

    #[test]
    /// With no account, first-admin setup opens the control plane; with accounts, sign-in does. A
    /// token is only one way in, so warning about its absence would make a working config look
    /// broken.
    fn control_listen_without_token_is_not_an_advisory() {
        let cfg = Config {
            control_listen: Some("127.0.0.1:8553".parse().unwrap()),
            ..Config::default()
        };
        assert!(cfg.validate().is_ok());
        assert!(cfg.advisories().is_empty(), "{:?}", cfg.advisories());
    }

    #[test]
    fn control_token_below_min_length_rejected() {
        let mut cfg = Config {
            control_listen: Some("127.0.0.1:8553".parse().unwrap()),
            control_token: "short".into(),
            ..Config::default()
        };
        assert!(!cfg.advisories().is_empty(), "24자 미만 토큰은 알린다");
        cfg.control_token = "x".repeat(24).into();
        assert!(cfg.validate().is_ok(), "24자 이상 토큰은 허용");
    }

    #[test]
    fn auxiliary_control_tokens_require_minimum_length_and_uniqueness() {
        let mut cfg = Config {
            control_admin_tokens: vec!["x".into()],
            ..Config::default()
        };
        assert!(
            !cfg.advisories().is_empty(),
            "짧은 보조 관리자 토큰은 알린다"
        );

        let duplicate = "a".repeat(24);
        cfg.control_admin_tokens = vec![duplicate.clone().into()];
        cfg.control_readonly_tokens = vec![duplicate.into()];
        assert!(
            !cfg.advisories().is_empty(),
            "권한 목록 간 중복 토큰은 알린다"
        );

        cfg.control_admin_tokens = vec!["a".repeat(24).into(), String::new().into()];
        cfg.control_readonly_tokens = vec!["b".repeat(24).into()];
        assert!(cfg.validate().is_ok(), "서로 다른 강한 보조 토큰 허용");

        cfg.control_token = "a".repeat(24).into();
        assert!(
            cfg.validate().is_ok(),
            "같은 역할(admin) 안의 중복 기재는 허용"
        );
    }

    #[test]
    fn a_wildcard_listener_names_the_address_it_already_covers() {
        let reason = |listen: &[&str]| {
            let config = Config {
                listen: listen.iter().map(|a| a.parse().unwrap()).collect(),
                ..Config::default()
            };
            match config.validate() {
                Err(ConfigError::Invalid(msg)) => msg,
                other => panic!("{listen:?} was not rejected: {other:?}"),
            }
        };
        assert!(reason(&["127.0.0.1:53", "0.0.0.0:53"])
            .contains("listen(TCP)=0.0.0.0:53 already covers listen(TCP)=127.0.0.1:53"),);
        assert!(reason(&["0.0.0.0:53", "[::]:53"])
            .contains("listen(TCP)=[::]:53 already covers listen(TCP)=0.0.0.0:53"));
        assert!(reason(&["127.0.0.1:53", "127.0.0.1:53"]).contains("are the same address"));
    }

    #[test]
    fn rejects_unbounded_recursive_state_cache() {
        let mut config = Config::default();
        config.ns_cache_size = 1_000_001;
        assert!(config.validate().is_err());
    }

    #[test]
    /// The two cancel each other out.
    fn recursive_case_randomization_is_secure_by_default_and_exclusive() {
        let default = Config::default();
        assert!(default.use_caps_for_id);

        let conflicting = Config {
            lowercase_outgoing: true,
            ..default.clone()
        };
        assert!(conflicting.validate().is_err());

        let lowercase_only = Config {
            use_caps_for_id: false,
            lowercase_outgoing: true,
            ..default
        };
        assert!(lowercase_only.validate().is_ok());
    }

    #[test]
    fn rejects_zero_or_overflow_prone_query_timeout() {
        let mut config = Config::default();
        config.query_timeout_secs = 0;
        assert!(config.validate().is_err());

        config.query_timeout_secs = u64::MAX;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_cache_time_values_that_overflow_runtime_or_wire_ranges() {
        assert!(Config::from_toml_str("max_ttl = 4294967296\n").is_err());

        let mut config = Config::default();
        config.serve_stale_secs = 31_536_001;
        assert!(config.validate().is_err());

        config = Config::default();
        config.serve_expired_client_timeout_ms = 3_600_001;
        assert!(config.validate().is_err());

        config = Config::default();
        config.prefetch = true;
        config.prefetch_interval_secs = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn opportunistic_encryption_is_off_by_default_and_noted_under_forwarding() {
        let mut config = Config::default();
        assert!(!config.recurse_opportunistic_encryption);

        config.recurse_opportunistic_encryption = true;
        assert!(config
            .advisories()
            .iter()
            .any(|advisory| advisory.contains("recurse_opportunistic_encryption")));

        config.backend = BackendKind::Recurse;
        assert!(config.validate().is_ok());
        assert!(config.advisories().is_empty());

        let parsed = Config::from_toml_str(
            "backend = \"recurse\"\nrecurse_opportunistic_encryption = true\n",
        )
        .unwrap();
        assert!(parsed.recurse_opportunistic_encryption);
        assert!(Config::from_toml_str("recurse_opportunistic_encryption = \"yes\"\n").is_err());
    }

    #[test]
    /// Synthesizing without validation would spread forged denials.
    fn aggressive_denial_cache_requires_local_dnssec_validation() {
        for harden_below in [false, true] {
            let mut config = Config::default();
            config.aggressive_nsec = !harden_below;
            config.harden_below_nxdomain = harden_below;
            assert!(
                !config.advisories().is_empty(),
                "forward 백엔드는 AD를 신뢰하지 않으므로 효과가 없다고 알려야 함"
            );

            config.backend = BackendKind::Recurse;
            config.dnssec = false;
            assert!(
                !config.advisories().is_empty(),
                "DNSSEC 검증 없이는 합성이 동작하지 않는다고 알려야 함"
            );

            config.dnssec = true;
            assert!(config.validate().is_ok(), "검증 재귀 경로에서는 허용");
            assert!(
                config.advisories().is_empty(),
                "동작하는 조합에서는 알릴 것이 없어야 함"
            );
        }
    }

    #[test]
    fn rejects_upstream_sets_that_amplify_per_query_work() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

        let mut primary = Config::default();
        primary.upstreams = vec![ip; MAX_UPSTREAMS_PER_RESOLVER + 1];
        assert!(primary.validate().is_err());

        let mut fallback = Config::default();
        fallback.fallback_upstreams = vec!["192.0.2.1".into(); MAX_UPSTREAMS_PER_RESOLVER + 1];
        assert!(fallback.validate().is_err());

        let mut stub = Config::default();
        stub.stub_zones.push(StubZone {
            suffix: "internal.example".into(),
            servers: vec!["192.0.2.1".into(); MAX_UPSTREAMS_PER_RESOLVER + 1],
        });
        assert!(stub.validate().is_err());

        let mut client = Config::default();
        client.clients.push(ClientConfig {
            name: "bounded-client".into(),
            client_ids: vec!["client-id".into()],
            upstreams: vec!["192.0.2.1".into(); MAX_UPSTREAMS_PER_RESOLVER + 1],
            ..Default::default()
        });
        assert!(client.validate().is_err());

        let mut concurrency = Config::default();
        concurrency.upstream_concurrency = MAX_UPSTREAMS_PER_RESOLVER + 1;
        assert!(concurrency.validate().is_err());

        let mut dynamic = Config::default();
        dynamic.dynamic_records.push(DynamicRecord {
            name: "pool.example".into(),
            qtype: "A".into(),
            mode: "failover".into(),
            values: vec!["192.0.2.1".into(); MAX_DYNAMIC_RECORD_VALUES + 1],
            ttl: 60,
            probe_port: 443,
        });
        assert!(dynamic.validate().is_err());
    }

    #[test]
    fn rejects_port_zero_listener() {
        assert!(Config::from_toml_str("listen = [\"127.0.0.1:0\"]\n").is_err());
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:53\"]\nlisten_dot = [\"0.0.0.0:0\"]\n"
        )
        .is_err());
    }

    #[test]
    fn secondary_configuration_rejects_loops_duplicates_and_unknown_tsig() {
        let mut looped = Config::default();
        let listener = looped.listen[0];
        looped.secondary.push(SecondaryZone {
            origin: "loop.test".into(),
            file: None,
            primary: Some(listener.ip()),
            primary_port: Some(listener.port()),
            tsig_key: None,
        });
        assert!(looped.validate().is_err());

        let mut duplicate = Config::default();
        duplicate.secondary.extend([
            SecondaryZone {
                origin: "duplicate.test.".into(),
                file: None,
                primary: Some("192.0.2.1".parse().unwrap()),
                primary_port: Some(53),
                tsig_key: None,
            },
            SecondaryZone {
                origin: "DUPLICATE.TEST".into(),
                file: None,
                primary: Some("192.0.2.2".parse().unwrap()),
                primary_port: Some(53),
                tsig_key: None,
            },
        ]);
        assert!(duplicate.validate().is_err());

        let mut unknown_key = Config::default();
        unknown_key.secondary.push(SecondaryZone {
            origin: "signed.test".into(),
            file: None,
            primary: Some("192.0.2.1".parse().unwrap()),
            primary_port: Some(53),
            tsig_key: Some("missing-key".into()),
        });
        assert!(unknown_key.validate().is_err());

        let cached = Config::from_toml_str(
            "secondary = [{ origin = \"cached.test\", primary = \"192.0.2.1\", file = \"cached.test.zone\" }]\n",
        )
        .unwrap();
        assert_eq!(
            cached.secondary[0].file.as_deref(),
            Some(std::path::Path::new("cached.test.zone"))
        );
    }

    #[test]
    fn notify_targets_require_explicit_endpoint_and_known_tsig_identity() {
        let configured = Config::from_toml_str(concat!(
            "notify = [{ address = \"127.0.0.1:5353\", tsig_key = \"notify-key\" }]\n",
            "[[tsig_keys]]\n",
            "name = \"notify-key\"\n",
            "secret = \"MDEyMzQ1Njc4OWFiY2RlZg==\"\n",
        ))
        .expect("NOTIFY endpoint와 TSIG identity");
        assert_eq!(configured.notify.len(), 1);
        assert_eq!(
            configured.notify[0].address,
            "127.0.0.1:5353".parse().unwrap()
        );
        assert_eq!(configured.notify[0].tsig_key.as_deref(), Some("notify-key"));

        assert!(Config::from_toml_str("notify = [{ address = \"127.0.0.1:0\" }]\n").is_err());
        assert!(Config::from_toml_str(
            "notify = [{ address = \"127.0.0.1:5353\", tsig_key = \"missing\" }]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:5353\"]\nnotify = [{ address = \"127.0.0.1:5353\" }]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "notify = [{ address = \"192.0.2.1:53\" }, { address = \"192.0.2.1:53\" }]\n"
        )
        .is_err());
        assert!(
            Config::from_toml_str("notify = [\"127.0.0.1\"]\n").is_err(),
            "배포 전 설정이므로 주소-only 레거시 문법은 제거"
        );
    }

    #[test]
    fn rejects_same_transport_listener_conflict() {
        assert!(Config::from_toml_str("listen = [\"0.0.0.0:53\", \"0.0.0.0:53\"]\n").is_err());

        assert!(Config::from_toml_str("listen = [\"0.0.0.0:53\", \"127.0.0.1:53\"]\n").is_err());

        assert!(
            Config::from_toml_str("listen = [\"127.0.0.1:53\", \"192.168.1.1:5353\"]\n").is_ok()
        );

        assert!(Config::from_toml_str("listen = [\"[::]:53\", \"0.0.0.0:53\"]\n").is_err());
    }

    #[test]
    /// DNSCrypt opens each address for both UDP and TCP; listed on the UDP side only, a port shared
    /// with DoT or DoH would pass the check and then silently lose a listener at startup.
    fn dnscrypt_address_conflicts_with_tcp_listeners_too() {
        let doh = "listen_doh = [\"127.0.0.1:8443\"]\nlisten_dnscrypt = [\"127.0.0.1:8443\"]\n";
        assert!(
            Config::from_toml_str(doh).is_err(),
            "DoH 와 포트가 겹치면 거부해야 합니다"
        );

        let dot = "listen_dot = [\"127.0.0.1:853\"]\nlisten_dnscrypt = [\"127.0.0.1:853\"]\n";
        assert!(
            Config::from_toml_str(dot).is_err(),
            "DoT 와 포트가 겹치면 거부해야 합니다"
        );

        let apart = "listen_doh = [\"127.0.0.1:8443\"]\nlisten_dnscrypt = [\"127.0.0.1:8444\"]\n";
        assert!(
            Config::from_toml_str(apart).is_ok(),
            "포트가 다르면 함께 열 수 있습니다"
        );
    }

    #[test]
    /// A released version accepted any size, so a larger one still loads, but the log stops at the
    /// cap instead of growing until memory runs out.
    fn querylog_size_above_the_cap_loads_capped_with_warning() {
        let cfg = Config::from_toml_str("querylog_size = 1000000000\n")
            .expect("이전 릴리스가 받던 값입니다");
        assert_eq!(cfg.querylog_capacity(), MAX_QUERYLOG_SIZE);
        assert!(cfg
            .advisories()
            .iter()
            .any(|line| line.contains("querylog_size")));

        let cfg = Config::from_toml_str("querylog_size = 0\n").unwrap();
        assert_eq!(cfg.querylog_capacity(), 1);
        assert!(Config::default().advisories().is_empty());
    }

    #[test]
    fn anonymize_prefixes_stay_in_range() {
        let cfg = Config::default();
        assert_eq!(
            (
                cfg.anonymize_client_ip_v4_prefix,
                cfg.anonymize_client_ip_v6_prefix
            ),
            (24, 48)
        );
        for (toml, ok) in [
            (
                "anonymize_client_ip_v4_prefix = 31\nanonymize_client_ip_v6_prefix = 64\n",
                true,
            ),
            (
                "anonymize_client_ip_v4_prefix = 0\nanonymize_client_ip_v6_prefix = 0\n",
                true,
            ),
            ("anonymize_client_ip_v4_prefix = 32\n", false),
            ("anonymize_client_ip_v6_prefix = 65\n", false),
            ("anonymize_client_ip_v4_prefix = 256\n", false),
            ("anonymize_client_ip_v4_prefix = -1\n", false),
        ] {
            let result = Config::from_toml_str(toml).and_then(|cfg| cfg.validate());
            assert_eq!(result.is_ok(), ok, "{toml}");
        }
    }

    #[test]
    fn ipset_names_ipset_refuses_are_reported() {
        for name in ["", "-exist", &"x".repeat(32)] {
            let cfg = Config::from_toml_str(&format!(
                "ipset_name_v4 = {name:?}\nipset_domains = [\"example.com\"]\n"
            ))
            .expect("이전 릴리스가 받던 값입니다");
            assert!(
                cfg.advisories()
                    .iter()
                    .any(|line| line.contains("ipset_name_v4")),
                "{name:?}"
            );
        }
        let cfg = Config::from_toml_str(
            "ipset_name_v4 = \"dns-v4\"\nipset_domains = [\"example.com\"]\n",
        )
        .unwrap();
        assert!(!cfg
            .advisories()
            .iter()
            .any(|line| line.contains("ipset_name_v4")));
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
    /// An open resolver is an amplification tool, but rate limits are the operator's choice.
    fn public_mode_without_rate_limit_is_accepted_with_warning() {
        let e = Config::from_toml_str(
            "mode = \"public\"\nlisten = [\"0.0.0.0:53\"]\nrate_limit_per_sec = 0\nrate_limit_burst = 0\n",
        );
        let cfg = e.expect("속도 제한을 걸지 말지는 운영자가 정한다");
        assert!(
            cfg.open_resolver_warnings()
                .iter()
                .any(|line| line.contains("amplification")),
            "막지는 않되 위험은 반드시 알려야 합니다"
        );
    }

    #[test]
    /// Unreachable from other hosts it cannot amplify; warning anyway would make the warning
    /// indistinguishable from real risk and get it ignored.
    fn public_mode_bound_to_loopback_only_warns_about_nothing() {
        let cfg = Config::from_toml_str(
            "mode = \"public\"
listen = [\"127.0.0.1:53\"]
rate_limit_per_sec = 0
rate_limit_burst = 0
",
        )
        .expect("루프백에 묶인 공개 모드도 설정으로는 유효합니다");
        assert!(
            cfg.open_resolver_warnings().is_empty(),
            "밖에서 닿지 못하는 서버에 열린 리졸버 경고를 내면 안 됩니다"
        );
    }

    #[test]
    /// Bound to a public address with an empty allow list, even a Personal config with no mode is
    /// an open resolver; narrowing sources with an allow list is not, even when reachable.
    fn open_resolver_warning_follows_real_exposure_not_mode() {
        let open = Config::from_toml_str(
            "listen = [\"0.0.0.0:53\"]\nacl_allow = []\nrate_limit_per_sec = 0\nrate_limit_burst = 0\n",
        )
        .expect("mode 를 적지 않은 Personal 설정도 유효합니다");
        assert!(
            open.open_resolver_warnings()
                .iter()
                .any(|line| line.contains("amplification")),
            "Personal 이라도 외부에 열려 있으면 증폭 위험을 알려야 합니다"
        );

        let scoped = Config::from_toml_str(
            "listen = [\"0.0.0.0:53\"]\nacl_allow = [\"192.0.2.0/24\"]\nrate_limit_per_sec = 0\nrate_limit_burst = 0\n",
        )
        .expect("허용 목록으로 출처를 좁힌 설정도 유효합니다");
        assert!(
            scoped.open_resolver_warnings().is_empty(),
            "출처를 좁힌 서버는 공개 리졸버가 아니므로 경고하지 않습니다"
        );
    }

    #[test]
    fn removed_open_resolver_switch_is_unknown() {
        assert!(Config::from_toml_str("allow_open_resolver = true\n").is_err());
    }

    #[test]
    /// That is what public mode is for.
    fn public_mode_rate_limited_open_acl_is_ok() {
        Config::from_toml_str(
            "mode = \"public\"\nlisten = [\"0.0.0.0:53\"]\nrate_limit_per_sec = 100\nrate_limit_burst = 200\n",
        )
        .expect("레이트리밋 있는 공개 리졸버는 허용");
    }

    #[test]
    fn public_mode_without_acl_stays_default_allow_not_forced() {
        let cfg = Config::from_toml_str(
            "mode = \"public\"\nlisten = [\"0.0.0.0:53\"]\nacl_deny = [\"192.0.2.0/24\"]\nrate_limit_per_sec = 100\nrate_limit_burst = 200\n",
        )
        .unwrap();
        assert!(cfg.acl_allow.is_empty(), "acl_allow를 강제로 채우지 않음");
        assert!(cfg.acl_default_allow());
    }

    #[test]
    fn tftp_off_loopback_needs_a_read_allow_list() {
        let base = "tftp_enable = true
tftp_root = \"/srv/tftp\"
";
        let error = Config::from_toml_str(&format!(
            "{base}tftp_listen = \"0.0.0.0:69\"
"
        ))
        .expect_err("TFTP on a network address without tftp_read_allow was accepted");
        assert!(error.to_string().contains("tftp_read_allow"), "{error}");
        let cfg = Config::from_toml_str(&format!(
            "{base}tftp_listen = \"0.0.0.0:69\"
tftp_read_allow = [\"192.168.0.0/24\"]
"
        ))
        .unwrap();
        assert_eq!(cfg.tftp_read_allow.len(), 1);
        Config::from_toml_str(&format!(
            "{base}tftp_listen = \"127.0.0.1:69\"
"
        ))
        .unwrap();
        Config::from_toml_str(
            "tftp_listen = \"0.0.0.0:69\"
",
        )
        .unwrap();
        assert!(Config::from_toml_str(
            "tftp_read_allow = [\"bogus\"]
"
        )
        .is_err());
    }

    #[test]
    fn tftp_writes_off_loopback_without_allow_list_are_advised() {
        let cfg = Config::from_toml_str(
            "tftp_enable = true
tftp_root = \"/srv/tftp\"
tftp_listen = \"0.0.0.0:69\"
tftp_read_allow = [\"192.168.0.0/16\"]
tftp_writable = true
",
        )
        .unwrap();
        assert!(
            cfg.advisories()
                .iter()
                .any(|line| line.contains("tftp_write_allow")),
            "writable TFTP off loopback without tftp_write_allow was not advised"
        );
        let cfg = Config::from_toml_str(
            "tftp_enable = true
tftp_root = \"/srv/tftp\"
tftp_listen = \"0.0.0.0:69\"
tftp_read_allow = [\"192.168.0.0/16\"]
tftp_writable = true
tftp_write_allow = [\"192.168.0.0/16\"]
",
        )
        .unwrap();
        assert!(!cfg
            .advisories()
            .iter()
            .any(|line| line.contains("tftp_write_allow")));
        Config::from_toml_str(
            "tftp_enable = true
tftp_root = \"/srv/tftp\"
tftp_listen = \"127.0.0.1:69\"
tftp_writable = true
",
        )
        .unwrap();
    }

    #[test]
    fn personal_mode_without_acl_materializes_trusted_networks() {
        let cfg =
            Config::from_toml_str("mode = \"personal\"\nlisten = [\"127.0.0.1:53\"]\n").unwrap();
        assert_eq!(cfg.acl_allow, Mode::Personal.preset_acl_allow());
        assert!(!cfg.acl_default_allow());
    }

    #[test]
    /// Filling it would overturn the operator's intent.
    fn explicit_empty_acl_remains_unrestricted() {
        let cfg = Config::from_toml_str("mode = \"personal\"\nacl_allow = []\n").unwrap();
        assert!(cfg.acl_allow.is_empty());
        assert!(cfg.acl_default_allow());
    }

    #[test]
    fn public_mode_nonempty_allow_list_is_closed_to_unlisted_clients() {
        let cfg = Config::from_toml_str(
            "mode = \"public\"\nlisten = [\"0.0.0.0:53\"]\nacl_allow = [\"203.0.113.0/24\"]\nrate_limit_per_sec = 100\nrate_limit_burst = 200\n",
        )
        .unwrap();
        assert!(!cfg.acl_default_allow());
    }

    #[test]
    fn fallback_upstreams_accept_supported_urls_without_defaults() {
        let cfg = Config::from_toml_str(
            "fallback_upstreams = [\"1.1.1.1:5353\", \"https://1.1.1.1/dns-query#cloudflare-dns.com\", \"tls://9.9.9.9:853#dns.quad9.net\", \"quic://1.0.0.1:853#cloudflare-dns.com\"]\n",
        )
        .unwrap();
        assert_eq!(cfg.fallback_upstreams.len(), 4);

        assert!(Config::from_toml_str("fallback_upstreams = [\"ftp://1.1.1.1\"]\n").is_err());
    }

    #[test]
    fn upstream_schemes_accept_only_canonical_names() {
        for scheme in ["udp", "tcp", "tls", "https", "quic", "h3"] {
            let text = format!("upstream_urls = [\"{scheme}://192.0.2.1\"]\n");
            assert!(Config::from_toml_str(&text).is_ok(), "{scheme}");
        }
        for removed_alias in ["dot", "doh", "h2", "doq", "doh3"] {
            let text = format!("upstream_urls = [\"{removed_alias}://192.0.2.1\"]\n");
            assert!(Config::from_toml_str(&text).is_err(), "{removed_alias}");
        }
    }

    const ADGUARD_DNSCRYPT: &str = "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20";

    #[test]
    /// Every place that takes an upstream takes a DNSCrypt stamp; a damaged one or a stamp of
    /// another kind is refused when the config is read.
    fn dnscrypt_stamps_are_upstreams() {
        for key in ["upstream_urls", "fallback_upstreams"] {
            let text = format!("{key} = [\"{ADGUARD_DNSCRYPT}\"]\n");
            assert!(Config::from_toml_str(&text).is_ok(), "{key}");
            let damaged = &ADGUARD_DNSCRYPT[..ADGUARD_DNSCRYPT.len() - 3];
            let text = format!("{key} = [\"{damaged}\"]\n");
            assert!(Config::from_toml_str(&text).is_err(), "{key}");
            let doh = "sdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5";
            let text = format!("{key} = [\"{doh}\"]\n");
            assert!(Config::from_toml_str(&text).is_err(), "{key}");
            let relayed =
                format!("{key} = [\"{ADGUARD_DNSCRYPT}#sdns://gQ4xOTIuMC4yLjE6NTQ0Mw\"]\n");
            assert!(Config::from_toml_str(&relayed).is_ok(), "{key}");
            let text = format!("{key} = [\"{ADGUARD_DNSCRYPT}#{doh}\"]\n");
            assert!(Config::from_toml_str(&text).is_err(), "{key}");
        }
        let looped = format!(
            "listen_dnscrypt = [\"94.140.14.14:5443\"]\nupstream_urls = [\"{ADGUARD_DNSCRYPT}\"]\n"
        );
        let refused = Config::from_toml_str(&looped)
            .expect_err("자기 DNSCrypt 수신 주소를 가리키는 스탬프를 받았습니다")
            .to_string();
        assert!(refused.contains("query loop"), "{refused}");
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
    fn custom_block_requires_ip() {
        let toml = r#"block_response = "custom""#;
        assert!(saved_with_advisory(toml));
        let toml = "block_response = \"custom\"\nblock_ipv4 = \"0.0.0.0\"\n";
        assert!(Config::from_toml_str(toml).is_ok());
    }

    #[test]
    fn neg_ttl_order_checked() {
        let toml = "neg_min_ttl = 100\nneg_max_ttl = 10\n";
        assert!(Config::from_toml_str(toml).is_err());
    }

    #[test]
    fn invalid_prefetch_ttl_percentage_is_rejected_instead_of_ignored() {
        assert!(Config::from_toml_str("prefetch_ttl_pct = 9\n").is_err());
        assert!(Config::from_toml_str("prefetch_ttl_pct = 100\n").is_err());
        assert_eq!(
            Config::from_toml_str("prefetch_ttl_pct = 10\n")
                .unwrap()
                .prefetch_ttl_pct,
            10
        );
    }

    #[test]
    /// Without a cache there is nothing to prefetch.
    fn prefetch_requires_an_enabled_nonzero_response_cache() {
        let mut disabled = Config {
            prefetch: true,
            cache_enabled: false,
            ..Config::default()
        };
        assert!(!disabled.advisories().is_empty());

        disabled.cache_enabled = true;
        disabled.min_ttl = 0;
        disabled.max_ttl = 0;
        assert!(!disabled.advisories().is_empty());

        disabled.max_ttl = 60;
        disabled.cache_size = 0;
        assert!(!disabled.advisories().is_empty());

        disabled.cache_size = 16;
        assert!(disabled.validate().is_ok());
    }

    #[test]
    /// Forwarding is validated here too, so all three backends report validation on. Which chains
    /// get the validation layer is checked by the `resolver_chain` tests.
    fn dnssec_is_not_claimed_active_where_nothing_validates() {
        let forwarding = Config {
            dnssec: true,
            backend: BackendKind::Forward,
            upstreams: vec!["1.1.1.1".parse().unwrap()],
            ..Config::default()
        };
        assert!(
            forwarding.dnssec_validation_active(),
            "전달 경로도 이 서버가 검증합니다"
        );
        assert!(
            !forwarding
                .advisories()
                .iter()
                .any(|line| line.contains("전달 처리 방식에서는 서명을 검증하지 않습니다")),
            "검증하는데 검증하지 않는다고 알렸습니다"
        );

        for backend in [BackendKind::Recurse, BackendKind::Split] {
            let validating = Config {
                dnssec: true,
                backend,
                upstreams: vec!["1.1.1.1".parse().unwrap()],
                ..Config::default()
            };
            assert!(
                validating.dnssec_validation_active(),
                "{backend:?}에서는 검증합니다"
            );
        }

        let off = Config {
            dnssec: false,
            backend: BackendKind::Forward,
            upstreams: vec!["1.1.1.1".parse().unwrap()],
            ..Config::default()
        };
        assert!(
            !off.advisories().iter().any(|line| line.contains("dnssec")),
            "끈 설정에까지 알릴 것은 없습니다"
        );
    }

    #[test]
    /// Selection goes by round-trip time, so plain always wins; mixed defaults would send queries
    /// from someone who wrote one list to servers never chosen.
    fn naming_one_upstream_list_drops_the_other_default() {
        let defaults = Config::from_toml_str("").unwrap();
        assert!(
            defaults.upstreams.is_empty(),
            "기본값에 평문 업스트림이 있습니다"
        );
        assert_eq!(
            defaults.upstream_urls,
            DEFAULT_UPSTREAM_URLS.map(str::to_string).to_vec(),
            "기본값은 Cloudflare DNS-over-HTTP/3 입니다"
        );
        assert!(DEFAULT_UPSTREAM_URLS
            .iter()
            .all(|url| url.starts_with("h3://1.") && url.ends_with("#cloudflare-dns.com")));

        let plain_only = Config::from_toml_str("upstreams = [\"9.9.9.9\"]\n").unwrap();
        assert!(
            plain_only.upstream_urls.is_empty(),
            "평문만 적었는데 기본 암호화 업스트림이 남았습니다: {:?}",
            plain_only.upstream_urls
        );
        assert!(!plain_only.mixes_plain_and_encrypted_upstreams());

        let encrypted_only =
            Config::from_toml_str("upstream_urls = [\"tls://1.1.1.1:853#cloudflare-dns.com\"]\n")
                .unwrap();
        assert!(
            encrypted_only.upstreams.is_empty(),
            "암호화만 적었는데 평문 업스트림이 생겼습니다: {:?}",
            encrypted_only.upstreams
        );
        assert_eq!(
            encrypted_only.upstream_urls.len(),
            1,
            "적은 것만 남아야 합니다"
        );
        assert!(!encrypted_only.mixes_plain_and_encrypted_upstreams());
        assert!(
            !encrypted_only
                .advisories()
                .iter()
                .any(|line| line.contains("plain upstream")),
            "섞이지 않았는데 섞였다고 알렸습니다"
        );

        // Control: written plain upstreams stay and the mix is advised.
        let mixed = Config::from_toml_str(
            "upstreams = [\"9.9.9.9\"]\nupstream_urls = [\"tls://1.1.1.1:853#cloudflare-dns.com\"]\n",
        )
        .unwrap();
        assert_eq!(mixed.upstreams.len(), 1, "적어 놓은 평문은 남아야 합니다");
        assert!(mixed.mixes_plain_and_encrypted_upstreams());
        assert!(
            mixed
                .advisories()
                .iter()
                .any(|line| line.contains("plain upstream")),
            "섞였다는 것을 알리지 않았습니다"
        );

        // `upstream_urls` also takes plain servers, and only the scheme tells them apart.
        let plain_urls =
            Config::from_toml_str("upstream_urls = [\"udp://9.9.9.9\", \"TCP://9.9.9.9\"]\n")
                .unwrap();
        assert_eq!(plain_urls.upstream_url_counts(), (0, 2));
        assert!(!plain_urls.mixes_plain_and_encrypted_upstreams());
        let mixed_urls = Config::from_toml_str(
            "upstream_urls = [\"udp://9.9.9.9\", \"h3://1.1.1.1/dns-query#cloudflare-dns.com\"]\n",
        )
        .unwrap();
        assert_eq!(mixed_urls.upstream_url_counts(), (1, 1));
        assert!(mixed_urls.mixes_plain_and_encrypted_upstreams());
        let stamp = Config::from_toml_str(
            "upstream_urls = [\"sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20\"]
",
        )
        .unwrap();
        assert_eq!(
            stamp.upstream_url_counts(),
            (1, 0),
            "DNSCrypt 는 암호화입니다"
        );
        let odoh = Config::from_toml_str(
            "upstream_urls = [\"odoh://192.0.2.1/proxy?targethost=198.51.100.2&targetpath=/dns-query\"]
",
        )
        .unwrap();
        assert_eq!(
            odoh.upstream_url_counts(),
            (1, 0),
            "Oblivious DoH 는 암호화입니다"
        );
    }

    #[test]
    fn serve_stale_requires_an_enabled_nonzero_response_cache() {
        let mut disabled = Config {
            serve_stale_secs: 60,
            cache_enabled: false,
            ..Config::default()
        };
        assert!(!disabled.advisories().is_empty());

        disabled.cache_enabled = true;
        disabled.min_ttl = 0;
        disabled.max_ttl = 0;
        assert!(!disabled.advisories().is_empty());

        disabled.max_ttl = 60;
        disabled.cache_size = 0;
        assert!(!disabled.advisories().is_empty());

        disabled.cache_size = 16;
        assert!(disabled.validate().is_ok());
    }

    #[test]
    fn stub_zone_requires_servers() {
        let toml = "[[stub_zones]]\nsuffix = \"corp.internal\"\nservers = []\n";
        assert!(Config::from_toml_str(toml).is_err());
    }

    #[test]
    fn client_upstreams_require_matcher() {
        let toml = "[[clients]]\nname = \"orphan\"\nupstreams = [\"1.1.1.1\"]\n";
        assert!(Config::from_toml_str(toml).is_err());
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
    fn split_only_keys_are_rejected_outside_split_backend() {
        let err = Config::from_toml_str(
            "backend = \"forward\"\nupstreams = [\"1.1.1.1\"]\nlocal_a = [[\"router.lan\", \"192.168.1.1\"]]\n",
        )
        .expect("split에서만 쓰이는 항목이라도 저장은 할 수 있어야 합니다");
        assert!(err.advisories().iter().any(|line| line.contains("split")));

        assert!(saved_with_advisory(
            "backend = \"forward\"\nupstreams = [\"1.1.1.1\"]\nsplit_forward = [\"corp.example\"]\n",
        ));

        assert!(Config::from_toml_str(
            "backend = \"split\"\nupstreams = [\"1.1.1.1\"]\nlocal_a = [[\"router.lan\", \"192.168.1.1\"]]\n",
        )
        .is_ok());
    }

    #[test]
    fn strict_rejects_negative_unsigned() {
        assert!(Config::from_toml_str("cache_size = -1\n").is_err());
        assert!(Config::from_toml_str("rate_limit_per_sec = -100\n").is_err());

        assert!(Config::from_toml_str("cache_size = 0\n").is_ok());
        assert!(Config::from_toml_str("cache_size = 100000\n").is_ok());
    }

    #[test]
    fn zone_signing_algorithm_accepts_only_known_names() {
        let zone = |extra: &str| {
            format!("zones = [{{ origin = \"example.test\", dnssec_sign = true{extra} }}]\n")
        };
        assert!(Config::from_toml_str(&zone("")).is_ok(), "비우면 기본값");
        assert!(Config::from_toml_str(&zone(", dnssec_algorithm = \"ecdsap256\"")).is_ok());
        assert!(Config::from_toml_str(&zone(", dnssec_algorithm = \"ed25519\"")).is_ok());
        assert!(
            Config::from_toml_str(&zone(", dnssec_algorithm = \"rsasha256\"")).is_err(),
            "지원하지 않는 알고리즘은 거부해야 합니다"
        );
        assert!(
            Config::from_toml_str(&zone(", dnssec_algorithm = 13")).is_err(),
            "문자열이 아니면 거부해야 합니다"
        );
    }

    #[test]
    fn ddr_name_requires_a_reachable_encrypted_listener() {
        // Nothing to advertise would send clients somewhere they cannot reach.
        assert!(Config::from_toml_str("ddr_name = \"dns.example.net\"\n").is_err());
        assert!(Config::from_toml_str(
            "ddr_name = \"dns.example.net\"\nlisten_dnscrypt = [\"127.0.0.1:5443\"]\n"
        )
        .is_err());

        // Encrypted listeners need a certificate source.
        const CERT: &str = "tls_self_signed_host = \"dns.example.net\"\n";
        for key in ["listen_dot", "listen_doh", "listen_doq", "listen_doh3"] {
            let toml =
                format!("ddr_name = \"dns.example.net\"\n{key} = [\"127.0.0.1:8853\"]\n{CERT}");
            assert!(
                Config::from_toml_str(&toml).is_ok(),
                "{key}만 열려 있어도 알릴 것이 있습니다"
            );
        }

        let with_dot =
            |name: &str| format!("ddr_name = \"{name}\"\nlisten_dot = [\"127.0.0.1:853\"]\n{CERT}");
        assert!(Config::from_toml_str(&with_dot("dns.example.net.")).is_ok());
        assert!(Config::from_toml_str(&with_dot("dns..example")).is_err());
        assert!(Config::from_toml_str(&with_dot("dns example")).is_err());
        assert!(Config::from_toml_str(&with_dot(&"a".repeat(64))).is_err());

        // Empty, the default, requires nothing.
        assert!(Config::from_toml_str("ddr_name = \"\"\n").is_ok());
    }

    #[test]
    fn removed_response_cache_size_is_rejected() {
        assert!(Config::from_toml_str("response_cache_size = 16\n").is_err());
    }

    #[test]
    fn cluster_peers_requires_https_off_loopback() {
        assert!(Config::from_toml_str("cluster_peers = [\"http://127.0.0.1:8553\"]\n").is_ok());
        assert!(Config::from_toml_str("cluster_peers = [\"http://localhost:8553\"]\n").is_ok());
        assert!(Config::from_toml_str("cluster_peers = [\"http://[::1]:8553\"]\n").is_ok());
        assert!(
            Config::from_toml_str("cluster_peers = [\"https://node2.example:8553\"]\n").is_ok()
        );

        assert!(
            Config::from_toml_str("cluster_peers = [\"http://node2.example:8553\"]\n").is_err()
        );
        assert!(Config::from_toml_str("cluster_peers = [\"http://10.0.0.2\"]\n").is_err());
        assert!(Config::from_toml_str("cluster_peers = [\"node2.example\"]\n").is_err());
        assert!(Config::from_toml_str("cluster_peers = [\"https://\"]\n").is_err());
    }

    #[test]
    fn update_policy_rejects_fail_open_inputs() {
        let canonical = r#"
[[tsig_keys]]
name = "dhcp-key"
secret = "c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ=="

[[update_policy]]
action = "grant"
identity = "dhcp-key"
name = "*.dyn.example"
types = ["A", "AAAA", "CAA", "257"]
"#;
        assert!(Config::from_toml_str(canonical).is_ok());

        for invalid in [
            "action = \"grnat\"\nidentity = \"*\"\nname = \"*\"",
            "action = \"Grant\"\nidentity = \"*\"\nname = \"*\"",
            "identity = \"*\"\nname = \"*\"",
            "action = \"grant\"\nname = \"*\"",
            "action = \"grant\"\nidentity = \"*\"",
            "action = \"grant\"\nidentity = \"*\"\nname = \".dyn.example\"",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\ntypes = []",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\ntypes = [\"*\"]",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\ntypes = [\"a\"]",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\ntypes = [\"BOGUS\"]",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\ntypes = [\"41\"]",
            "action = \"grant\"\nidentity = \"*\"\nname = \"*\"\noops = true",
        ] {
            let text = format!("[[update_policy]]\n{invalid}\n");
            assert!(Config::from_toml_str(&text).is_err(), "{invalid}");
        }

        let mut programmatic = Config::default();
        programmatic.update_policy.push(UpdatePolicyRule {
            action: "grant".to_string(),
            identity: String::new(),
            name: "*".to_string(),
            types: vec!["A".to_string()],
        });
        assert!(programmatic.validate().is_err());
    }

    #[test]
    fn every_nested_config_table_rejects_unknown_fields() {
        for array in [
            "clients",
            "dynamic_records",
            "local_zones",
            "ohttp_relays",
            "policy",
            "rewrites",
            "service_schedule",
            "stub_zones",
            "tsig_keys",
            "update_policy",
            "users",
            "views",
            "zones",
            "secondary",
            "catalog",
        ] {
            let text = format!("{array} = [{{ oops = true }}]\n");
            let error = Config::from_toml_str(&text).unwrap_err().to_string();
            assert!(
                error.contains("unknown key 'oops'"),
                "{array}가 내부 오타를 명시적으로 거부해야 함: {error}"
            );
        }
    }

    #[test]
    fn secondary_and_catalog_require_table_arrays() {
        for array in ["secondary", "catalog"] {
            let text = format!("{array} = \"not-a-table-array\"\n");
            assert!(Config::from_toml_str(&text).is_err(), "{array}");
        }
    }

    #[test]
    fn nested_security_fields_reject_wrong_types_and_implicit_admin() {
        for text in [
            "clients = [{ name = \"phone\", disable_filtering = \"true\" }]\n",
            "clients = [{ ids = [\"192.0.2.1/32\"] }]\n",
            "users = [{ name = \"ops\", password_hash = \"hash\", role = 1 }]\n",
            "users = [{ name = \"ops\", password_hash = \"hash\" }]\n",
            "views = [{ name = \"office\", clients = [\"192.0.2.0/24\"], local_a = [\"bad\"] }]\n",
            "rewrites = [{ domain = \"router.example\", answer = 1 }]\n",
            "dynamic_records = [{ values = [\"192.0.2.1\"] }]\n",
            "local_zones = [{ name = \"local\", kind = 1 }]\n",
            "stub_zones = [{ suffix = 1, servers = [\"192.0.2.53\"] }]\n",
            "zones = [{ origin = \"example\", dnssec_sign = \"true\" }]\n",
            "secondary = [{ origin = \"example\", primary = 1 }]\n",
            "policy = [{ action = \"Block\" }]\n",
            "service_schedule = [{ days = [\"Mon\"], start = \"08:00\", end = \"09:00\" }]\n",
            "dynamic_records = [{ name = \"pool.example\", qtype = \"a\", values = [\"192.0.2.1\"] }]\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text}");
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
    /// Higher counts burn validator CPU.
    fn authoritative_nsec3_iterations_must_be_zero() {
        assert!(saved_with_advisory(
            "zones = [{ origin = \"example.\", dnssec_nsec3 = true, dnssec_nsec3_iterations = 1 }]\n"
        ));
        assert!(Config::from_toml_str(
            "zones = [{ origin = \"example.\", dnssec_nsec3 = true, dnssec_nsec3_iterations = 0 }]\n"
        )
        .is_ok());
    }

    #[test]
    fn validator_nsec3_iterations_cannot_exceed_the_hard_limit() {
        assert!(Config::from_toml_str("val_nsec3_max_iterations = 150\n").is_ok());
        let error = Config::from_toml_str("val_nsec3_max_iterations = 151\n").unwrap_err();
        assert!(format!("{error}").contains("at most 150"));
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
    fn acl_drop_reads_networks_and_rejects_invalid_ones() {
        let cfg =
            Config::from_toml_str("acl_drop = [\"198.51.100.0/24\", \"2001:db8::/32\"]\n").unwrap();
        assert_eq!(
            cfg.acl_drop,
            vec![
                "198.51.100.0/24".parse::<IpNet>().unwrap(),
                "2001:db8::/32".parse::<IpNet>().unwrap(),
            ]
        );
        let error = Config::from_toml_str("acl_drop = [\"198.51.100.0/24\", \"not-a-cidr\"]\n")
            .unwrap_err();
        assert!(
            format!("{error}").contains("acl_drop[1]"),
            "틀린 항목의 위치를 알려야 합니다: {error}"
        );
    }

    #[test]
    /// Reading a typo as deny would leave the operator believing clients are dropped.
    fn acl_unlisted_reads_values_and_rejects_others() {
        assert_eq!(Config::default().acl_unlisted, AclUnlisted::Deny);
        assert_eq!(
            Config::from_toml_str("acl_unlisted = \"drop\"\n")
                .unwrap()
                .acl_unlisted,
            AclUnlisted::Drop
        );
        assert_eq!(
            Config::from_toml_str("acl_unlisted = \"deny\"\n")
                .unwrap()
                .acl_unlisted,
            AclUnlisted::Deny
        );
        for bad in ["acl_unlisted = \"silent\"\n", "acl_unlisted = true\n"] {
            let error = Config::from_toml_str(bad).unwrap_err();
            assert!(
                format!("{error}").contains("acl_unlisted"),
                "틀린 값을 받아들였거나 키를 알리지 않았습니다: {bad} -> {error}"
            );
        }
    }

    #[test]
    /// Without an allow list every client is accepted, so nothing is hidden; staying silent would
    /// hide that probes still get answers.
    fn acl_unlisted_drop_without_allow_list_is_advised() {
        let mentions = |cfg: &Config| {
            cfg.advisories()
                .iter()
                .any(|line| line.contains("acl_unlisted"))
        };
        let open = Config::from_toml_str("acl_allow = []\nacl_unlisted = \"drop\"\n").unwrap();
        assert!(open.acl_default_allow());
        assert!(mentions(&open), "{:?}", open.advisories());

        let closed = Config::from_toml_str("acl_unlisted = \"drop\"\n").unwrap();
        assert!(
            !closed.acl_default_allow(),
            "대조군이 무효입니다: 기본 허용 목록이 있어야 합니다"
        );
        assert!(!mentions(&closed), "{:?}", closed.advisories());
    }

    #[test]
    fn rejects_oversized_config_before_parsing() {
        let oversized = " ".repeat(MAX_CONFIG_BYTES as usize + 1);
        assert!(Config::from_toml_str(&oversized).is_err());
    }

    #[test]
    fn mtls_requires_tls_listener() {
        let toml = "tls_client_ca = \"ca.pem\"\n";
        assert!(saved_with_advisory(toml));
        assert!(!Config::default().tls_authenticated());

        let toml = concat!(
            "listen_dot = [\"127.0.0.1:853\"]\n",
            "tls_self_signed_host = \"dns.test\"\n",
            "tls_client_ca = \"ca.pem\"\n",
        );
        let cfg = Config::from_toml_str(toml).unwrap();
        assert!(cfg.tls_authenticated());
    }

    #[test]
    fn anchor_file_supports_static_or_rfc5011_managed_trust() {
        let toml = "dnssec_anchor_file = \"anchors.txt\"\n";
        assert!(
            saved_with_advisory(toml),
            "저장은 되되 효과가 없다고 알려야 함"
        );

        let toml = concat!(
            "backend = \"recurse\"\n",
            "dnssec = true\n",
            "dnssec_anchor_file = \"anchors.txt\"\n",
        );
        assert!(Config::from_toml_str(toml).is_ok());

        let toml = concat!(
            "backend = \"recurse\"\n",
            "dnssec_rfc5011 = true\n",
            "dnssec_anchor_file = \"anchors.txt\"\n",
        );
        assert!(
            saved_with_advisory(toml),
            "저장은 되되 효과가 없다고 알려야 함"
        );

        let toml = concat!(
            "backend = \"recurse\"\n",
            "dnssec = true\n",
            "dnssec_rfc5011 = true\n",
            "dnssec_anchor_file = \"anchors.txt\"\n",
        );
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(
            cfg.dnssec_anchor_file.as_deref(),
            Some(std::path::Path::new("anchors.txt"))
        );

        // Forwarding builds the chain from this anchor too, so the setting has effect.
        let toml = concat!(
            "backend = \"forward\"\n",
            "upstreams = [\"1.1.1.1\"]\n",
            "dnssec = true\n",
            "dnssec_rfc5011 = true\n",
            "dnssec_anchor_file = \"anchors.txt\"\n",
        );
        assert!(
            !saved_with_advisory(toml),
            "전달 방식도 이 앵커를 쓰는데 효과가 없다고 알렸습니다"
        );

        // Control: turned off, the anchor really is unused, so it is advised.
        let toml = concat!(
            "backend = \"forward\"\n",
            "upstreams = [\"1.1.1.1\"]\n",
            "dnssec = false\n",
            "dnssec_anchor_file = \"anchors.txt\"\n",
        );
        assert!(
            saved_with_advisory(toml),
            "꺼 두었는데 효과가 없다고 알리지 않았습니다"
        );
    }

    #[test]
    fn zone_backend_keys_parse_and_validate() {
        let toml = concat!(
            "zones_db = \"zones.db\"
",
            "zones_db_table = \"my_zones\"
",
            "zones_etcd = \"http://127.0.0.1:2379\"
",
            "zones_etcd_prefix = \"/dns/zones/\"
",
        );
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(
            cfg.zones_db.as_deref(),
            Some(std::path::Path::new("zones.db"))
        );
        assert_eq!(cfg.zones_db_table, "my_zones");
        assert_eq!(cfg.zones_etcd.as_deref(), Some("http://127.0.0.1:2379"));
        assert_eq!(cfg.zones_etcd_prefix, "/dns/zones/");

        let d = Config::default();
        assert_eq!(d.zones_db_table, "zones");
        assert_eq!(d.zones_etcd_prefix, "/onetdns/zones/");

        let https = concat!(
            "zones_etcd = \"https://etcd.example:2379\"
",
            "zones_etcd_ca = \"etcd-ca.pem\"
",
            "zones_etcd_user = \"root\"
",
            "zones_etcd_password = \"hunter2\"
",
        );
        let c = Config::from_toml_str(https).unwrap();
        assert_eq!(
            c.zones_etcd_ca.as_deref(),
            Some(std::path::Path::new("etcd-ca.pem"))
        );
        assert_eq!(c.zones_etcd_user.as_deref(), Some("root"));

        let ej = c.effective_json();
        assert!(!ej.contains("hunter2"), "etcd 비밀번호 마스킹");
        assert!(ej.contains("\"zones_etcd_auth\":true"));
        assert!(Config::from_toml_str("zones_etcd = \"https://x:2379\"\n").is_err());
    }

    #[test]
    fn effective_json_is_valid_and_masks_secrets() {
        let toml = concat!(
            "control_listen = \"127.0.0.1:8080\"
",
            "control_token = \"super-secret-token-0123456789\"
",
            "zones_postgres = \"postgres://dns:pg-secret@127.0.0.1/zones\"\n",
            "zones_mysql = \"mysql://dns:mysql-secret@127.0.0.1/zones\"\n",
            "[[tsig_keys]]
",
            "name = \"xfer-key\"
",
            "secret = \"MDEyMzQ1Njc4OWFiY2RlZg==\"
",
        );
        let cfg = Config::from_toml_str(toml).unwrap();
        let j = cfg.effective_json();

        let parsed = onetdns_core::json::parse(&j).expect("유효한 JSON이어야");

        assert_eq!(
            parsed.get("cache_size").and_then(|v| v.as_num()),
            Some(4096.0),
            "기본 cache_size 노출"
        );
        assert_eq!(
            parsed
                .get("mode")
                .and_then(|v| v.as_str().map(String::from)),
            Some("personal".to_string())
        );

        assert!(!j.contains("super-secret-token"), "control_token 마스킹");
        assert!(!j.contains("c2VjcmV0"), "TSIG secret 마스킹");
        assert!(!j.contains("pg-secret"), "PostgreSQL 비밀번호 마스킹");
        assert!(!j.contains("mysql-secret"), "MySQL 비밀번호 마스킹");
        assert!(j.contains("postgres://dns:***@127.0.0.1/zones"));
        assert!(j.contains("mysql://dns:***@127.0.0.1/zones"));

        assert!(j.contains("xfer-key"));

        assert_eq!(
            parsed.get("control_admin_tokens").and_then(|v| v.as_num()),
            Some(1.0)
        );
    }

    #[test]
    /// The address is needed for diagnostics.
    fn url_credentials_are_redacted_without_hiding_endpoint() {
        assert_eq!(
            redact_url_credentials("postgres://alice:p%40ss@127.0.0.1:5432/zones?sslmode=disable"),
            "postgres://alice:***@127.0.0.1:5432/zones?sslmode=disable"
        );
        assert_eq!(
            redact_url_credentials("mysql://127.0.0.1/zones"),
            "mysql://127.0.0.1/zones"
        );
        assert_eq!(redact_url_credentials("not-a-url"), "<redacted-url>");
    }

    #[test]
    fn upstream_strategy_values() {
        for (text, strategy) in [
            ("parallel", UpstreamStrategy::Parallel),
            ("user_order", UpstreamStrategy::UserOrder),
            ("round_robin", UpstreamStrategy::RoundRobin),
            ("query_statistics", UpstreamStrategy::QueryStatistics),
        ] {
            let config =
                Config::from_toml_str(&format!("upstream_strategy = \"{text}\"\n")).unwrap();
            assert_eq!(config.upstream_strategy, strategy);
        }
        assert!(Config::from_toml_str("upstream_strategy = \"???\"\n").is_err());
    }

    #[test]
    /// Queries would loop forever.
    fn rejects_direct_dns_self_reference() {
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:53\"]\nupstreams = [\"127.0.0.1\"]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "listen = [\"0.0.0.0:53\"]\nupstream_urls = [\"udp://127.0.0.1:53\"]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:53\"]\nfallback_upstreams = [\"127.0.0.1\"]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:53\"]\nupstream_urls = [\"tls://127.0.0.1:853\"]\n"
        )
        .is_ok());
        assert!(
            Config::from_toml_str("listen = [\"[::]:53\"]\nupstreams = [\"127.0.0.1\"]\n").is_err()
        );
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:53\"]\nupstream_urls = [\"udp://[::ffff:127.0.0.1]:53\"]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:53\"]\nbootstrap = [\"127.0.0.1\"]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:53\"]\nroot_hints = [\"::ffff:127.0.0.1\"]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:53\"]\n[[stub_zones]]\nsuffix = \"corp.test\"\nservers = [\"localhost\"]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "listen = [\"127.0.0.1:53\"]\n[[clients]]\nname = \"local\"\nids = [\"127.0.0.1/32\"]\nupstreams = [\"localhost\"]\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "listen_doh = [\"127.0.0.1:443\"]\nupstream_urls = [\"https://localhost/dns-query\"]\n"
        )
        .is_err());
    }

    #[test]
    fn parses_numeric_upstream_endpoints_for_loop_checks() {
        assert_eq!(
            numeric_upstream_endpoint("udp://127.0.0.1"),
            Some("127.0.0.1:53".parse().unwrap())
        );
        assert_eq!(
            numeric_upstream_endpoint("https://[::1]:444/dns-query"),
            Some("[::1]:444".parse().unwrap())
        );
        assert_eq!(
            numeric_upstream_endpoint("udp://localhost:5300"),
            Some("127.0.0.1:5300".parse().unwrap())
        );
        assert!(numeric_upstream_endpoint("https://dns.example/dns-query").is_none());
        assert_eq!(
            numeric_upstream_endpoints(
                "odoh://192.0.2.1/proxy?targethost=127.0.0.1:8443&targetpath=/dns-query#proxy.example"
            )
            .collect::<Vec<_>>(),
            ["192.0.2.1:443".parse().unwrap(), "127.0.0.1:8443".parse().unwrap()],
            "the target is checked as well as the proxy"
        );
        assert_eq!(
            numeric_upstream_endpoints(
                "ohttp://192.0.2.1/relay?targethost=127.0.0.1:8443&targetpath=/dns-query"
            )
            .collect::<Vec<_>>(),
            [
                "192.0.2.1:443".parse().unwrap(),
                "127.0.0.1:8443".parse().unwrap()
            ],
            "the gateway is checked as well as the relay"
        );
    }

    #[test]
    fn oblivious_upstreams_name_a_relay_path_and_a_target() {
        assert_eq!(
            parse_oblivious_upstream_path(
                "/proxy?targetpath=/dns-query&targethost=odoh.example:8443"
            ),
            Some(ObliviousUpstreamPath {
                relay_path: "/proxy",
                target_host: "odoh.example:8443",
                target_path: "/dns-query",
            })
        );
        for path in [
            "/proxy",
            "/proxy?targethost=odoh.example",
            "/proxy?targethost=odoh.example&targetpath=/q&targethost=other.example",
            "/proxy?targethost=odoh.example&targetpath=/q&extra=1",
            "/proxy?targethost=odoh.example&targetpath=q",
            "/proxy?targethost=odoh.example:0&targetpath=/q",
            "/proxy?targethost=odoh.example=x&targetpath=/q",
            "/proxy?targethost=2001:db8::1&targetpath=/q",
            "proxy?targethost=odoh.example&targetpath=/q",
        ] {
            assert_eq!(parse_oblivious_upstream_path(path), None, "{path}");
        }
        assert!(
            parse_oblivious_upstream_path("/p?targethost=[2001:db8::1]:8443&targetpath=/q")
                .is_some()
        );

        let accepted = "upstream_urls = [\"odoh://proxy.example/proxy?targethost=odoh.example&targetpath=/dns-query\"]\n";
        Config::from_toml_str(accepted).expect("an ODoH upstream");
        let accepted = "upstream_urls = [\"ohttp://relay.example/relay?targethost=dns.example&targetpath=/dns-query\"]\n";
        Config::from_toml_str(accepted).expect("an OHTTP upstream");
        for rejected in [
            "upstream_urls = [\"ohttp://relay.example/relay\"]\n",
            "upstream_urls = [\"odoh://proxy.example/proxy\"]\n",
            "upstream_urls = [\"odoh://proxy.example?targethost=odoh.example&targetpath=/q\"]\n",
            "upstream_urls = [\"odoh://proxy.example/p?targethost=bad name&targetpath=/q\"]\n",
        ] {
            assert!(Config::from_toml_str(rejected).is_err(), "{rejected}");
        }
    }
}
