use std::path::Path;
use std::sync::Arc;

use onetdns_config::{AclUnlisted, BackendKind, BlockResponseKind, Config, EcsMode, PolicyRule};
use onetdns_core::fs::read_regular;
use onetdns_core::{to_hex, AccessControl, BlockResponse, RateLimiter};
use onetdns_security::{CookieKeeper, IpAcl, KeyedRateLimiter, SubnetRateLimiter};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::BoxResult;
use crate::zones::signing::load_zone_signer;
use crate::{config::keys, native, resolver::layers, zones::tsig, PRODUCT_NAME};

pub(crate) fn build_views(cfg: &Config) -> Result<native::Views, String> {
    let views = cfg
        .views
        .iter()
        .enumerate()
        .map(|(index, v)| {
            let mut nets = Vec::new();
            let mut ids = Vec::new();
            for c in &v.clients {
                match c.parse::<onetdns_core::IpNet>() {
                    Ok(n) => nets.push(n),
                    Err(_) => ids.push(c),
                }
            }
            let local_a = v
                .local_a
                .iter()
                .enumerate()
                .map(|(item, (name, ip))| {
                    let name = onetdns_proto::Name::from_str(name.trim()).map_err(|_| {
                        format!("views[{index}].local_a[{item}] has an invalid DNS name")
                    })?;
                    Ok((name.canonical_key(), *ip))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let local_aaaa = v
                .local_aaaa
                .iter()
                .enumerate()
                .map(|(item, (name, ip))| {
                    let name = onetdns_proto::Name::from_str(name.trim()).map_err(|_| {
                        format!("views[{index}].local_aaaa[{item}] has an invalid DNS name")
                    })?;
                    Ok((name.canonical_key(), *ip))
                })
                .collect::<Result<Vec<_>, String>>()?;
            Ok(native::NativeView {
                nets,
                ids: ids.into_iter().collect(),
                local_a,
                local_aaaa,
            })
        })
        .collect::<Result<_, String>>()?;
    Ok(native::Views::new(views))
}

fn build_update_policy(cfg: &Config) -> Result<Vec<native::UpdateRule>, String> {
    cfg.update_policy
        .iter()
        .enumerate()
        .map(|(index, r)| {
            let grant = match r.action.as_str() {
                "grant" => true,
                "deny" => false,
                other => {
                    return Err(format!(
                        "update_policy[{index}].action has a value that is not allowed: '{other}'"
                    ));
                }
            };
            let types = r
                .types
                .iter()
                .enumerate()
                .map(|(item, rtype)| {
                    onetdns_config::parse_update_rtype(rtype).ok_or_else(|| {
                        format!(
                            "update_policy[{index}].types[{item}] has a DNS record type that is not allowed: '{rtype}'"
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            native::UpdateRule::new(
                grant,
                &r.identity,
                &r.name,
                types,
            )
            .ok_or_else(|| format!("update_policy[{index}] has an invalid identity or name"))
        })
        .collect()
}

pub(crate) struct DynamicAccessControl {
    inner: onetdns_core::SnapshotCell<dyn AccessControl>,
    /// Kept apart so answering needs no lock.
    trivially_allow: std::sync::atomic::AtomicBool,
}

impl DynamicAccessControl {
    pub(crate) fn new(inner: Arc<dyn AccessControl>) -> Self {
        let trivially_allow = inner.is_trivially_allow();
        Self {
            inner: onetdns_core::SnapshotCell::new(inner),
            trivially_allow: std::sync::atomic::AtomicBool::new(trivially_allow),
        }
    }

    pub(crate) fn replace(&self, next: Arc<dyn AccessControl>) {
        let trivially_allow = next.is_trivially_allow();
        if !trivially_allow {
            self.trivially_allow
                .store(false, std::sync::atomic::Ordering::Release);
        }
        self.inner.store(next);
        if trivially_allow {
            self.trivially_allow
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }
}

impl AccessControl for DynamicAccessControl {
    fn check(&self, client: &onetdns_core::ClientInfo) -> onetdns_core::AclDecision {
        if self.is_trivially_allow() {
            return onetdns_core::AclDecision::Allow;
        }
        self.inner.load().check(client)
    }

    /// Transports call this per packet and per connection.
    fn drops(&self, ip: std::net::IpAddr) -> Option<onetdns_core::DropReason> {
        if self.is_trivially_allow() {
            return None;
        }
        self.inner.load().drops(ip)
    }

    fn is_trivially_allow(&self) -> bool {
        self.trivially_allow
            .load(std::sync::atomic::Ordering::Acquire)
    }
}

pub(crate) struct DynamicRateLimiter {
    inner: onetdns_core::SnapshotCell<Vec<Arc<dyn RateLimiter>>>,
    /// Kept apart so answering needs no lock.
    active: std::sync::atomic::AtomicUsize,
}

pub(crate) struct LaneFacts {
    pub(crate) views_present: bool,
    pub(crate) policy_present: bool,
}

/// Kernel sets exist only on Linux.
pub(crate) fn ipset_layer_active(cfg: &Config) -> bool {
    cfg!(target_os = "linux")
        && (cfg.ipset_name_v4.is_some() || cfg.ipset_name_v6.is_some())
        && !cfg.ipset_domains.is_empty()
}

/// Startup and config swaps must both call this one, or a lane keeps old conditions.
pub(crate) fn evaluate_lane_gates(cfg: &Config, facts: &LaneFacts) -> native::LaneGates {
    use keys::{lane_unblocked, Lane};
    let wire = lane_unblocked(Lane::Wire, cfg, facts);
    let authority = cfg.has_zone_sources() && lane_unblocked(Lane::Authority, cfg, facts);
    let reactor = wire && lane_unblocked(Lane::Reactor, cfg, facts);
    native::LaneGates {
        wire,
        authority,
        reactor,
    }
}

#[derive(Clone)]
pub(crate) struct NativeHotState {
    pub(crate) features: Arc<native::NativeFeatureSwap>,
    pub(crate) policy: Arc<native::GatedSwap<onetdns_policy::PolicyEngine>>,
    pub(crate) views: Arc<native::GatedSwap<native::Views>>,
    pub(crate) block_ttl: Arc<std::sync::atomic::AtomicU32>,
    pub(crate) local_ttl: Arc<std::sync::atomic::AtomicU32>,
    pub(crate) local_only_names: Arc<layers::LocalOnlyNames>,
    pub(crate) authority: Arc<onetdns_core::SnapshotCell<native::AuthoritySettings>>,
}

impl DynamicRateLimiter {
    pub(crate) fn new(inner: Vec<Arc<dyn RateLimiter>>) -> Self {
        let active = inner.len();
        Self {
            inner: onetdns_core::SnapshotCell::from_pointee(inner),
            active: std::sync::atomic::AtomicUsize::new(active),
        }
    }

    pub(crate) fn replace(&self, next: Vec<Arc<dyn RateLimiter>>) {
        let active = next.len();
        if active != 0 {
            self.active
                .store(active, std::sync::atomic::Ordering::Release);
        }
        self.inner.store(Arc::new(next));
        if active == 0 {
            self.active.store(0, std::sync::atomic::Ordering::Release);
        }
    }

    pub(crate) fn layer_count(&self) -> usize {
        self.active.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl RateLimiter for DynamicRateLimiter {
    fn check(&self, client: &onetdns_core::ClientInfo) -> onetdns_core::RateDecision {
        if self.active.load(std::sync::atomic::Ordering::Acquire) == 0 {
            return onetdns_core::RateDecision::Permit;
        }
        self.inner.load().check(client)
    }

    fn refund(&self, client: &onetdns_core::ClientInfo) {
        if self.active.load(std::sync::atomic::Ordering::Acquire) != 0 {
            self.inner.load().refund(client);
        }
    }

    fn is_active(&self) -> bool {
        self.layer_count() != 0
    }
}

pub(crate) fn runtime_access_control(cfg: &Config) -> Arc<dyn AccessControl> {
    Arc::new(
        IpAcl::new(
            cfg.acl_allow.clone(),
            cfg.acl_deny.clone(),
            cfg.acl_default_allow(),
        )
        .with_ids(cfg.acl_allow_ids.clone(), cfg.acl_deny_ids.clone())
        .with_drop(cfg.acl_drop.clone())
        .with_unlisted_drop(cfg.acl_unlisted == AclUnlisted::Drop),
    )
}

/// One zone list yields both the storage paths and the editable zones.
pub(crate) fn build_authority_settings(cfg: &Config) -> Result<native::AuthoritySettings, String> {
    let tsig_keys = tsig::keys(cfg)?;
    let zone_signers = cfg
        .zones
        .iter()
        .filter(|zone| zone.dnssec_sign)
        .map(|zone| {
            let origin = onetdns_proto::Name::from_str(&zone.origin)
                .map_err(|_| format!("Invalid DNS zone name: {}", zone.origin))?;
            Ok((origin, load_zone_signer(zone)?))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let key_name = |name: Option<&str>| tsig_keys.find(name).map(|key| key.name.clone());
    let notify = native::NotifySources::new(
        cfg.secondary.iter().chain(&cfg.catalog).filter_map(|zone| {
            Some((
                onetdns_proto::Name::from_str(&zone.origin).ok()?,
                zone.primary?,
                key_name(zone.tsig_key.as_deref()),
            ))
        }),
        cfg.catalog
            .iter()
            .filter_map(|catalog| Some((catalog.primary?, key_name(catalog.tsig_key.as_deref())))),
    );
    Ok(native::AuthoritySettings {
        xfr_allow: onetdns_core::NetIndex::new(&cfg.xfr_allow),
        tsig_keys,
        xfr_tsig_required: cfg.xfr_tsig_required,
        update_allow: onetdns_core::NetIndex::new(&cfg.update_allow),
        update_policy: build_update_policy(cfg)?,
        update_tsig_required: cfg.update_tsig_required,
        zonemd: crate::zones::ZonemdPolicy::of(cfg),
        notify,
        zone_signers,
    })
}

fn recursion_offered_by(cfg: &Config) -> bool {
    cfg.backend != BackendKind::Forward
        || !cfg.upstreams.is_empty()
        || !cfg.upstream_urls.is_empty()
}

pub(crate) fn runtime_rate_limiters(cfg: &Config) -> Vec<Arc<dyn RateLimiter>> {
    let mut rate_limiters: Vec<Arc<dyn RateLimiter>> = Vec::new();
    if let Some(srl) = SubnetRateLimiter::new(cfg.subnet_rrl_per_sec, cfg.subnet_rrl_burst, 24, 56)
        .map(|r| r.with_allow(cfg.rate_limit_allow.clone()))
    {
        rate_limiters.push(Arc::new(srl));
    }
    if let Some(rl) = KeyedRateLimiter::new(cfg.rate_limit_per_sec, cfg.rate_limit_burst)
        .map(|r| r.with_allow(cfg.rate_limit_allow.clone()))
    {
        rate_limiters.push(Arc::new(rl));
    }
    rate_limiters
}

pub(crate) fn build_policy_engine(cfg: &Config) -> Result<onetdns_policy::PolicyEngine, String> {
    use onetdns_policy::{RuleEngine, WasmPolicy};
    let rules = cfg.policy.iter().enumerate().map(|(index, entry)| {
        policy_rule(entry).map_err(|error| format!("policy[{index}]{error}"))
    });
    let rules = RuleEngine::new(rules.collect::<Result<_, _>>()?)?;

    let mut plugins = Vec::new();
    let global_mode = onetdns_policy::FailureMode::parse(&cfg.wasm_fail_mode)
        .map_err(|error| error.to_string())?;
    let mut specs: Vec<(
        std::path::PathBuf,
        Option<String>,
        onetdns_policy::FailureMode,
    )> = cfg
        .wasm_policy
        .iter()
        .map(|p| (p.clone(), None, global_mode))
        .collect();
    for plugin in &cfg.wasm_plugins {
        let mode = match &plugin.fail_mode {
            Some(mode) => onetdns_policy::FailureMode::parse(mode).map_err(|e| e.to_string())?,
            None => global_mode,
        };
        specs.push((plugin.path.clone(), plugin.name.clone(), mode));
    }
    for (path, name, fail_mode) in specs {
        match read_regular(&path) {
            Ok(bytes) => match WasmPolicy::from_wasm(&bytes) {
                Ok(w) => {
                    let name = name.unwrap_or_else(|| {
                        path.file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("wasm")
                            .to_string()
                    });
                    onetdns_core::info!(event = "policy.wasm_loaded", path = %path.display(), fail_mode = ?fail_mode, "Loaded WASM policy plugin");
                    plugins.push(w.with_name(name).with_failure_mode(fail_mode));
                }
                Err(e) => {
                    let error = format!(
                        "Could not prepare the WASM policy ({}): {e}",
                        path.display()
                    );
                    if fail_mode != onetdns_policy::FailureMode::Open {
                        return Err(error);
                    }
                    onetdns_core::error!(event = "policy.wasm_skipped", error = %error, "WASM policy was not applied")
                }
            },
            Err(e) => {
                let error = format!(
                    "Could not read the WASM policy file ({}): {e}",
                    path.display()
                );
                if fail_mode != onetdns_policy::FailureMode::Open {
                    return Err(error);
                }
                onetdns_core::error!(event = "policy.wasm_skipped", error = %error, "WASM policy was not applied")
            }
        }
    }
    Ok(onetdns_policy::PolicyEngine::new(rules, plugins))
}

fn policy_rule(entry: &PolicyRule) -> Result<onetdns_policy::Rule, String> {
    use onetdns_policy::Action;
    let action = match entry.action.as_str() {
        "block" => Action::Block,
        "allow" => Action::Allow,
        "refuse" => Action::Refuse,
        "rewrite" => {
            let address = entry.rewrite.as_ref().and_then(|raw| raw.parse().ok());
            Action::Rewrite(address.ok_or(".rewrite needs a valid IPv4 address")?)
        }
        other => {
            return Err(format!(
                ".action has a value that is not allowed: '{other}'"
            ))
        }
    };
    let clients = entry.clients.iter().map(|raw| raw.parse());
    let suffixes = entry.suffixes.iter();
    let suffixes = suffixes.map(|raw| onetdns_config::configured_suffix(raw));
    let window = if entry.days.is_empty() && entry.start.is_none() && entry.end.is_none() {
        None
    } else {
        let window = parse_time_window(&entry.days, &entry.start, &entry.end);
        Some(window.ok_or(" has an invalid day or time range")?)
    };
    Ok(onetdns_policy::Rule {
        action,
        clients: clients
            .collect::<Result<_, _>>()
            .map_err(|_| ".clients has an invalid network")?,
        suffixes: suffixes
            .collect::<Option<_>>()
            .ok_or(".suffixes has an invalid DNS name")?,
        qtypes: qtype_numbers(&entry.qtypes),
        window,
    })
}

pub(crate) fn stable_resource_id(namespace: &str, value: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(namespace.as_bytes());
    digest.update([0]);
    digest.update(value.as_bytes());
    let digest = digest.finalize();
    format!("{namespace}-{}", to_hex(&digest[..12]))
}

/// Tells secrets apart without logging them.
pub(crate) fn private_resource_id(namespace: &str, value: &str) -> String {
    /// Per process, so no dictionary attack matches weak passwords against it.
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let mut digest = Sha256::new();
    digest.update(KEY.get_or_init(onetdns_core::random_array::<32>));
    digest.update((namespace.len() as u64).to_le_bytes());
    digest.update(namespace.as_bytes());
    digest.update((value.len() as u64).to_le_bytes());
    digest.update(value.as_bytes());
    let digest = digest.finalize();
    format!("{namespace}-{}", to_hex(&digest[..12]))
}

pub(crate) fn qtype_numbers(names: &[String]) -> Vec<u16> {
    names
        .iter()
        .filter_map(|s| {
            let s = s.trim();
            onetdns_proto::RecordType::from_name(s)
                .map(|rtype| rtype.0)
                .or_else(|| s.parse().ok())
        })
        .collect()
}

fn parse_time_window(
    days: &[String],
    start: &Option<String>,
    end: &Option<String>,
) -> Option<onetdns_policy::TimeWindow> {
    if days.is_empty() && start.is_none() && end.is_none() {
        return None;
    }
    let mut mask = 0u8;
    if days.is_empty() {
        mask = 0x7f;
    } else {
        for d in days {
            let wd = match d.as_str() {
                "sun" => 0,
                "mon" => 1,
                "tue" => 2,
                "wed" => 3,
                "thu" => 4,
                "fri" => 5,
                "sat" => 6,
                _ => return None,
            };
            mask |= 1u8 << wd;
        }
    }
    let (start_min, end_min) = match (start.as_deref(), end.as_deref()) {
        (None, None) => (0, 1440),
        (Some(start), Some(end)) => {
            let start = onetdns_config::parse_hhmm(start)?;
            let end = onetdns_config::parse_hhmm(end)?;
            if start == end {
                return None;
            }
            (start, end)
        }
        _ => return None,
    };
    Some(onetdns_policy::TimeWindow {
        days: mask,
        start_min,
        end_min,
    })
}

pub(crate) fn telemetry_consumed(cfg: &Config, config_path: Option<&Path>) -> bool {
    let persist = crate::generation::hot_apply::persist_opts(cfg, config_path);
    cfg.control_listen.is_some()
        || cfg.control_listen_https.is_some()
        || crate::tui::showing()
        || persist.stats_file.is_some()
        || (cfg.querylog && persist.querylog_store.is_some())
}

fn cookie_root(cfg: &Config) -> Option<&str> {
    (cfg.cluster_raft && cfg.cluster_raft_secret.len() >= 32)
        .then_some(cfg.cluster_raft_secret.as_str())
}

/// A new secret would invalidate every server cookie clients hold.
fn build_cookie_policy(
    cfg: &Config,
    previous: Option<(&Config, &native::CookiePolicy)>,
) -> native::CookiePolicy {
    if !cfg.cookies.is_enabled() {
        return native::CookiePolicy::default();
    }
    let kept = previous
        .filter(|(running, _)| cookie_root(running) == cookie_root(cfg))
        .and_then(|(_, policy)| policy.keeper.clone());
    let keeper = kept.unwrap_or_else(|| {
        Arc::new(match cookie_root(cfg) {
            Some(secret) => {
                // A label of its own, so Raft and cookies never share the raw key.
                let mut digest = Sha256::new();
                digest.update(b"OnetDNS DNS Cookie cluster master v1\0");
                digest.update(secret.as_bytes());
                let digest = Zeroizing::new(<[u8; 32]>::from(digest.finalize()));
                let mut master = Zeroizing::new([0u8; 16]);
                master.copy_from_slice(&digest[..16]);
                CookieKeeper::from_master_secret(&master)
            }
            None => CookieKeeper::random(),
        })
    });
    native::CookiePolicy {
        keeper: Some(keeper),
        strict: cfg.cookies.is_strict(),
    }
}

/// Synthesis fills the last 4 bytes with the IPv4 address.
fn dns64_prefix(cfg: &Config) -> Option<[u8; 16]> {
    let address = cfg.dns64_prefix.as_ref()?.split('/').next()?;
    let mut octets = address.parse::<std::net::Ipv6Addr>().ok()?.octets();
    octets[12..16].fill(0);
    Some(octets)
}

/// From the whole config: keys of other groups set features too.
pub(crate) fn build_native_features(
    cfg: &Config,
    previous: Option<(&Config, &native::NativeFeatures)>,
) -> Result<native::NativeFeatures, String> {
    Ok(native::NativeFeatures {
        block_aaaa: cfg.block_aaaa,
        dns64_prefix: dns64_prefix(cfg),
        dns64_synthall: cfg.dns64_synthall,
        rebind_protection: cfg.rebind_protection,
        rebind_allow: cfg
            .rebind_allow
            .iter()
            .filter_map(|s| {
                onetdns_proto::Name::from_str(
                    s.trim().trim_start_matches("*.").trim_end_matches('.'),
                )
                .ok()
            })
            .collect(),
        bogus_nxdomain: cfg.bogus_nxdomain.clone(),
        recurse_deny_answers: cfg.recurse_deny_answers.clone(),
        recurse_allow_answers: cfg.recurse_allow_answers.clone(),
        rrset_roundrobin: cfg.rrset_roundrobin,
        nsid: cfg.nsid.as_ref().map(|s| s.clone().into_bytes()),
        cookies: build_cookie_policy(
            cfg,
            previous.map(|(running, features)| (running, &features.cookies)),
        ),
        inflight_max: cfg.max_inflight,
        dnstap: build_dnstap(cfg)?,
        edns_buffer: super::EdnsBuffer(cfg.edns_buffer_size),
        hide_identity: cfg.hide_identity,
        hide_version: cfg.hide_version,
        server_identity: cfg
            .identity
            .clone()
            .or_else(|| cfg.nsid.clone())
            .unwrap_or_else(|| PRODUCT_NAME.to_string())
            .into_bytes(),
        server_version: cfg
            .version
            .clone()
            .unwrap_or_else(|| PRODUCT_NAME.to_string())
            .into_bytes(),
        allow_any: !cfg.deny_any,
        minimal_responses: cfg.minimal_responses,
        padding_block: usize::from(cfg.edns_padding_block),
        tcp_keepalive_100ms: (cfg.edns_tcp_keepalive_secs > 0)
            .then(|| (cfg.edns_tcp_keepalive_secs.saturating_mul(10)).min(65535) as u16),
        ecs_in_use: cfg.ecs_mode == EcsMode::Send && cfg.ecs_custom_ip.is_some(),
        harden_large_queries: cfg.harden_large_queries,
        recursion_offered: recursion_offered_by(cfg),
        ddr_enabled: !cfg.ddr_name.is_empty(),
        lease_names: lease_name_scope(cfg),
        ipset_names: ipset_layer_active(cfg)
            .then(|| crate::resolver::layers::TrackedDomains::new(&cfg.ipset_domains).ok())
            .flatten()
            .map(Arc::new),
        lane_runtime: None,
        lanes: native::LaneGates::default(),
        wire_epoch: 0,
    })
}

fn lease_name_scope(cfg: &Config) -> Option<layers::LeaseNameScope> {
    if !cfg.dhcp_enable || cfg.dhcp_local_domain.is_empty() {
        return None;
    }
    let dhcp = crate::edge::build_dhcp_config(cfg).ok()?;
    layers::LeaseNameScope::new(&cfg.dhcp_local_domain, dhcp.server_ip, dhcp.subnet_mask)
}

fn dnstap_identity(cfg: &Config) -> &str {
    if cfg.dnstap_identity.is_empty() {
        PRODUCT_NAME
    } else {
        &cfg.dnstap_identity
    }
}

/// A file already being written keeps its stream.
fn build_dnstap(cfg: &Config) -> Result<Option<Arc<onetdns_control::DnstapWriter>>, String> {
    let Some(path) = cfg.dnstap_file.as_ref() else {
        return Ok(None);
    };
    let writer =
        onetdns_control::DnstapWriter::create(path, dnstap_identity(cfg)).map_err(|error| {
            format!(
                "Could not open the dnstap output file ({}): {error}",
                path.display()
            )
        })?;
    onetdns_core::info!(event = "dnstap.started", path = %path.display(), "Exporting the query log over dnstap");
    Ok(Some(Arc::new(writer)))
}

pub(crate) fn days_mask(days: &[String]) -> u8 {
    let mut m = 0u8;
    for d in days {
        let bit = match d.as_str() {
            "sun" => 0,
            "mon" => 1,
            "tue" => 2,
            "wed" => 3,
            "thu" => 4,
            "fri" => 5,
            "sat" => 6,
            "all" => {
                m = 0x7f;
                continue;
            }
            _ => return 0,
        };
        m |= 1 << bit;
    }
    m
}

pub(crate) fn map_block(cfg: &Config) -> BlockResponse {
    match cfg.block_response {
        BlockResponseKind::Nxdomain => BlockResponse::NxDomain,
        BlockResponseKind::ZeroIp => BlockResponse::ZeroIp,
        BlockResponseKind::Refused => BlockResponse::Refused,
        BlockResponseKind::Custom => BlockResponse::Custom {
            v4: cfg.block_ipv4,
            v6: cfg.block_ipv6,
        },
    }
}

pub(crate) fn parse_qtype(s: Option<&str>) -> BoxResult<onetdns_proto::RecordType> {
    let Some(text) = s else {
        return Ok(onetdns_proto::RecordType::A);
    };
    match onetdns_proto::RecordType::from_name(text) {
        Some(rtype) => Ok(rtype),
        None => crate::bail!("Unsupported DNS record type: {text}"),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/native/config.rs"]
mod tests;
