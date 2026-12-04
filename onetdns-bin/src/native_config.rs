//! Builds the query handler's policy, access control, rate limits, and fast-path gates from the
//! config.

use std::path::Path;
use std::sync::Arc;

use onetdns_config::{AclUnlisted, BackendKind, BlockResponseKind, Config, EcsMode};
use onetdns_core::{AccessControl, BlockResponse, RateLimiter};
use onetdns_security::{CookieKeeper, IpAcl, KeyedRateLimiter, SubnetRateLimiter};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::BoxResult;
use crate::zone_signing::load_zone_signer;
use crate::{
    authority_sources_configured, build_tsig_keys, config_keys, layers, native, read_bytes_limited,
    tsig_for_secondary, PRODUCT_NAME, WASM_MODULE_MAX_BYTES,
};

pub(crate) fn build_views(cfg: &Config) -> Result<Vec<native::NativeView>, String> {
    cfg.views
        .iter()
        .enumerate()
        .map(|(index, v)| {
            let mut nets = Vec::new();
            let mut ids = Vec::new();
            for c in &v.clients {
                match c.parse::<onetdns_core::IpNet>() {
                    Ok(n) => nets.push(n),
                    Err(_) => ids.push(c.clone()),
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
                ids,
                local_a,
                local_aaaa,
            })
        })
        .collect()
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

/// Swappable access control that answers cheaply whether it blocks nothing.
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

    /// Also updates the trivial-allow flag.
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
    /// With no rules every client is allowed, so that answer needs no load.
    fn check(&self, client: &onetdns_core::ClientInfo) -> onetdns_core::AclDecision {
        if self.is_trivially_allow() {
            return onetdns_core::AclDecision::Allow;
        }
        self.inner.load().check(client)
    }

    /// Transports call this per packet and per connection, so with no rules it answers without
    /// locking.
    fn drops(&self, ip: std::net::IpAddr) -> Option<onetdns_core::DropReason> {
        if self.is_trivially_allow() {
            return None;
        }
        self.inner.load().drops(ip)
    }

    /// Fast paths skip the check on its word.
    fn is_trivially_allow(&self) -> bool {
        self.trivially_allow
            .load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Swappable rate limiting.
pub(crate) struct DynamicRateLimiter {
    inner: onetdns_core::SnapshotCell<Vec<Arc<dyn RateLimiter>>>,
    /// Kept apart so answering needs no lock.
    active: std::sync::atomic::AtomicUsize,
}

/// Facts the fast-path gates need that the config cannot tell: whether views and policy rules
/// exist, read from their live values.
pub(crate) struct LaneFacts {
    pub(crate) views_present: bool,
    pub(crate) policy_present: bool,
}

/// Whether this config adds the layer that puts answered addresses into a kernel set: it needs both
/// a set name and target domains, and kernel sets exist only on Linux. Closing a fast path for a
/// config that adds no such layer only slows things down.
pub(crate) fn ipset_layer_active(cfg: &Config) -> bool {
    cfg!(target_os = "linux")
        && (cfg.ipset_name_v4.is_some() || cfg.ipset_name_v6.is_some())
        && !cfg.ipset_domains.is_empty()
}

/// Startup and config swaps both call only this; judging in two places would leave a lane on the
/// old conditions after a swap, answering as if a feature did not exist. The `config_keys` table
/// decides which keys close a lane; this checks only each lane's prerequisites.
pub(crate) fn evaluate_lane_gates(cfg: &Config, facts: &LaneFacts) -> native::LaneGates {
    use config_keys::{lane_unblocked, Lane};
    let wire = lane_unblocked(Lane::Wire, cfg, facts);
    let authority =
        authority_sources_configured(cfg) && lane_unblocked(Lane::Authority, cfg, facts);
    let reactor = cfg!(unix) && wire && lane_unblocked(Lane::Reactor, cfg, facts);
    native::LaneGates {
        wire,
        authority,
        reactor,
    }
}

#[derive(Clone)]
/// Swapped on config reload.
pub(crate) struct NativeHotState {
    /// Also carries the fast-path gates and the chain generation.
    pub(crate) features: Arc<native::NativeFeatureSwap>,
    pub(crate) policy: Arc<native::GatedSwap<onetdns_policy::PolicyEngine>>,
    pub(crate) views: Arc<native::GatedSwap<Vec<native::NativeView>>>,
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
        if self
            .inner
            .load()
            .iter()
            .any(|limiter| limiter.check(client) == onetdns_core::RateDecision::Throttle)
        {
            onetdns_core::RateDecision::Throttle
        } else {
            onetdns_core::RateDecision::Permit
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

/// Startup and swaps both call only this: the zone list yields both the storage paths and the
/// editable zones, so building them separately would let them disagree. Fails on an invalid key or
/// rule, keeping the previous settings.
pub(crate) fn build_authority_settings(cfg: &Config) -> Result<native::AuthoritySettings, String> {
    let tsig_keys = build_tsig_keys(cfg)?;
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
    let notify_secondaries = cfg
        .secondary
        .iter()
        .chain(&cfg.catalog)
        .filter_map(|s| {
            Some((
                onetdns_proto::Name::from_str(&s.origin).ok()?,
                s.primary?,
                tsig_for_secondary(&tsig_keys, &s.tsig_key).map(|key| key.name.clone()),
            ))
        })
        .collect();
    let notify_catalog_primaries = cfg
        .catalog
        .iter()
        .filter_map(|catalog| {
            Some((
                catalog.primary?,
                tsig_for_secondary(&tsig_keys, &catalog.tsig_key).map(|key| key.name.clone()),
            ))
        })
        .collect();
    Ok(native::AuthoritySettings {
        xfr_allow: cfg.xfr_allow.clone(),
        tsig_keys,
        xfr_tsig_required: cfg.xfr_tsig_required,
        update_allow: cfg.update_allow.clone(),
        update_policy: build_update_policy(cfg)?,
        update_tsig_required: cfg.update_tsig_required,
        update_targets: cfg
            .zones
            .iter()
            .map(|zone| {
                let file = zone
                    .file
                    .clone()
                    .ok_or_else(|| format!("DNS zone '{}' has no file setting", zone.origin))?;
                let origin = if zone.origin.is_empty() {
                    "."
                } else {
                    zone.origin.as_str()
                };
                let origin = onetdns_proto::Name::from_str(origin)
                    .map_err(|_| format!("Invalid DNS zone name: {}", zone.origin))?;
                Ok(native::UpdateTarget { origin, file })
            })
            .collect::<Result<_, String>>()?,
        notify_secondaries,
        notify_catalog_primaries,
        zone_signers,
    })
}

/// Whether answers advertise recursion (RA). Rechecked with every chain rebuild, so a change of
/// backend or upstreams changes RA too.
pub(crate) fn recursion_offered_by(cfg: &Config) -> bool {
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
    use onetdns_policy::{Action, Rule, RuleEngine, WasmPolicy};
    let mut rules = Vec::new();
    for (index, p) in cfg.policy.iter().enumerate() {
        let action = match p.action.as_str() {
            "block" => Action::Block,
            "allow" => Action::Allow,
            "refuse" => Action::Refuse,
            "rewrite" => match p.rewrite.as_ref().and_then(|s| s.parse().ok()) {
                Some(ip) => Action::Rewrite(ip),
                None => {
                    return Err(format!(
                        "policy[{index}].rewrite needs a valid IPv4 address"
                    ));
                }
            },
            other => {
                return Err(format!(
                    "policy[{index}].action has a value that is not allowed: '{other}'"
                ));
            }
        };
        let mut rule = Rule::new(action)
            .with_clients(&p.clients)
            .with_suffixes(&p.suffixes)
            .with_qtypes(&qtype_numbers(&p.qtypes));
        if !p.days.is_empty() || p.start.is_some() || p.end.is_some() {
            let window = parse_time_window(&p.days, &p.start, &p.end)
                .ok_or_else(|| format!("policy[{index}] has an invalid day or time range"))?;
            rule = rule.with_window(window);
        }
        rules.push(rule);
    }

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
        match read_bytes_limited(&path, WASM_MODULE_MAX_BYTES) {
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
    Ok(onetdns_policy::PolicyEngine::new(
        RuleEngine::new(rules),
        plugins,
    ))
}

/// Dashboard item ID; unaffected by list order.
pub(crate) fn stable_resource_id(namespace: &str, value: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(namespace.as_bytes());
    digest.update([0]);
    digest.update(value.as_bytes());
    let digest = digest.finalize();
    let short = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("{namespace}-{short}")
}

/// Tells secret resources apart within the process without logging the plaintext.
pub(crate) fn private_resource_id(namespace: &str, value: &str) -> String {
    /// Per-process key, so a dictionary attack cannot match weak passwords against the fingerprint.
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let mut digest = Sha256::new();
    digest.update(KEY.get_or_init(onetdns_core::random_array::<32>));
    digest.update((namespace.len() as u64).to_le_bytes());
    digest.update(namespace.as_bytes());
    digest.update((value.len() as u64).to_le_bytes());
    digest.update(value.as_bytes());
    let digest = digest.finalize();
    let short = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("{namespace}-{short}")
}

/// Accepts every mnemonic `RecordType::name` produces. A missing mnemonic is filtered out, and
/// callers usually fall back to A, answering a type other than the one asked. Types without a
/// mnemonic use the RFC 3597 TYPE form.
pub(crate) fn qtype_numbers(names: &[String]) -> Vec<u16> {
    names
        .iter()
        .filter_map(|s| {
            let u = s.trim().to_ascii_uppercase();
            match u.as_str() {
                "A" => Some(1),
                "NS" => Some(2),
                "CNAME" => Some(5),
                "SOA" => Some(6),
                "PTR" => Some(12),
                "MX" => Some(15),
                "TXT" => Some(16),
                "AAAA" => Some(28),
                "SRV" => Some(33),
                "NAPTR" => Some(35),
                "DNAME" => Some(39),
                "OPT" => Some(41),
                "DS" => Some(43),
                "RRSIG" => Some(46),
                "NSEC" => Some(47),
                "DNSKEY" => Some(48),
                "NSEC3" => Some(50),
                "CDS" => Some(59),
                "CDNSKEY" => Some(60),
                "SVCB" => Some(64),
                "HTTPS" => Some(65),
                "CAA" => Some(257),
                "ANY" => Some(255),
                _ => u.strip_prefix("TYPE").unwrap_or(&u).parse::<u16>().ok(),
            }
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
    let to_min = |s: &str| -> Option<u16> {
        let (hour, minute) = s.split_once(':')?;
        let hour = hour.parse::<u16>().ok()?;
        let minute = minute.parse::<u16>().ok()?;
        (hour < 24 && minute < 60).then_some(hour * 60 + minute)
    };
    let (start_min, end_min) = match (start.as_deref(), end.as_deref()) {
        (None, None) => (0, 1440),
        (Some(start), Some(end)) => {
            let start = to_min(start)?;
            let end = to_min(end)?;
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

/// Whether the dashboard, a saved file, or the query log directory reads what is collected.
pub(crate) fn telemetry_consumed(cfg: &Config, config_path: Option<&Path>) -> bool {
    let persist = crate::hot_apply::persist_opts(cfg, config_path);
    cfg.control_listen.is_some()
        || persist.stats_file.is_some()
        || persist.querylog_file.is_some()
        || (cfg.querylog && persist.querylog_store.is_some())
}

/// Cluster secret the server cookie secret derives from; None means each node uses a random secret.
fn cookie_root(cfg: &Config) -> Option<&str> {
    (cfg.cluster_raft && cfg.cluster_raft_secret.len() >= 32)
        .then_some(cfg.cluster_raft_secret.as_str())
}

/// `previous`: the running config and cookie policy. When the inputs that decide the server secret
/// are unchanged, that secret carries over; a new secret would invalidate every server cookie
/// clients hold.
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
                // A context label derives a separate root, so Raft authentication and cookies never
                // share the raw key. Nodes with the same cluster secret get the same root and epoch
                // keys.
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

/// The last 4 bytes are 0; synthesis fills them with the IPv4 address.
fn dns64_prefix(cfg: &Config) -> Option<[u8; 16]> {
    let address = cfg.dns64_prefix.as_ref()?.split('/').next()?;
    let mut octets = address.parse::<std::net::Ipv6Addr>().ok()?.octets();
    octets[12..16].fill(0);
    Some(octets)
}

/// Startup and config swaps both use this alone. It builds from the whole config without looking at
/// which keys changed: picking fields by the changed keys' groups would miss a key that belongs to
/// another group but also sets a response feature.
///
/// `previous`: the running config and features, None at startup; used only to decide whether the
/// cookie secret and the dnstap stream carry over. Fast-path state is left empty; the caller sets
/// the chain generation and the gates.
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
        edns_buffer: cfg.edns_buffer_size,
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
        ddr_enabled: !cfg.ddr_name.is_empty(),
        lease_names: lease_name_scope(cfg),
        ipset_names: ipset_layer_active(cfg)
            .then(|| crate::layers::TrackedDomains::new(&cfg.ipset_domains).ok())
            .flatten()
            .map(Arc::new),
        lane_runtime: None,
        lanes: native::LaneGates::default(),
        wire_epoch: 0,
    })
}

/// Matches the DHCP layer the chain adds: the DHCPv4 service is on and the local domain is set.
fn lease_name_scope(cfg: &Config) -> Option<layers::LeaseNameScope> {
    if !cfg.dhcp_enable || cfg.dhcp_local_domain.is_empty() {
        return None;
    }
    let dhcp = crate::edge::build_dhcp_config(cfg).ok()?;
    layers::LeaseNameScope::new(&cfg.dhcp_local_domain, dhcp.server_ip, dhcp.subnet_mask)
}

/// Defaults to the product name.
fn dnstap_identity(cfg: &Config) -> &str {
    if cfg.dnstap_identity.is_empty() {
        PRODUCT_NAME
    } else {
        &cfg.dnstap_identity
    }
}

/// Fails rather than silently disabling when the file cannot be opened. A file already being
/// written keeps its stream, and only the identity changes.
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

/// Minutes since midnight.
pub(crate) fn parse_hhmm(s: &str) -> Option<u32> {
    let (h, m) = s.split_once(':')?;
    let h: u32 = h.trim().parse().ok()?;
    let m: u32 = m.trim().parse().ok()?;
    (h < 24 && m < 60).then_some(h * 60 + m)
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
    use onetdns_proto::RecordType as Rt;
    let t = match s {
        None => return Ok(Rt::A),
        Some(t) => t.to_uppercase(),
    };
    Ok(match t.as_str() {
        "A" => Rt::A,
        "AAAA" => Rt::AAAA,
        "CNAME" => Rt::CNAME,
        "DNAME" => Rt::DNAME,
        "MX" => Rt::MX,
        "TXT" => Rt::TXT,
        "NS" => Rt::NS,
        "SOA" => Rt::SOA,
        "PTR" => Rt::PTR,
        "SRV" => Rt::SRV,
        "CAA" => Rt::CAA,
        other => crate::bail!("Unsupported DNS record type: {other}"),
    })
}

#[cfg(test)]
mod tests;
