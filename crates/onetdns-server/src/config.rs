use std::sync::Arc;

use onetdns_config::effects::{self, ApplyGroup};
use onetdns_config::{configured_name_key, BackendKind, Config, EcsMode, PolicyRule};
use onetdns_core::error::BoxResult;
use onetdns_core::fs::read_regular;
use onetdns_core::{bail, NetIndex, PRODUCT_NAME};
use onetdns_proto::suffix_map::SuffixSet;
use onetdns_resolver::chain::Chains;
use onetdns_resolver::layers::{self, ipset_layer_active};
use onetdns_security::CookieKeeper;
use onetdns_tls::TrustStore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn rebind_allow(cfg: &Config) -> Result<SuffixSet, String> {
    let names = cfg.rebind_allow.iter().map(|name| name.trim());
    let keys = names.filter_map(|name| configured_name_key(name.trim_start_matches("*.")));
    SuffixSet::new(keys).map_err(|_| "Too many DNS names in rebind_allow".to_string())
}

pub fn build_views(cfg: &Config) -> Result<crate::Views, String> {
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
            Ok(crate::NativeView {
                nets,
                ids: ids.into_iter().collect(),
                local_a,
                local_aaaa,
            })
        })
        .collect::<Result<_, String>>()?;
    Ok(crate::Views::new(views))
}

/// Startup and config swaps must both call this one, or a lane keeps old conditions.
pub fn evaluate_lane_gates(cfg: &Config) -> crate::LaneGates {
    use effects::{lane_open, Lane};
    crate::LaneGates {
        wire: lane_open(Lane::Wire, cfg),
        cache: lane_open(Lane::Cache, cfg),
        authority: lane_open(Lane::Authority, cfg),
    }
}

impl crate::NativeFeatures {
    pub fn reconfigured(
        &self,
        next: &Config,
        groups: &[ApplyGroup],
        rebuilt: Option<Self>,
        chains: Option<Chains>,
    ) -> Self {
        let answers_change = groups.iter().any(|group| {
            matches!(
                group,
                ApplyGroup::Chain
                    | ApplyGroup::Forward
                    | ApplyGroup::Native
                    | ApplyGroup::Policy
                    | ApplyGroup::Views
                    | ApplyGroup::LocalTtl
            )
        });
        let mut features = rebuilt.unwrap_or_else(|| self.clone());
        features.chains = chains.map_or_else(|| self.chains.clone(), Arc::new);
        features.admission = self.admission.changed(next, groups);
        features.wire.lanes = evaluate_lane_gates(next);
        features.wire.epoch = self.wire.epoch.wrapping_add(answers_change.into());
        features
    }
}

#[derive(Clone)]
pub struct NativeHotState {
    pub features: Arc<onetdns_core::SnapshotCell<crate::NativeFeatures>>,
    pub policy: Arc<crate::GatedSwap<onetdns_policy::PolicyEngine>>,
    pub views: Arc<crate::GatedSwap<crate::Views>>,
    pub block_ttl: Arc<std::sync::atomic::AtomicU32>,
    pub local_ttl: Arc<std::sync::atomic::AtomicU32>,
    pub local_only_names: Arc<layers::LocalOnlyNames>,
}

fn recursion_offered_by(cfg: &Config) -> bool {
    cfg.backend != BackendKind::Forward
        || !cfg.upstreams.is_empty()
        || !cfg.upstream_urls.is_empty()
}

pub fn build_policy_engine(cfg: &Config) -> Result<onetdns_policy::PolicyEngine, String> {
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
    let window = entry.window().map_err(|error| format!(" {error}"))?;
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

pub fn qtype_numbers(names: &[String]) -> Vec<u16> {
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

fn cookie_root(cfg: &Config) -> Option<&str> {
    (cfg.cluster_raft && cfg.cluster_raft_secret.len() >= 32)
        .then_some(cfg.cluster_raft_secret.as_str())
}

/// A new secret would invalidate every server cookie clients hold.
fn build_cookie_policy(
    cfg: &Config,
    previous: Option<(&Config, &crate::CookiePolicy)>,
) -> crate::CookiePolicy {
    if !cfg.cookies.is_enabled() {
        return crate::CookiePolicy::default();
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
    crate::CookiePolicy {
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
pub fn build_native_features(
    cfg: &Config,
    previous: Option<(&Config, &crate::NativeFeatures)>,
) -> Result<crate::NativeFeatures, String> {
    Ok(crate::NativeFeatures {
        block_aaaa: cfg.block_aaaa,
        dns64_prefix: dns64_prefix(cfg),
        dns64_synthall: cfg.dns64_synthall,
        rebind_protection: cfg.rebind_protection,
        rebind_allow: rebind_allow(cfg)?,
        bogus_nxdomain: NetIndex::new(&cfg.bogus_nxdomain),
        recurse_deny_answers: NetIndex::new(&cfg.recurse_deny_answers),
        recurse_allow_answers: NetIndex::new(&cfg.recurse_allow_answers),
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
        padding_block: usize::from(cfg.edns_padding_block),
        tcp_keepalive_100ms: (cfg.edns_tcp_keepalive_secs > 0)
            .then(|| (cfg.edns_tcp_keepalive_secs.saturating_mul(10)).min(65535) as u16),
        ecs_in_use: cfg.ecs_mode == EcsMode::Send && cfg.ecs_custom_ip.is_some(),
        harden_large_queries: cfg.harden_large_queries,
        recursion_offered: recursion_offered_by(cfg),
        wire: crate::wire::Gates {
            lease_names: layers::LeaseNameScope::of(cfg),
            ipset_names: ipset_layer_active(cfg)
                .then(|| layers::tracked_domains(&cfg.ipset_domains).ok())
                .flatten()
                .map(Arc::new),
            ..Default::default()
        },
        admission: crate::Admission::default(),
        relays: Arc::new(crate::Relays::new(cfg, TrustStore::system)),
        chains: Arc::default(),
    })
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

pub fn parse_qtype(s: Option<&str>) -> BoxResult<onetdns_proto::RecordType> {
    let Some(text) = s else {
        return Ok(onetdns_proto::RecordType::A);
    };
    match onetdns_proto::RecordType::from_name(text) {
        Some(rtype) => Ok(rtype),
        None => bail!("Unsupported DNS record type: {text}"),
    }
}

#[cfg(test)]
#[path = "../tests/unit/config.rs"]
mod tests;
