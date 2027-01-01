pub mod alone;
mod anchors;
pub mod answer;
pub mod backend;
pub mod cache;
pub mod chain;
mod dnssecfwd;
pub mod host;
pub mod layers;
pub mod net;
pub mod outcome;
pub mod recursion;
pub mod trace;
pub mod upstream;

pub use anchors::read_anchor_file;
pub use dnssecfwd::DNSSEC_BOGUS_TOTAL;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anchors::{forward_trust_anchors, spawn_ta_signaling, starting_anchors, Rfc5011, TrustAnchors};
use chain::{Backend, Cached, Chain, Chains, Front, Recursive, Source};
use onetdns_config::{
    configured_name_key, BackendKind, Config, EcsMode, SplitTarget, UpstreamStrategy,
};
use onetdns_core::error::{BoxResult, Context};
use onetdns_core::jobs::{track_service_thread, JobGroup};
use onetdns_core::signal::{self, Signal};
use onetdns_core::{anyhow, IpNet, MutexExt, SnapshotCell};
use onetdns_edge::dhcp;
use onetdns_filter::BlockEngine;
use onetdns_proto::suffix_map::SuffixSet;
use recursion::{detect_dns53_interception, new_recursor, recursor_roots};

use crate::cache::redis;
use crate::chain::StubLayer;
use crate::layers::ipset_layer_active;

/// Assembly reads only this, so equal plans build equal chains.
#[derive(Clone, Debug, PartialEq)]
pub struct ChainPlan {
    base: BasePlan,
    fallback: Option<ForwarderPlan>,
    /// Kept under recursion too, as client routes forward upstream.
    validation: Option<ValidationPlan>,
    cachedb: Option<CacheDbPlan>,
    ecs_mode: EcsMode,
    ecs_custom_ip: Option<IpAddr>,
    cache_enabled: bool,
    cache_size: usize,
    sharded_cache: bool,
    cache_shards: usize,
    min_ttl: u32,
    max_ttl: u32,
    neg_min_ttl: u32,
    neg_max_ttl: u32,
    serve_stale_secs: u64,
    serve_expired_reply_ttl: u32,
    serve_expired_ttl_reset: bool,
    serve_expired_client_timeout_ms: u64,
    serve_stale_refresh: bool,
    prefetch: bool,
    prefetch_ttl_pct: u32,
    minimal_responses: bool,
    local_a: Vec<(String, Ipv4Addr)>,
    local_aaaa: Vec<(String, Ipv6Addr)>,
    name_ratelimit_per_sec: u32,
    name_ratelimit_labels: usize,
    stub_zones: Vec<(String, ForwarderPlan)>,
    dhcp_local_domain: String,
    ipset: Option<IpsetPlan>,
    authority: bool,
    acme_challenge: bool,
    ddr: Option<DdrPlan>,
    dynamic_records: Vec<onetdns_config::DynamicRecord>,
    /// The upstreams that clients have of their own, each list once.
    client_upstreams: Vec<ForwarderPlan>,
    /// In the order of `clients`, so a client's upstreams and policy come from one profile.
    routes: Vec<RoutePlan>,
}

#[derive(Clone, Debug, PartialEq)]
enum BasePlan {
    Forward,
    Recurse(RecursivePlan),
    Split {
        recurse: RecursivePlan,
        default: SplitTarget,
        split_recurse: Vec<String>,
        split_forward: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RecursivePlan {
    query_timeout_secs: u64,
    roots: Vec<SocketAddr>,
    prefer_ip4: bool,
    prefer_ip6: bool,
    do_ip4: bool,
    do_ip6: bool,
    domain_insecure: Vec<String>,
    recurse_deny_server: Vec<onetdns_core::IpNet>,
    recurse_allow_server: Vec<onetdns_core::IpNet>,
    recurse_opportunistic_encryption: bool,
    qname_minimisation_strict: bool,
    root_key_sentinel: bool,
    val_nsec3_max_iterations: u16,
    ns_cache_size: usize,
    use_caps_for_id: bool,
    lowercase_outgoing: bool,
    dnssec: bool,
    dnssec_strict: bool,
    val_permissive_mode: bool,
    ignore_cd_flag: bool,
    dnssec_anchor_file: Option<std::path::PathBuf>,
    dnssec_rfc5011: bool,
    trust_anchor_signaling: bool,
    harden_below_nxdomain: bool,
    aggressive_nsec: bool,
    cache_size: usize,
    max_ttl: u32,
    neg_min_ttl: u32,
    neg_max_ttl: u32,
}

/// An upstream pointing at a listen address would loop, so those are part of the plan.
#[derive(Clone, Debug, PartialEq)]
struct ForwarderPlan {
    servers: Vec<String>,
    route: upstream::UpstreamRoute,
    listeners: Vec<SocketAddr>,
    query_timeout_secs: u64,
    upstream_strategy: UpstreamStrategy,
    upstream_concurrency: usize,
}

impl ForwarderPlan {
    fn new(cfg: &Config, servers: &[String], route: upstream::UpstreamRoute) -> Self {
        Self {
            servers: servers.to_vec(),
            route,
            listeners: upstream::dns_listeners(cfg),
            query_timeout_secs: cfg.query_timeout_secs,
            upstream_strategy: cfg.upstream_strategy,
            upstream_concurrency: cfg.upstream_concurrency,
        }
    }

    fn forwarding(cfg: &Config, servers: &[String]) -> Self {
        Self::new(cfg, servers, upstream::UpstreamRoute::forwarding(cfg))
    }
}

#[derive(Clone, Debug, PartialEq)]
struct RoutePlan {
    nets: Vec<IpNet>,
    ids: Vec<String>,
    /// Without one the default chain answers, but no later profile takes the client.
    upstreams: Option<usize>,
}

impl RoutePlan {
    /// Also the upstreams that these point at.
    fn each(cfg: &Config) -> (Vec<ForwarderPlan>, Vec<Self>) {
        let mut upstreams = Vec::new();
        let routes = cfg.routing_clients().iter().map(|client| Self {
            nets: client.ids.clone(),
            ids: client.matched_ids().map(String::from).collect(),
            upstreams: (!client.upstreams.is_empty()).then(|| {
                let plan = ForwarderPlan::forwarding(cfg, &client.upstreams);
                let known = upstreams.iter().position(|known| *known == plan);
                known.unwrap_or_else(|| {
                    upstreams.push(plan);
                    upstreams.len() - 1
                })
            }),
        });
        let routes = routes.collect();
        (upstreams, routes)
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ValidationPlan {
    dnssec_strict: bool,
    val_permissive_mode: bool,
    ignore_cd_flag: bool,
    domain_insecure: Vec<String>,
    root_key_sentinel: bool,
    dnssec_anchor_file: Option<std::path::PathBuf>,
    val_nsec3_max_iterations: u16,
    query_timeout_secs: u64,
    max_ttl: u32,
}

impl ValidationPlan {
    fn new(cfg: &Config) -> Self {
        Self {
            dnssec_strict: cfg.dnssec_strict,
            val_permissive_mode: cfg.val_permissive_mode,
            ignore_cd_flag: cfg.ignore_cd_flag,
            domain_insecure: cfg.domain_insecure.clone(),
            root_key_sentinel: cfg.root_key_sentinel,
            dnssec_anchor_file: cfg.dnssec_anchor_file.clone(),
            val_nsec3_max_iterations: cfg.val_nsec3_max_iterations,
            query_timeout_secs: cfg.query_timeout_secs,
            max_ttl: cfg.max_ttl,
        }
    }

    fn anchors(&self) -> Result<TrustAnchors, String> {
        let anchors = forward_trust_anchors(self.dnssec_anchor_file.as_deref())
            .map_err(|error| error.to_string())?;
        Ok(Arc::new(SnapshotCell::from_pointee(anchors)))
    }

    fn policy(&self) -> Result<dnssecfwd::ForwardValidationPolicy, String> {
        let insecure_domains = self
            .domain_insecure
            .iter()
            .map(|name| {
                configured_name_key(name).ok_or_else(|| {
                    format!("Invalid DNS name in the DNSSEC validation exceptions: {name}")
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(dnssecfwd::ForwardValidationPolicy {
            strict: self.dnssec_strict,
            permissive: self.val_permissive_mode,
            ignore_cd: self.ignore_cd_flag,
            insecure_domains: SuffixSet::new(insecure_domains)
                .map_err(|_| "Too many DNS names in domain_insecure".to_string())?,
            root_key_sentinel: self.root_key_sentinel,
            nsec3_max_iterations: self.val_nsec3_max_iterations,
            time_limit: Duration::from_secs(self.query_timeout_secs),
            max_ttl: self.max_ttl,
        })
    }
}

/// Here to tell this server's answers apart in the shared cache.
#[derive(Clone, Debug, PartialEq)]
struct CacheDbPlan {
    host: String,
    port: u16,
    bootstrap: Vec<IpAddr>,
    expire_secs: u64,
    secret: onetdns_core::SecretString,
    username: Option<String>,
    password: Option<onetdns_core::SecretString>,
    tls: bool,
    tls_ca: Option<std::path::PathBuf>,
    upstreams: Vec<String>,
    route: upstream::UpstreamRoute,
    domain_needed: bool,
    bogus_priv: bool,
    empty_zones: bool,
}

impl CacheDbPlan {
    fn new(cfg: &Config, host: &str) -> Self {
        let addresses = cfg.upstreams.iter().map(ToString::to_string);
        let upstreams = addresses.chain(cfg.upstream_urls.iter().cloned());
        Self {
            host: host.into(),
            port: cfg.cachedb_redis_port,
            bootstrap: cfg.bootstrap.clone(),
            expire_secs: cfg.cachedb_redis_expire_secs,
            secret: cfg.cachedb_redis_secret.clone(),
            username: cfg.cachedb_redis_username.clone(),
            password: cfg.cachedb_redis_password.clone(),
            tls: cfg.cachedb_redis_tls,
            tls_ca: cfg.cachedb_redis_tls_ca.clone(),
            upstreams: upstream_list(upstreams, cfg.upstream_strategy),
            route: upstream::UpstreamRoute::forwarding(cfg),
            domain_needed: cfg.domain_needed,
            bogus_priv: cfg.bogus_priv,
            empty_zones: cfg.empty_zones,
        }
    }

    fn start_client(&self) -> Result<redis::RedisClient, String> {
        let server = redis::RedisServer::new(self.host.clone(), self.port, self.bootstrap.clone())?;
        let tls = if self.tls {
            Some(redis::RedisTls {
                server_name: self.host.clone(),
                roots: crate::cache::redis::trusted_roots(self.tls_ca.as_deref())?,
            })
        } else {
            None
        };
        let auth = self.password.as_ref().map(|password| redis::RedisAuth {
            username: self.username.clone(),
            password: password.clone(),
        });
        redis::RedisClient::start(redis::RedisOptions { server, tls, auth })
            .map_err(|error| format!("Could not start the shared cache thread: {error}"))
    }
}

#[derive(Clone, Debug, PartialEq)]
struct IpsetPlan {
    name_v4: Option<String>,
    name_v6: Option<String>,
    domains: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
struct DdrPlan {
    name: String,
    endpoints: Vec<layers::DdrEndpoint>,
}

impl ChainPlan {
    pub fn new(cfg: &Config) -> Self {
        let base = match cfg.backend {
            BackendKind::Forward => BasePlan::Forward,
            BackendKind::Recurse => BasePlan::Recurse(RecursivePlan::new(cfg)),
            BackendKind::Split => BasePlan::Split {
                recurse: RecursivePlan::new(cfg),
                default: cfg.split_default,
                split_recurse: cfg.split_recurse.clone(),
                split_forward: cfg.split_forward.clone(),
            },
        };
        let fallback = &cfg.fallback_upstreams;
        let cachedb = cfg.cachedb_redis_host.as_deref();
        let stub_zones = cfg.stub_zones.iter().map(|zone| {
            let direct = upstream::UpstreamRoute::direct(cfg);
            let servers = ForwarderPlan::new(cfg, &zone.servers, direct);
            (zone.suffix.clone(), servers)
        });
        let (client_upstreams, routes) = RoutePlan::each(cfg);
        Self {
            base,
            fallback: (!fallback.is_empty()).then(|| ForwarderPlan::forwarding(cfg, fallback)),
            validation: (cfg.dnssec_validation_active()).then(|| ValidationPlan::new(cfg)),
            cachedb: cachedb.map(|host| CacheDbPlan::new(cfg, host)),
            ecs_mode: cfg.ecs_mode,
            ecs_custom_ip: cfg.ecs_custom_ip,
            cache_enabled: cfg.cache_enabled,
            cache_size: cfg.cache_size,
            sharded_cache: cfg.sharded_cache,
            cache_shards: cfg.cache_shards,
            min_ttl: cfg.min_ttl,
            max_ttl: cfg.max_ttl,
            neg_min_ttl: cfg.neg_min_ttl,
            neg_max_ttl: cfg.neg_max_ttl,
            serve_stale_secs: cfg.serve_stale_secs,
            serve_expired_reply_ttl: cfg.serve_expired_reply_ttl,
            serve_expired_ttl_reset: cfg.serve_expired_ttl_reset,
            serve_expired_client_timeout_ms: cfg.serve_expired_client_timeout_ms,
            serve_stale_refresh: cfg.serve_stale_refresh,
            prefetch: cfg.prefetch,
            prefetch_ttl_pct: cfg.prefetch_ttl_pct,
            minimal_responses: cfg.minimal_responses,
            local_a: cfg.local_a.clone(),
            local_aaaa: cfg.local_aaaa.clone(),
            name_ratelimit_per_sec: cfg.name_ratelimit_per_sec,
            name_ratelimit_labels: cfg.name_ratelimit_labels,
            stub_zones: stub_zones.collect(),
            dhcp_local_domain: cfg.dhcp_local_domain.clone(),
            ipset: ipset_layer_active(cfg).then(|| IpsetPlan {
                name_v4: cfg.ipset_name_v4.clone(),
                name_v6: cfg.ipset_name_v6.clone(),
                domains: cfg.ipset_domains.clone(),
            }),
            authority: cfg.has_zone_sources(),
            acme_challenge: cfg.acme_directory_url.is_some(),
            ddr: (!cfg.ddr_name.is_empty()).then(|| DdrPlan {
                name: cfg.ddr_name.clone(),
                endpoints: (layers::encrypted_endpoints(cfg).into_iter())
                    .map(|(endpoint, _)| endpoint)
                    .collect(),
            }),
            dynamic_records: cfg.dynamic_records.clone(),
            client_upstreams,
            routes,
        }
    }

    pub(crate) fn is_split(&self) -> bool {
        matches!(self.base, BasePlan::Split { .. })
    }
}

#[derive(Clone, Copy)]
enum ChainBase<'a> {
    Planned,
    Route(&'a ForwarderPlan),
}

impl ChainBase<'_> {
    /// Recursion validates on its way down the delegations.
    fn forwards(self, plan: &ChainPlan) -> bool {
        match self {
            ChainBase::Planned => !matches!(plan.base, BasePlan::Recurse(_)),
            ChainBase::Route(_) => true,
        }
    }
}

/// Destructured field by field, so a new field does not compile until decided here.
fn shared_cache_context(plan: &ChainPlan, cachedb: &CacheDbPlan, base: ChainBase<'_>) -> String {
    let ChainPlan {
        base: planned,
        fallback,
        validation,
        min_ttl,
        max_ttl,
        cachedb: _,
        ecs_mode: _,
        ecs_custom_ip: _,
        cache_enabled: _,
        cache_size: _,
        sharded_cache: _,
        cache_shards: _,
        neg_min_ttl: _,
        neg_max_ttl: _,
        serve_stale_secs: _,
        serve_expired_reply_ttl: _,
        serve_expired_ttl_reset: _,
        serve_expired_client_timeout_ms: _,
        serve_stale_refresh: _,
        prefetch: _,
        prefetch_ttl_pct: _,
        minimal_responses: _,
        local_a: _,
        local_aaaa: _,
        name_ratelimit_per_sec: _,
        name_ratelimit_labels: _,
        stub_zones: _,
        dhcp_local_domain: _,
        ipset: _,
        authority: _,
        acme_challenge: _,
        ddr: _,
        dynamic_records: _,
        client_upstreams: _,
        routes: _,
    } = plan;
    let CacheDbPlan {
        bootstrap: _,
        upstreams: default_upstreams,
        route,
        domain_needed,
        bogus_priv,
        empty_zones,
        host: _,
        port: _,
        expire_secs: _,
        secret: _,
        username: _,
        password: _,
        tls: _,
        tls_ca: _,
    } = cachedb;
    let route = route_context(route);
    let forward = || format!("forward{{upstreams={default_upstreams:?};{route}}}");
    let validation = validation.as_ref().filter(|_| base.forwards(plan));
    let base = match (base, planned) {
        (ChainBase::Route(upstreams), _) => {
            let mut servers = upstreams.servers.clone();
            servers.sort_unstable();
            servers.dedup();
            format!("route{{upstreams={:?};{route}}}", servers.join(","))
        }
        (ChainBase::Planned, BasePlan::Forward) => forward(),
        (ChainBase::Planned, BasePlan::Recurse(recurse)) => {
            format!("recurse{{{}}}", recursion_context(recurse))
        }
        (
            ChainBase::Planned,
            BasePlan::Split {
                recurse,
                default,
                split_recurse,
                split_forward,
            },
        ) => format!(
            "split{{{};recurse={{{}}};default={default:?};split_recurse={:?};split_forward={:?}}}",
            forward(),
            recursion_context(recurse),
            canonical_names(split_recurse),
            canonical_names(split_forward),
        ),
    };
    format!(
        "base={base};fallback={:?};validation={:?};domain_needed={domain_needed};\
         bogus_priv={bogus_priv};empty_zones={empty_zones};min_ttl={min_ttl};max_ttl={max_ttl}",
        fallback.as_ref().map(forwarder_context),
        validation.map(validation_context),
    )
}

/// Without what only decides how many queries fail, as failures are not shared.
fn recursion_context(plan: &RecursivePlan) -> String {
    let RecursivePlan {
        roots,
        domain_insecure,
        recurse_deny_server,
        recurse_allow_server,
        qname_minimisation_strict,
        root_key_sentinel,
        val_nsec3_max_iterations,
        dnssec,
        dnssec_strict,
        val_permissive_mode,
        ignore_cd_flag,
        harden_below_nxdomain,
        aggressive_nsec,
        recurse_opportunistic_encryption: _,
        query_timeout_secs: _,
        prefer_ip4: _,
        prefer_ip6: _,
        do_ip4: _,
        do_ip6: _,
        ns_cache_size: _,
        use_caps_for_id: _,
        lowercase_outgoing: _,
        dnssec_anchor_file: _,
        dnssec_rfc5011: _,
        trust_anchor_signaling: _,
        cache_size: _,
        max_ttl: _,
        neg_min_ttl: _,
        neg_max_ttl: _,
    } = plan;
    format!(
        "roots={:?};insecure={:?};deny={:?};allow={:?};qname_min_strict={qname_minimisation_strict};\
         sentinel={root_key_sentinel};\
         nsec3_iterations={val_nsec3_max_iterations};dnssec={dnssec};strict={dnssec_strict};\
         permissive={val_permissive_mode};ignore_cd={ignore_cd_flag};\
         below_nxdomain={harden_below_nxdomain};aggressive_nsec={aggressive_nsec}",
        canonical_list(roots.iter()),
        canonical_names(domain_insecure),
        canonical_list(recurse_deny_server.iter()),
        canonical_list(recurse_allow_server.iter()),
    )
}

fn forwarder_context(plan: &ForwarderPlan) -> String {
    let ForwarderPlan {
        servers,
        route,
        listeners: _,
        query_timeout_secs: _,
        upstream_strategy,
        upstream_concurrency: _,
    } = plan;
    format!(
        "servers={:?};{}",
        upstream_list(servers.iter(), *upstream_strategy),
        route_context(route)
    )
}

/// Sorted unless the strategy asks in order, or reordering would rebuild the chain.
fn upstream_list<T: ToString>(
    servers: impl IntoIterator<Item = T>,
    strategy: UpstreamStrategy,
) -> Vec<String> {
    match strategy {
        UpstreamStrategy::UserOrder => servers.into_iter().map(|s| s.to_string()).collect(),
        _ => canonical_list(servers),
    }
}

/// Leaves out the proxy's password.
fn route_context(route: &upstream::UpstreamRoute) -> String {
    match route {
        upstream::UpstreamRoute::Direct {
            bootstrap,
            timeout: _,
        } => {
            format!("bootstrap={:?}", canonical_list(bootstrap.iter()))
        }
        upstream::UpstreamRoute::Socks5(proxy) => {
            format!("proxy={};user={:?}", proxy.addr(), proxy.username())
        }
    }
}

fn validation_context(plan: &ValidationPlan) -> String {
    let ValidationPlan {
        dnssec_strict,
        val_permissive_mode,
        ignore_cd_flag,
        domain_insecure,
        root_key_sentinel,
        dnssec_anchor_file: _,
        val_nsec3_max_iterations,
        query_timeout_secs: _,
        max_ttl: _,
    } = plan;
    format!(
        "strict={dnssec_strict};permissive={val_permissive_mode};ignore_cd={ignore_cd_flag};\
         insecure={:?};sentinel={root_key_sentinel};nsec3_iterations={val_nsec3_max_iterations}",
        canonical_names(domain_insecure)
    )
}

fn canonical_list<T: ToString>(values: impl IntoIterator<Item = T>) -> Vec<String> {
    let mut values: Vec<String> = values.into_iter().map(|value| value.to_string()).collect();
    values.sort_unstable();
    values.dedup();
    values
}

fn canonical_names(names: &[String]) -> Vec<String> {
    canonical_list(
        names
            .iter()
            .map(|name| name.trim_end_matches('.').to_ascii_lowercase()),
    )
}

impl RecursivePlan {
    fn new(cfg: &Config) -> Self {
        Self {
            query_timeout_secs: cfg.query_timeout_secs,
            roots: recursor_roots(cfg),
            prefer_ip4: cfg.prefer_ip4,
            prefer_ip6: cfg.prefer_ip6,
            do_ip4: cfg.do_ip4,
            do_ip6: cfg.do_ip6,
            domain_insecure: cfg.domain_insecure.clone(),
            recurse_deny_server: cfg.recurse_deny_server.clone(),
            recurse_allow_server: cfg.recurse_allow_server.clone(),
            recurse_opportunistic_encryption: cfg.recurse_opportunistic_encryption,
            qname_minimisation_strict: cfg.qname_minimisation_strict,
            root_key_sentinel: cfg.root_key_sentinel,
            val_nsec3_max_iterations: cfg.val_nsec3_max_iterations,
            ns_cache_size: cfg.ns_cache_size,
            use_caps_for_id: cfg.use_caps_for_id,
            lowercase_outgoing: cfg.lowercase_outgoing,
            dnssec: cfg.dnssec,
            dnssec_strict: cfg.dnssec_strict,
            val_permissive_mode: cfg.val_permissive_mode,
            ignore_cd_flag: cfg.ignore_cd_flag,
            dnssec_anchor_file: cfg.dnssec_anchor_file.clone(),
            dnssec_rfc5011: cfg.dnssec_rfc5011,
            trust_anchor_signaling: cfg.trust_anchor_signaling,
            harden_below_nxdomain: cfg.harden_below_nxdomain,
            aggressive_nsec: cfg.aggressive_nsec,
            cache_size: cfg.cache_size,
            max_ttl: cfg.max_ttl,
            neg_min_ttl: cfg.neg_min_ttl,
            neg_max_ttl: cfg.neg_max_ttl,
        }
    }

    pub(crate) fn timeout(&self) -> Duration {
        Duration::from_secs(self.query_timeout_secs)
    }

    pub(crate) fn anchor_state_file(&self) -> std::path::PathBuf {
        self.dnssec_anchor_file
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from("onetdns-anchors.txt"))
    }

    pub(crate) fn roots(&self) -> Vec<SocketAddr> {
        self.roots.clone()
    }

    pub(crate) fn server_acl(&self) -> (Vec<onetdns_core::IpNet>, Vec<onetdns_core::IpNet>) {
        (
            self.recurse_deny_server.clone(),
            self.recurse_allow_server.clone(),
        )
    }

    pub(crate) fn max_ttl(&self) -> u32 {
        self.max_ttl
    }

    fn prefer(&self) -> Option<bool> {
        if self.prefer_ip6 {
            Some(true)
        } else if self.prefer_ip4 {
            Some(false)
        } else {
            None
        }
    }

    fn recursor(&self) -> BoxResult<onetdns_recurse::Recursor> {
        let insecure: Vec<onetdns_proto::Name> = self
            .domain_insecure
            .iter()
            .map(|name| {
                onetdns_proto::Name::from_str(name).map_err(|_| {
                    anyhow!(format!(
                        "Invalid DNS name in the DNSSEC validation exceptions: {name}"
                    ))
                })
            })
            .collect::<BoxResult<_>>()?;
        let (deny, allow) = self.server_acl();
        let recursor = new_recursor(self.roots(), self.timeout())
            .with_server_acl(deny, allow)
            .with_ip_family(self.do_ip4, self.do_ip6, self.prefer())
            .with_qname_min_strict(self.qname_minimisation_strict)
            .with_opportunistic_encryption(
                self.recurse_opportunistic_encryption
                    .then(onetdns_forward::OpportunisticEncryption::default),
            )
            .with_domain_insecure(insecure)
            .with_root_key_sentinel(self.root_key_sentinel)
            .with_nsec3_max_iterations(self.val_nsec3_max_iterations)
            .with_ns_cache_max(self.ns_cache_size)
            .with_recursive_cache_ttl_max(self.max_ttl())
            .with_caps_for_id(self.use_caps_for_id)
            .with_lowercase_outgoing(self.lowercase_outgoing);
        Ok(if self.dnssec {
            recursor
                .with_dnssec()
                .with_dnssec_strict(self.dnssec_strict)
                .with_dnssec_permissive(self.val_permissive_mode)
                .with_ignore_cd(self.ignore_cd_flag)
        } else {
            recursor
        })
    }

    pub(crate) fn side_recursor(&self) -> onetdns_recurse::Recursor {
        let (deny, allow) = self.server_acl();
        new_recursor(self.roots(), self.timeout())
            .with_server_acl(deny, allow)
            .with_ip_family(self.do_ip4, self.do_ip6, self.prefer())
            .with_recursive_cache_ttl_max(self.max_ttl())
    }
}

impl ForwarderPlan {
    fn upstreams(&self, label: &str) -> Result<Vec<onetdns_forward::Upstream>, String> {
        let upstreams = upstream::servers_to_upstreams(&self.servers, &self.route);
        upstream::ensure_not_listener(&upstreams, &self.listeners, label)?;
        Ok(upstreams)
    }

    fn forwarder(&self, upstreams: Vec<onetdns_forward::Upstream>) -> onetdns_forward::Forwarder {
        onetdns_forward::Forwarder::with_upstreams(
            upstreams,
            Duration::from_secs(self.query_timeout_secs),
        )
        .with_strategy(upstream::forward_strategy(self.upstream_strategy))
        .with_parallel_limit(self.upstream_concurrency)
    }
}

/// Their threads start with it but wait until the resolver is adopted.
pub(crate) struct PendingJobs(Option<JobSignals>);

impl PendingJobs {
    fn new() -> (Self, JobSignals) {
        let signals = JobSignals::default();
        (Self(Some(signals.clone())), signals)
    }

    fn adopt(mut self, jobs: &JobGroup) {
        let signals = self.0.take();
        jobs.replace_all(signals.as_ref().map(|signals| signals.stop.clone()));
        if let Some(signals) = signals {
            signals.go.raise();
        }
    }
}

impl Drop for PendingJobs {
    fn drop(&mut self) {
        if let Some(signals) = self.0.take() {
            signals.stop.raise();
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct JobSignals {
    go: Arc<Signal>,
    stop: Arc<Signal>,
}

impl JobSignals {
    pub(crate) fn installed(&self) -> bool {
        signal::wait_any(&[&self.go, &self.stop]);
        !self.stopped()
    }

    pub(crate) fn stopped(&self) -> bool {
        self.stop.is_raised()
    }

    pub(crate) fn sleep(&self, secs: u64) -> bool {
        self.stop.sleep(Duration::from_secs(secs))
    }
}

struct PreparedBase<B> {
    base: B,
    jobs: PendingJobs,
    anchors: Option<TrustAnchors>,
}

pub struct RecursiveBase {
    pub block_ttl: Arc<std::sync::atomic::AtomicU32>,
    pub filter: Arc<SnapshotCell<BlockEngine>>,
    pub local_ttl: Arc<std::sync::atomic::AtomicU32>,
    /// Not a clone of `ServiceCleanup`, whose drop stops every thread.
    pub thread_tracker: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
    pub shutdown: Arc<Signal>,
}

impl RecursiveBase {
    /// The running resolver's tasks go on until the result is installed.
    fn build(&self, plan: &RecursivePlan) -> BoxResult<PreparedBase<Recursive>> {
        let Self {
            block_ttl,
            filter,
            local_ttl,
            thread_tracker,
            shutdown,
        } = self;
        let (jobs, signals) = PendingJobs::new();
        let mut recursor = plan.recursor()?;
        if plan.dnssec {
            recursor = self.anchor_jobs(plan, recursor, &signals)?;
        }
        let interception =
            detect_dns53_interception(plan.roots(), plan.timeout(), shutdown.clone());
        if let Some(thread) = interception {
            track_service_thread(thread_tracker, thread);
        }

        let anchors = plan.dnssec.then(|| recursor.anchors_handle());
        let recursion = Arc::new(crate::backend::Recursion {
            recursor,
            ns_rpz: Some(filter.clone()),
            block_ttl: block_ttl.clone(),
            local_ttl: local_ttl.clone(),
        });
        let mut base = Recursive::from(recursion);
        if plan.harden_below_nxdomain {
            base.below_nx = Some(layers::BelowNxdomainLayer::new(
                plan.cache_size,
                plan.neg_min_ttl,
                plan.neg_max_ttl,
            ));
        }
        if plan.aggressive_nsec {
            base.nsec = Some(layers::AggressiveNsecLayer::new(
                plan.cache_size,
                plan.neg_min_ttl,
                plan.neg_max_ttl,
            ));
        }
        Ok(PreparedBase {
            base,
            jobs,
            anchors,
        })
    }

    fn anchor_jobs(
        &self,
        plan: &RecursivePlan,
        mut recursor: onetdns_recurse::Recursor,
        signals: &JobSignals,
    ) -> BoxResult<onetdns_recurse::Recursor> {
        let mut state = None;
        if let Some(start) = starting_anchors(plan)? {
            recursor = recursor.with_trust_anchors(start.anchors);
            state = start.state;
        }
        if plan.dnssec_rfc5011 {
            let job = Rfc5011 {
                file: plan.anchor_state_file(),
                state,
                anchors: recursor.anchors_handle(),
                fetcher: plan.side_recursor().with_dnssec(),
            };
            let thread = job
                .spawn(signals.clone())
                .with_context(|| "Could not start the RFC 5011 trust anchor update thread")?;
            track_service_thread(&self.thread_tracker, thread);
        }
        if plan.trust_anchor_signaling {
            let thread =
                spawn_ta_signaling(plan.clone(), recursor.anchors_handle(), signals.clone())
                    .with_context(|| {
                        "Could not start the RFC 8145 trust anchor signaling thread"
                    })?;
            track_service_thread(&self.thread_tracker, thread);
        }
        Ok(recursor)
    }
}

pub struct ResolverBase {
    pub forward_slot: crate::backend::ForwardSlot,
    pub recurse: RecursiveBase,
}

impl ResolverBase {
    fn build(&self, plan: &ChainPlan) -> BoxResult<PreparedBase<Backend>> {
        Ok(match &plan.base {
            BasePlan::Recurse(recurse) => {
                let recurse = self.recurse.build(recurse)?;
                PreparedBase {
                    base: Backend::Recurse(recurse.base),
                    jobs: recurse.jobs,
                    anchors: recurse.anchors,
                }
            }
            BasePlan::Forward => PreparedBase {
                base: Backend::Forward(self.forward_slot.clone()),
                jobs: PendingJobs(None),
                anchors: None,
            },
            BasePlan::Split {
                recurse,
                default,
                split_recurse,
                split_forward,
            } => {
                let recurse = self.recurse.build(recurse)?;
                PreparedBase {
                    base: Backend::Split {
                        routes: layers::SplitRoutes::new(
                            (*default).into(),
                            split_recurse,
                            split_forward,
                        )
                        .map_err(|error| anyhow!(error))?,
                        forward: self.forward_slot.clone(),
                        recurse: recurse.base,
                    },
                    jobs: recurse.jobs,
                    anchors: recurse.anchors,
                }
            }
        })
    }
}

/// Preparing changes no state, and installing cannot fail.
pub struct ChainBuilder {
    pub base: ResolverBase,
    pub layers: ChainLayers,
    pub cache_slot: Arc<crate::cache::CacheSlot>,
    pub recursor_jobs: Arc<JobGroup>,
}

pub struct PreparedChains {
    chains: Chains,
    jobs: PendingJobs,
}

struct Common<'a> {
    plan: &'a ChainPlan,
    answers: crate::cache::CacheHandle,
    front: Arc<Front>,
    validation: Option<(TrustAnchors, Arc<dnssecfwd::ForwardValidationPolicy>)>,
    fallback: Option<Arc<onetdns_forward::Forwarder>>,
    shared_cache: Option<(&'a CacheDbPlan, Arc<redis::RedisClient>)>,
}

impl ChainBuilder {
    pub fn prepare(&self, plan: &ChainPlan) -> Result<PreparedChains, String> {
        let PreparedBase {
            base,
            jobs,
            anchors,
        } = self.base.build(plan).map_err(|error| error.to_string())?;
        let layers = &self.layers;
        let common = layers.common(plan, anchors)?;
        let default = layers.assemble(&common, base, ChainBase::Planned)?;
        let own = plan.client_upstreams.iter().enumerate();
        let own = own.map(|(at, servers)| {
            let client = plan
                .routes
                .iter()
                .position(|route| route.upstreams == Some(at));
            let label = format!("clients[{}].upstreams", client.unwrap_or_default());
            let upstreams = servers.upstreams(&label)?;
            if upstreams.is_empty() {
                return Err(format!("{label} has no usable DNS server"));
            }
            let backend = Backend::One(servers.forwarder(upstreams).into());
            layers.assemble(&common, backend, ChainBase::Route(servers))
        });
        let mut chains = Chains::new(default, own.collect::<Result<_, _>>()?, &plan.routes);
        chains.minimal_responses = plan.minimal_responses;
        Ok(PreparedChains { chains, jobs })
    }

    pub fn install(&self, prepared: PreparedChains) -> Chains {
        let PreparedChains { chains, jobs } = prepared;
        self.cache_slot.set(chains.default_chain().cache().cloned());
        jobs.adopt(&self.recursor_jobs);
        chains
    }
}

#[derive(Clone)]
pub struct ChainLayers {
    pub block_ttl: Arc<std::sync::atomic::AtomicU32>,
    pub dhcp_slot: Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
    pub health_checks: Arc<layers::HealthChecks>,
    pub local_ttl: Arc<std::sync::atomic::AtomicU32>,
    pub local_only_names: Arc<layers::LocalOnlyNames>,
    pub zone_store: Arc<SnapshotCell<onetdns_authority::ZoneStore>>,
}

impl ChainLayers {
    fn common<'a>(
        &self,
        plan: &'a ChainPlan,
        recursor_anchors: Option<TrustAnchors>,
    ) -> Result<Common<'a>, String> {
        let validation = plan.validation.as_ref().map(|validation| {
            let policy = Arc::new(validation.policy()?);
            // Recursion's own, so RFC 5011 updates apply at once.
            let anchors = recursor_anchors.map_or_else(|| validation.anchors(), Ok)?;
            Ok::<_, String>((anchors, policy))
        });
        let fallback = plan.fallback.as_ref().map(|fallback| {
            let upstreams = fallback.upstreams("fallback_upstreams")?;
            if upstreams.is_empty() {
                return Err("None of the fallback upstream DNS servers could be resolved".into());
            }
            Ok::<_, String>(Arc::new(fallback.forwarder(upstreams)))
        });
        let shared_cache = plan.cachedb.as_ref().map(|cachedb| {
            let redis = Arc::new(cachedb.start_client()?);
            let addr = redis.server();
            onetdns_core::info!(event = "cache.redis_enabled", %addr, "Using external Redis response cache");
            Ok::<_, String>((cachedb, redis))
        });
        let answers = response_cache(plan).handle().clone();
        Ok(Common {
            plan,
            front: Arc::new(self.front(plan, &answers)?),
            answers,
            validation: validation.transpose()?,
            fallback: fallback.transpose()?,
            shared_cache: shared_cache.transpose()?,
        })
    }

    fn assemble(
        &self,
        common: &Common<'_>,
        backend: Backend,
        kind: ChainBase<'_>,
    ) -> Result<Chain, String> {
        let plan = common.plan;
        let answers = common.answers.apart();
        let cached = Arc::new(Cached {
            cache: Some(crate::cache::CacheLayer::over(answers.clone())),
            source: self.source(common, backend, kind),
        });
        Ok(Chain {
            front: common.front.clone(),
            local_address: match kind {
                ChainBase::Planned if plan.is_split() => self.local_addresses(plan, &answers)?,
                _ => None,
            },
            cached,
            dedicated: matches!(kind, ChainBase::Route(_)),
        })
    }

    fn front(
        &self,
        plan: &ChainPlan,
        answers: &crate::cache::CacheHandle,
    ) -> Result<Front, String> {
        let ipset = plan.ipset.as_ref().map(|ipset| {
            let (v4, v6) = (ipset.name_v4.clone(), ipset.name_v6.clone());
            layers::IpsetLayer::new(v4, v6, &ipset.domains)
        });
        Ok(Front {
            dynamic: self.dynamic_records(plan)?,
            ddr: self.designated_resolvers(plan)?,
            acme: plan.acme_challenge.then_some(layers::AcmeChallengeLayer),
            authority: plan
                .authority
                .then(|| layers::AuthorityLayer::new(self.zone_store.clone())),
            ipset: ipset.transpose()?,
            dhcp: self.lease_names(plan),
            stubs: stub_zones(plan, answers)?,
            name_rate: (plan.name_ratelimit_per_sec > 0).then(|| {
                layers::NameRateLimitLayer::new(
                    plan.name_ratelimit_per_sec,
                    plan.name_ratelimit_labels,
                )
            }),
        })
    }

    fn source(&self, common: &Common<'_>, backend: Backend, kind: ChainBase<'_>) -> Source {
        let plan = common.plan;
        let validation = common.validation.as_ref();
        let anchors = validation.map(|(anchors, _)| anchors.clone());
        let validation = validation.filter(|_| kind.forwards(plan));
        let shared = common.shared_cache.as_ref().map(|(cachedb, redis)| {
            let scope = layers::CacheDbScope {
                secret: cachedb.secret.clone(),
                context: shared_cache_context(plan, cachedb, kind),
                anchors,
            };
            let (expire, min_ttl, max_ttl) = (cachedb.expire_secs, plan.min_ttl, plan.max_ttl);
            layers::CacheDbLayer::new(redis.clone(), scope, expire, min_ttl, max_ttl)
        });
        Source {
            ecs: match plan.ecs_mode {
                EcsMode::Send => plan.ecs_custom_ip.map(layers::EcsLayer::new),
                EcsMode::Strip => Some(layers::EcsLayer::strip()),
                EcsMode::Off => None,
            },
            shared,
            // Above the fallback upstreams, so whichever answered is validated.
            validation: validation.map(|(anchors, policy)| {
                dnssecfwd::ForwardValidateLayer::new(anchors.clone(), policy.clone())
            }),
            fallback: common.fallback.clone().map(layers::FallbackLayer::new),
            local_only: Some(layers::LocalOnlyLayer::new(
                self.local_only_names.clone(),
                self.block_ttl.clone(),
            )),
            backend,
        }
    }

    fn local_addresses(
        &self,
        plan: &ChainPlan,
        answers: &crate::cache::CacheHandle,
    ) -> Result<Option<layers::LocalAddressLayer>, String> {
        if plan.local_a.is_empty() && plan.local_aaaa.is_empty() {
            return Ok(None);
        }
        let ttl = self.local_ttl.clone();
        let addresses = layers::LocalAddressTable::new(&plan.local_a, &plan.local_aaaa, ttl)?;
        Ok(Some(layers::LocalAddressLayer::new(
            Arc::new(addresses),
            answers.clone(),
        )))
    }

    fn lease_names(&self, plan: &ChainPlan) -> Option<layers::DhcpDnsLayer> {
        let pool = self.dhcp_slot.lock_recover().clone()?;
        if plan.dhcp_local_domain.is_empty() {
            return None;
        }
        let names = pool.lock_recover().names();
        Some(layers::DhcpDnsLayer::new(
            names,
            &plan.dhcp_local_domain,
            self.local_ttl.clone(),
        ))
    }

    fn designated_resolvers(&self, plan: &ChainPlan) -> Result<Option<layers::DdrLayer>, String> {
        let Some(ddr) = &plan.ddr else {
            return Ok(None);
        };
        let layer = layers::DdrLayer::new(&ddr.name, &ddr.endpoints, self.local_ttl.clone())?;
        if layer.is_some() {
            onetdns_core::info!(
                event = "ddr.enabled",
                name = %ddr.name,
                endpoints = ddr.endpoints.len(),
                "Advertising encrypted DNS upgrade (DDR)"
            );
        }
        Ok(layer)
    }

    fn dynamic_records(
        &self,
        plan: &ChainPlan,
    ) -> Result<Option<layers::DynamicRecordLayer>, String> {
        let layer = layers::DynamicRecordLayer::new(&plan.dynamic_records, &self.health_checks)?;
        if layer.is_empty() {
            return Ok(None);
        }
        onetdns_core::info!(
            event = "dynamic_records.enabled",
            count = plan.dynamic_records.len(),
            "Dynamic DNS records are enabled"
        );
        Ok(Some(layer))
    }
}

fn response_cache(plan: &ChainPlan) -> crate::cache::CacheLayer {
    let positive = plan.cache_enabled && plan.cache_size > 0;
    let shards = if positive && plan.sharded_cache {
        plan.cache_shards
    } else {
        1
    };
    crate::cache::CacheLayer::new(
        plan.cache_size.max(1),
        shards,
        plan.min_ttl,
        plan.max_ttl,
        plan.neg_min_ttl,
        plan.neg_max_ttl,
    )
    .with_positive_cache(positive)
    .with_minimal_responses(plan.minimal_responses)
    .with_renewal(
        plan.prefetch.then_some(plan.prefetch_ttl_pct),
        stale_rules(plan),
    )
}

fn stale_rules(plan: &ChainPlan) -> Option<crate::cache::StaleRules> {
    let patience = match plan.serve_expired_client_timeout_ms {
        _ if plan.serve_stale_refresh => Some(0),
        0 => None,
        timeout => Some(timeout),
    };
    (plan.serve_stale_secs > 0).then(|| crate::cache::StaleRules {
        window_secs: plan.serve_stale_secs,
        reply_ttl: plan.serve_expired_reply_ttl,
        failures_restart_window: plan.serve_expired_ttl_reset,
        patience: patience.map(Duration::from_millis),
    })
}

fn stub_zones(
    plan: &ChainPlan,
    answers: &crate::cache::CacheHandle,
) -> Result<Option<StubLayer>, String> {
    if plan.stub_zones.is_empty() {
        return Ok(None);
    }
    let zones = plan.stub_zones.iter().map(|(suffix, zone)| {
        let ups = zone.upstreams(&format!("stub zone '{suffix}'"))?;
        if ups.is_empty() {
            return Err(format!(
                "Stub zone '{suffix}' has no usable upstream DNS servers"
            ));
        }
        let mut resolver = Cached::from(Backend::One(zone.forwarder(ups).into()));
        resolver.cache =
            Some(crate::cache::CacheLayer::over(answers.apart()).with_positive_cache(false));
        Ok((suffix.clone(), resolver))
    });
    StubLayer::new(zones.collect::<Result<_, String>>()?).map(Some)
}

#[cfg(any(test, feature = "testing"))]
#[path = "../tests/unit/testing.rs"]
pub mod testing;

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
