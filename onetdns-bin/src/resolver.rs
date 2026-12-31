mod anchors;
mod dnssecfwd;
pub(crate) mod host;
pub(crate) mod layers;
pub(crate) mod recursion;
pub(crate) mod upstream;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::{BackendKind, Config, EcsMode, SplitTarget, UpstreamStrategy};
use onetdns_core::signal::{self, Signal};
use onetdns_core::{MutexExt, SnapshotCell};
use onetdns_filter::SharedFilter;

use crate::error::{BoxResult, Context};
use crate::native::config::ipset_layer_active;
use crate::threads::{track_service_thread, JobGroup};
use crate::{cache, cache::redis, native, tls_material};
pub(crate) use anchors::read_anchor_file;
use anchors::{forward_trust_anchors, spawn_ta_signaling, starting_anchors, Rfc5011};
use onetdns_edge::dhcp;
use recursion::{detect_dns53_interception, new_recursor, recursor_roots};

/// Assembly reads only this, so equal plans build equal chains.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ChainPlan {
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
    prefetch_interval_secs: u64,
    prefetch_min_hits: u32,
    prefetch_ttl_pct: u32,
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
    recursion_limit: u8,
    cname_limit: u8,
    dname_limit: u8,
    ns_recursion_limit: u8,
    recurse_deny_server: Vec<onetdns_core::IpNet>,
    recurse_allow_server: Vec<onetdns_core::IpNet>,
    recurse_opportunistic_encryption: bool,
    qname_minimisation_strict: bool,
    harden_referral_path: bool,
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
    fn redis_options(&self) -> Result<redis::RedisOptions, String> {
        let server = redis::RedisServer::new(self.host.clone(), self.port, self.bootstrap.clone())?;
        let tls = if self.tls {
            Some(redis::RedisTls {
                server_name: self.host.clone(),
                roots: tls_material::cachedb_redis_roots(self.tls_ca.as_deref())?,
            })
        } else {
            None
        };
        let auth = self.password.as_ref().map(|password| redis::RedisAuth {
            username: self.username.clone(),
            password: password.clone(),
        });
        Ok(redis::RedisOptions { server, tls, auth })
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
    #[expect(clippy::too_many_lines)]
    pub(crate) fn new(cfg: &Config) -> Self {
        let recursive = || RecursivePlan::new(cfg);
        let base = match cfg.backend {
            BackendKind::Forward => BasePlan::Forward,
            BackendKind::Recurse => BasePlan::Recurse(recursive()),
            BackendKind::Split => BasePlan::Split {
                recurse: recursive(),
                default: cfg.split_default,
                split_recurse: cfg.split_recurse.clone(),
                split_forward: cfg.split_forward.clone(),
            },
        };
        let forwarder = |servers: &[String], route: upstream::UpstreamRoute| ForwarderPlan {
            servers: servers.to_vec(),
            route,
            listeners: upstream::dns_listeners(cfg),
            query_timeout_secs: cfg.query_timeout_secs,
            upstream_strategy: cfg.upstream_strategy,
            upstream_concurrency: cfg.upstream_concurrency,
        };
        Self {
            base,
            fallback: (!cfg.fallback_upstreams.is_empty()).then(|| {
                forwarder(
                    &cfg.fallback_upstreams,
                    upstream::UpstreamRoute::forwarding(cfg),
                )
            }),
            validation: cfg.dnssec_validation_active().then(|| ValidationPlan {
                dnssec_strict: cfg.dnssec_strict,
                val_permissive_mode: cfg.val_permissive_mode,
                ignore_cd_flag: cfg.ignore_cd_flag,
                domain_insecure: cfg.domain_insecure.clone(),
                root_key_sentinel: cfg.root_key_sentinel,
                dnssec_anchor_file: cfg.dnssec_anchor_file.clone(),
                val_nsec3_max_iterations: cfg.val_nsec3_max_iterations,
                query_timeout_secs: cfg.query_timeout_secs,
                max_ttl: cfg.max_ttl,
            }),
            cachedb: cfg.cachedb_redis_host.as_ref().map(|host| CacheDbPlan {
                host: host.clone(),
                port: cfg.cachedb_redis_port,
                bootstrap: cfg.bootstrap.clone(),
                expire_secs: cfg.cachedb_redis_expire_secs,
                secret: cfg.cachedb_redis_secret.clone(),
                username: cfg.cachedb_redis_username.clone(),
                password: cfg.cachedb_redis_password.clone(),
                tls: cfg.cachedb_redis_tls,
                tls_ca: cfg.cachedb_redis_tls_ca.clone(),
                upstreams: upstream_list(
                    cfg.upstreams
                        .iter()
                        .map(ToString::to_string)
                        .chain(cfg.upstream_urls.iter().cloned()),
                    cfg.upstream_strategy,
                ),
                route: upstream::UpstreamRoute::forwarding(cfg),
                domain_needed: cfg.domain_needed,
                bogus_priv: cfg.bogus_priv,
                empty_zones: cfg.empty_zones,
            }),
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
            prefetch_interval_secs: cfg.prefetch_interval_secs,
            prefetch_min_hits: cfg.prefetch_min_hits,
            prefetch_ttl_pct: cfg.prefetch_ttl_pct,
            local_a: cfg.local_a.clone(),
            local_aaaa: cfg.local_aaaa.clone(),
            name_ratelimit_per_sec: cfg.name_ratelimit_per_sec,
            name_ratelimit_labels: cfg.name_ratelimit_labels,
            stub_zones: cfg
                .stub_zones
                .iter()
                .map(|zone| {
                    let direct = upstream::UpstreamRoute::direct(cfg);
                    (zone.suffix.clone(), forwarder(&zone.servers, direct))
                })
                .collect(),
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
                endpoints: crate::transport::dnr::ddr_endpoints_from(cfg),
            }),
            dynamic_records: cfg.dynamic_records.clone(),
        }
    }

    pub(crate) fn is_split(&self) -> bool {
        matches!(self.base, BasePlan::Split { .. })
    }

    /// Add a key here when `new` starts reading another group's.
    pub(crate) fn other_group_inputs(&self) -> Vec<&'static str> {
        let mut keys = vec![
            "zones",
            "zones_dir",
            "zones_db",
            "zones_postgres",
            "zones_mysql",
            "zones_lmdb",
            "zones_etcd",
            "secondary",
            "catalog",
        ];
        if !matches!(self.base, BasePlan::Forward) || self.validation.is_some() {
            keys.push("query_timeout_secs");
        }
        if self.fallback.is_some() || !self.stub_zones.is_empty() {
            keys.extend([
                "listen",
                "listen_dot",
                "listen_doh",
                "listen_doq",
                "listen_doh3",
                "listen_dnscrypt",
                "query_timeout_secs",
                "upstream_strategy",
                "upstream_concurrency",
            ]);
        }
        if self.fallback.is_some() {
            keys.extend([
                "upstream_proxy",
                "upstream_proxy_username",
                "upstream_proxy_password",
            ]);
        }
        if self.cachedb.is_some() {
            keys.extend([
                "upstreams",
                "upstream_urls",
                "domain_needed",
                "bogus_priv",
                "empty_zones",
            ]);
        }
        if self.ddr.is_some() {
            keys.extend([
                "listen_doh",
                "listen_doh3",
                "listen_dot",
                "listen_doq",
                "doh_path",
                "ohttp_gateway",
            ]);
        }
        keys.sort_unstable();
        keys.dedup();
        keys
    }
}

pub(crate) enum ChainBase {
    Planned(Option<Arc<SnapshotCell<Vec<onetdns_dnssec::Ds>>>>),
    Route {
        upstreams: String,
        /// The recursive resolver's, so RFC 5011 updates reach the routes too.
        anchors: Option<Arc<SnapshotCell<Vec<onetdns_dnssec::Ds>>>>,
    },
}

impl ChainBase {
    fn recursor_anchors(&self) -> Option<&Arc<SnapshotCell<Vec<onetdns_dnssec::Ds>>>> {
        match self {
            ChainBase::Planned(anchors) | ChainBase::Route { anchors, .. } => anchors.as_ref(),
        }
    }

    /// Recursion validates on its way down the delegations.
    fn forwards(&self, plan: &ChainPlan) -> bool {
        match self {
            ChainBase::Planned(_) => !matches!(plan.base, BasePlan::Recurse(_)),
            ChainBase::Route { .. } => true,
        }
    }
}

/// Destructured field by field, so a new field does not compile until decided here.
fn shared_cache_context(plan: &ChainPlan, cachedb: &CacheDbPlan, base: &ChainBase) -> String {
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
        prefetch_interval_secs: _,
        prefetch_min_hits: _,
        prefetch_ttl_pct: _,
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
        (ChainBase::Route { upstreams, .. }, _) => {
            format!("route{{upstreams={upstreams:?};{route}}}")
        }
        (ChainBase::Planned(_), BasePlan::Forward) => forward(),
        (ChainBase::Planned(_), BasePlan::Recurse(recurse)) => {
            format!("recurse{{{}}}", recursion_context(recurse))
        }
        (
            ChainBase::Planned(_),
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
        recursion_limit,
        cname_limit,
        dname_limit,
        recurse_deny_server,
        recurse_allow_server,
        qname_minimisation_strict,
        harden_referral_path,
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
        ns_recursion_limit: _,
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
        "roots={:?};insecure={:?};recursion_limit={recursion_limit};cname_limit={cname_limit};\
         dname_limit={dname_limit};deny={:?};allow={:?};qname_min_strict={qname_minimisation_strict};\
         harden_referral={harden_referral_path};sentinel={root_key_sentinel};\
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
            recursion_limit: cfg.recursion_limit,
            cname_limit: cfg.cname_limit,
            dname_limit: cfg.dname_limit,
            ns_recursion_limit: cfg.ns_recursion_limit,
            recurse_deny_server: cfg.recurse_deny_server.clone(),
            recurse_allow_server: cfg.recurse_allow_server.clone(),
            recurse_opportunistic_encryption: cfg.recurse_opportunistic_encryption,
            qname_minimisation_strict: cfg.qname_minimisation_strict,
            harden_referral_path: cfg.harden_referral_path,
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
                    crate::anyhow!(format!(
                        "Invalid DNS name in the DNSSEC validation exceptions: {name}"
                    ))
                })
            })
            .collect::<BoxResult<_>>()?;
        let (deny, allow) = self.server_acl();
        let recursor = new_recursor(self.roots(), self.timeout())
            .with_recursion_limit(self.recursion_limit)
            .with_cname_limit(self.cname_limit)
            .with_dname_limit(self.dname_limit)
            .with_server_acl(deny, allow)
            .with_ip_family(self.do_ip4, self.do_ip6, self.prefer())
            .with_qname_min_strict(self.qname_minimisation_strict)
            .with_opportunistic_encryption(
                self.recurse_opportunistic_encryption
                    .then(onetdns_forward::OpportunisticEncryption::default),
            )
            .with_harden_referral_path(self.harden_referral_path)
            .with_domain_insecure(insecure)
            .with_root_key_sentinel(self.root_key_sentinel)
            .with_nsec3_max_iterations(self.val_nsec3_max_iterations)
            .with_ns_cache_max(self.ns_cache_size)
            .with_recursive_cache_ttl_max(self.max_ttl())
            .with_ns_lookup_depth(self.ns_recursion_limit as usize)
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

pub(crate) struct PreparedBase {
    resolver: Arc<dyn native::Resolver>,
    recursion: Option<Arc<native::Recursion>>,
    jobs: PendingJobs,
    anchors: Option<Arc<SnapshotCell<Vec<onetdns_dnssec::Ds>>>>,
}

pub(crate) struct RecursiveBase {
    pub(crate) block_ttl: Arc<std::sync::atomic::AtomicU32>,
    pub(crate) filter: Arc<SharedFilter>,
    pub(crate) local_ttl: Arc<std::sync::atomic::AtomicU32>,
    /// Not a clone of `ServiceCleanup`, whose drop stops every thread.
    pub(crate) thread_tracker: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
    pub(crate) shutdown: Arc<Signal>,
}

impl RecursiveBase {
    /// The running resolver's tasks go on until the result is installed.
    fn build(&self, plan: &RecursivePlan) -> BoxResult<PreparedBase> {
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
        let recursion = Arc::new(native::Recursion {
            recursor,
            ns_rpz: Some(filter.clone()),
            block_ttl: block_ttl.clone(),
            local_ttl: local_ttl.clone(),
        });
        let mut base: Arc<dyn native::Resolver> =
            Arc::new(native::NativeBackend::Recurse(recursion.clone()));
        if plan.harden_below_nxdomain {
            base = Arc::new(layers::BelowNxdomainLayer::new(
                base,
                plan.cache_size,
                plan.neg_min_ttl,
                plan.neg_max_ttl,
            ));
        }
        if plan.aggressive_nsec {
            base = Arc::new(layers::AggressiveNsecLayer::new(
                base,
                plan.cache_size,
                plan.neg_min_ttl,
                plan.neg_max_ttl,
            ));
        }
        Ok(PreparedBase {
            resolver: base,
            recursion: Some(recursion),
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

pub(crate) struct ResolverBase {
    pub(crate) forward_slot: native::ForwardSlot,
    pub(crate) recurse: RecursiveBase,
}

impl ResolverBase {
    fn forward(&self) -> Arc<dyn native::Resolver> {
        Arc::new(self.forward_slot.clone())
    }

    fn build(&self, plan: &ChainPlan) -> BoxResult<PreparedBase> {
        Ok(match &plan.base {
            BasePlan::Recurse(recurse) => self.recurse.build(recurse)?,
            BasePlan::Forward => PreparedBase {
                resolver: self.forward(),
                recursion: None,
                jobs: PendingJobs(None),
                anchors: None,
            },
            BasePlan::Split {
                recurse,
                default,
                split_recurse,
                split_forward,
            } => {
                let default = match default {
                    SplitTarget::Forward => layers::Route::Forward,
                    SplitTarget::Recurse => layers::Route::Recurse,
                };
                let recurse = self.recurse.build(recurse)?;
                PreparedBase {
                    resolver: Arc::new(
                        layers::SplitResolver::new(
                            self.forward(),
                            recurse.resolver,
                            default,
                            split_recurse,
                            split_forward,
                        )
                        .map_err(|error| crate::anyhow!(error))?,
                    ),
                    recursion: recurse.recursion,
                    jobs: recurse.jobs,
                    anchors: recurse.anchors,
                }
            }
        })
    }
}

/// Preparing changes no state, and installing cannot fail.
pub(crate) struct DefaultChain {
    pub(crate) base: ResolverBase,
    pub(crate) layers: ChainLayers,
    pub(crate) cache_slot: Arc<cache::CacheSlot>,
    pub(crate) recursor_jobs: Arc<JobGroup>,
}

pub(crate) struct PreparedChain {
    resolver: Arc<dyn native::Resolver>,
    cache: cache::CacheHandle,
    recursion: Option<Arc<native::Recursion>>,
    anchors: Option<Arc<SnapshotCell<Vec<onetdns_dnssec::Ds>>>>,
    shared_cache: Option<Arc<redis::RedisClient>>,
    jobs: PendingJobs,
}

pub(crate) struct InstalledChain {
    pub(crate) resolver: Arc<dyn native::Resolver>,
    pub(crate) cache: cache::CacheHandle,
    pub(crate) recursion: Option<Arc<native::Recursion>>,
    pub(crate) anchors: Option<Arc<SnapshotCell<Vec<onetdns_dnssec::Ds>>>>,
    /// A client per route would multiply the cap on shared cache connections.
    pub(crate) shared_cache: Option<Arc<redis::RedisClient>>,
}

impl DefaultChain {
    pub(crate) fn prepare(&self, plan: &ChainPlan) -> Result<PreparedChain, String> {
        let PreparedBase {
            resolver,
            recursion,
            jobs,
            anchors,
        } = self.base.build(plan).map_err(|error| error.to_string())?;
        let shared_cache = match &plan.cachedb {
            Some(cachedb) => Some(Arc::new(redis::RedisClient::new(cachedb.redis_options()?))),
            None => None,
        };
        let (resolver, cache) = self.layers.wrap_common_layers(
            plan,
            resolver,
            true,
            plan.is_split(),
            ChainBase::Planned(anchors.clone()),
            shared_cache.as_ref(),
        )?;
        Ok(PreparedChain {
            resolver,
            cache,
            recursion,
            anchors,
            shared_cache,
            jobs,
        })
    }

    pub(crate) fn install(&self, prepared: PreparedChain) -> InstalledChain {
        let PreparedChain {
            resolver,
            cache,
            recursion,
            anchors,
            shared_cache,
            jobs,
        } = prepared;
        self.cache_slot.set(cache.clone());
        jobs.adopt(&self.recursor_jobs);
        InstalledChain {
            resolver,
            cache,
            recursion,
            anchors,
            shared_cache,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ChainLayers {
    pub(crate) block_ttl: Arc<std::sync::atomic::AtomicU32>,
    pub(crate) dhcp_slot: Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
    pub(crate) health_checks: Arc<layers::HealthChecks>,
    pub(crate) local_ttl: Arc<std::sync::atomic::AtomicU32>,
    pub(crate) local_only_names: Arc<layers::LocalOnlyNames>,
    pub(crate) recorder: Option<onetdns_control::Recorder>,
    pub(crate) shutdown: Arc<Signal>,
    pub(crate) zone_store: Arc<SnapshotCell<onetdns_authority::ZoneStore>>,
}

impl ChainLayers {
    pub(crate) fn wrap_common_layers(
        &self,
        plan: &ChainPlan,
        base: Arc<dyn native::Resolver>,
        report: bool,
        split_local_addresses: bool,
        kind: ChainBase,
        shared_cache: Option<&Arc<redis::RedisClient>>,
    ) -> Result<(Arc<dyn native::Resolver>, cache::CacheHandle), String> {
        // layer-order:begin
        let chain = self.wrap_below_cache(plan, base, report, &kind, shared_cache)?;
        let (chain, response_cache) = self.wrap_cache(plan, chain);
        let chain =
            self.wrap_above_cache(plan, chain, report, split_local_addresses, &response_cache)?;
        // layer-order:end
        Ok((chain, response_cache))
    }

    fn wrap_below_cache(
        &self,
        plan: &ChainPlan,
        mut base: Arc<dyn native::Resolver>,
        report: bool,
        kind: &ChainBase,
        shared_cache: Option<&Arc<redis::RedisClient>>,
    ) -> Result<Arc<dyn native::Resolver>, String> {
        let mut anchors: Vec<_> = match kind {
            ChainBase::Planned(recursor) => recursor.iter().cloned().collect(),
            ChainBase::Route { .. } => Vec::new(),
        };
        base = Arc::new(layers::LocalOnlyLayer::new(
            base,
            self.local_only_names.clone(),
            self.block_ttl.clone(),
        ));

        if let Some(fallback) = &plan.fallback {
            let upstreams = fallback.upstreams("fallback_upstreams")?;
            if upstreams.is_empty() {
                return Err("None of the fallback upstream DNS servers could be resolved".into());
            }
            let fallback: Arc<dyn native::Resolver> = Arc::new(native::NativeBackend::forward(
                fallback.forwarder(upstreams),
            ));
            base = Arc::new(layers::FallbackLayer::new(base, fallback));
        }

        // Above the fallback upstreams, so whichever answered is validated.
        if let Some(validation) = plan.validation.as_ref().filter(|_| kind.forwards(plan)) {
            let (validation_anchors, policy) = forward_validation(validation, kind)?;
            if !anchors
                .iter()
                .any(|known| Arc::ptr_eq(known, &validation_anchors))
            {
                anchors.push(validation_anchors.clone());
            }
            base = Arc::new(dnssecfwd::ForwardValidateLayer::new(
                base,
                validation_anchors,
                policy,
            ));
        }

        if let Some(cachedb) = &plan.cachedb {
            let redis = shared_cache
                .cloned()
                .ok_or("The shared cache client was not prepared for this chain")?;
            if report {
                let addr = redis.server();
                onetdns_core::info!(event = "cache.redis_enabled", %addr, "Using external Redis response cache");
            }
            base = Arc::new(layers::CacheDbLayer::new(
                base,
                redis,
                layers::CacheDbScope {
                    secret: cachedb.secret.clone(),
                    context: shared_cache_context(plan, cachedb, kind),
                    anchors,
                },
                cachedb.expire_secs,
                plan.min_ttl,
                plan.max_ttl,
            ));
        }

        match plan.ecs_mode {
            EcsMode::Send => {
                if let Some(ip) = plan.ecs_custom_ip {
                    base = Arc::new(layers::EcsLayer::new(base, ip));
                }
            }
            EcsMode::Strip => base = Arc::new(layers::EcsLayer::strip(base)),
            EcsMode::Off => {}
        }
        Ok(base)
    }

    fn wrap_cache(
        &self,
        plan: &ChainPlan,
        mut chain: Arc<dyn native::Resolver>,
    ) -> (Arc<dyn native::Resolver>, cache::CacheHandle) {
        let response_cache;
        {
            let positive_cache_enabled = plan.cache_enabled && plan.cache_size > 0;
            let shards = if positive_cache_enabled && plan.sharded_cache {
                plan.cache_shards
            } else {
                1
            };
            let cl = cache::CacheLayer::new(
                chain,
                plan.cache_size.max(1),
                shards,
                plan.min_ttl,
                plan.max_ttl,
                plan.neg_min_ttl,
                plan.neg_max_ttl,
            )
            .with_positive_cache(positive_cache_enabled)
            .with_recorder(self.recorder.clone());
            response_cache = cl.handle();
            chain = Arc::new(cl);
        }

        if plan.serve_stale_secs > 0 {
            chain = Arc::new(
                layers::ServeStaleLayer::new(
                    chain,
                    response_cache.clone(),
                    Duration::from_secs(plan.serve_stale_secs),
                    plan.cache_size,
                    plan.min_ttl,
                    plan.max_ttl,
                    plan.serve_expired_reply_ttl,
                    plan.serve_expired_ttl_reset,
                    (plan.serve_expired_client_timeout_ms > 0)
                        .then(|| Duration::from_millis(plan.serve_expired_client_timeout_ms)),
                    plan.serve_stale_refresh,
                )
                .with_shutdown(self.shutdown.clone()),
            );
        }

        if plan.prefetch {
            chain = Arc::new(layers::PrefetchLayer::with_policy(
                chain,
                response_cache.clone(),
                Duration::from_secs(plan.prefetch_interval_secs),
                plan.cache_size,
                plan.prefetch_min_hits,
                plan.prefetch_ttl_pct,
                self.shutdown.clone(),
            ));
        }
        (chain, response_cache)
    }

    fn wrap_above_cache(
        &self,
        plan: &ChainPlan,
        mut chain: Arc<dyn native::Resolver>,
        report: bool,
        split_local_addresses: bool,
        response_cache: &cache::CacheHandle,
    ) -> Result<Arc<dyn native::Resolver>, String> {
        if split_local_addresses && (!plan.local_a.is_empty() || !plan.local_aaaa.is_empty()) {
            let addresses = layers::LocalAddressTable::new(
                &plan.local_a,
                &plan.local_aaaa,
                self.local_ttl.clone(),
            )?;
            chain = Arc::new(layers::LocalAddressLayer::new(
                chain,
                Arc::new(addresses),
                Some(response_cache.clone()),
            ));
        }

        if plan.name_ratelimit_per_sec > 0 {
            chain = Arc::new(layers::NameRateLimitLayer::new(
                chain,
                plan.name_ratelimit_per_sec,
                plan.name_ratelimit_labels,
            ));
        }

        if !plan.stub_zones.is_empty() {
            chain = Arc::new(layers::StubLayer::new(chain, stub_resolvers(plan)?)?);
        }

        if let Some(pool) = self.dhcp_slot.lock_recover().as_ref() {
            if !plan.dhcp_local_domain.is_empty() {
                chain = Arc::new(layers::DhcpDnsLayer::new(
                    chain,
                    pool.lock_recover().names(),
                    &plan.dhcp_local_domain,
                    self.local_ttl.clone(),
                ));
            }
        }

        if let Some(ipset) = &plan.ipset {
            chain = Arc::new(layers::IpsetLayer::new(
                chain,
                ipset.name_v4.clone(),
                ipset.name_v6.clone(),
                &ipset.domains,
            )?);
        }

        if plan.authority {
            chain = Arc::new(layers::AuthorityLayer::new(chain, self.zone_store.clone()));
        }

        if plan.acme_challenge {
            chain = Arc::new(layers::AcmeChallengeLayer::new(chain));
        }

        if let Some(ddr) = &plan.ddr {
            if let Some(layer) = layers::DdrLayer::new(
                chain.clone(),
                &ddr.name,
                &ddr.endpoints,
                self.local_ttl.clone(),
            )? {
                if report {
                    onetdns_core::info!(
                        event = "ddr.enabled",
                        name = %ddr.name,
                        endpoints = ddr.endpoints.len(),
                        "Advertising encrypted DNS upgrade (DDR)"
                    );
                }
                chain = Arc::new(layer);
            }
        }

        if !plan.dynamic_records.is_empty() {
            let dl = layers::DynamicRecordLayer::new(
                chain.clone(),
                &plan.dynamic_records,
                &self.health_checks,
            )?;
            if !dl.is_empty() {
                if report {
                    onetdns_core::info!(
                        event = "dynamic_records.enabled",
                        count = plan.dynamic_records.len(),
                        "Dynamic DNS records are enabled"
                    );
                }
                chain = Arc::new(dl);
            }
        }
        Ok(chain)
    }
}

/// Shares recursion's anchors, so RFC 5011 updates apply at once.
fn forward_validation(
    validation: &ValidationPlan,
    kind: &ChainBase,
) -> Result<
    (
        Arc<SnapshotCell<Vec<onetdns_dnssec::Ds>>>,
        dnssecfwd::ForwardValidationPolicy,
    ),
    String,
> {
    let insecure_domains = validation
        .domain_insecure
        .iter()
        .map(|name| {
            onetdns_proto::Name::from_str(name).map_err(|_| {
                format!("Invalid DNS name in the DNSSEC validation exceptions: {name}")
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let anchors = match kind.recursor_anchors() {
        Some(recursor) => recursor.clone(),
        None => Arc::new(SnapshotCell::new(Arc::new(
            forward_trust_anchors(validation.dnssec_anchor_file.as_deref())
                .map_err(|error| error.to_string())?,
        ))),
    };
    Ok((
        anchors,
        dnssecfwd::ForwardValidationPolicy {
            strict: validation.dnssec_strict,
            permissive: validation.val_permissive_mode,
            ignore_cd: validation.ignore_cd_flag,
            insecure_domains,
            root_key_sentinel: validation.root_key_sentinel,
            nsec3_max_iterations: validation.val_nsec3_max_iterations,
            time_limit: Duration::from_secs(validation.query_timeout_secs),
            max_ttl: validation.max_ttl,
        },
    ))
}

fn stub_resolvers(plan: &ChainPlan) -> Result<Vec<(String, Arc<dyn native::Resolver>)>, String> {
    plan.stub_zones
        .iter()
        .map(|(suffix, zone)| {
            let ups = zone.upstreams(&format!("stub zone '{suffix}'"))?;
            if ups.is_empty() {
                return Err(format!(
                    "Stub zone '{suffix}' has no usable upstream DNS servers"
                ));
            }
            let guarded: Arc<dyn native::Resolver> = Arc::new(cache::CacheLayer::failure_guard(
                Arc::new(native::NativeBackend::forward(zone.forwarder(ups))),
                plan.cache_size,
            ));
            Ok((suffix.clone(), guarded))
        })
        .collect()
}

#[cfg(test)]
#[path = "../tests/unit/resolver.rs"]
mod tests;
