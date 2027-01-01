use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use onetdns_core::{HttpsOrigin, IpNet, SecretString};

use crate::choices::{
    AclUnlisted, BackendKind, BlockResponseKind, CookieMode, EcsMode, KeyExchange, SplitTarget,
    UpdateChannel, UpstreamStrategy,
};
use crate::entries::{
    ClientConfig, DynamicRecord, LocalZone, NotifyTarget, OhttpRelay, PolicyRule, Rewrite,
    ScheduleWindow, SecondaryZone, StubZone, TsigKeyConfig, UpdatePolicyRule, UserConfig,
    ViewConfig, WasmPluginConfig, ZoneConfig, WASM_FAIL_MODE_VALUES,
};
use crate::error::ConfigError;
use crate::toml::Value;
use crate::url::{
    parse_upstream_proxy, redact_url_credentials, valid_upstream_spec, DEFAULT_UPSTREAM_URLS,
    UPSTREAM_FORMS,
};
use crate::value::{choose, Kind, Problem, Setting, Shown};
use crate::Mode;

pub struct Key {
    pub name: &'static str,
    pub group: &'static str,
    pub meta: &'static str,
    pub(crate) values: &'static [&'static str],
    pub(crate) kind: Kind,
    pub(crate) secret: bool,
    pub(crate) holds_secrets: bool,
    pub(crate) read: fn(&Value, &mut Config) -> Result<(), Problem>,
    pub(crate) show: fn(&Config, &mut Shown),
}

impl Key {
    pub(crate) const fn new<T: Setting>(
        name: &'static str,
        group: &'static str,
        read: fn(&Value, &mut Config) -> Result<(), Problem>,
        show: fn(&Config, &mut Shown),
    ) -> Self {
        Key {
            name,
            group,
            meta: "",
            values: &[],
            kind: T::KIND,
            secret: T::SECRET,
            holds_secrets: T::HOLDS_SECRETS,
            read,
            show,
        }
    }

    pub fn kind(&self) -> Kind {
        if self.values.is_empty() {
            self.kind
        } else {
            Kind::Enum(self.values)
        }
    }

    pub fn secret(&self) -> bool {
        self.secret
    }

    pub fn sensitive(&self) -> bool {
        self.secret || self.holds_secrets
    }

    pub(crate) fn read(&self, value: &Value, config: &mut Config) -> Result<(), ConfigError> {
        if !self.values.is_empty() {
            choose(value, self.values).map_err(|problem| self.invalid(problem))?;
        }
        (self.read)(value, config).map_err(|problem| self.invalid(problem))
    }

    fn invalid(&self, problem: Problem) -> ConfigError {
        ConfigError::Invalid(format!("{}{}", self.name, problem.0))
    }
}

/// A row is `field: Type = default`, then `meta`, `values`, `read` or `show` as needed.
macro_rules! keys {
    ($(
        $group:ident {
            $(
                $(#[$doc:meta])*
                $field:ident: $ty:ty = $default:expr $(, $option:ident: $value:expr)*;
            )*
        }
    )*) => {
        #[derive(Debug, Clone)]
        pub struct Config {
            $($(
                $(#[$doc])*
                pub $field: $ty,
            )*)*
        }

        impl Default for Config {
            fn default() -> Self {
                Self {
                    $($($field: $default,)*)*
                }
            }
        }

        pub static KEYS: &[Key] = &[
            $($(
                Key {
                    $($option: $value,)*
                    ..Key::new::<$ty>(
                        stringify!($field),
                        stringify!($group),
                        |value, config| {
                            config.$field = <$ty as $crate::value::Setting>::read(value)?;
                            Ok(())
                        },
                        |config, out| {
                            $crate::value::Setting::show(&config.$field, stringify!($field), out)
                        },
                    )
                },
            )*)*
        ];
    };
}

keys! {
    general {
        mode: Mode = Mode::Personal;
        backend: BackendKind = BackendKind::Forward;
        workers: usize = 0, meta: "threads";
    }
    listen {
        do_udp: bool = true;
        do_tcp: bool = true;
        listen: Vec<SocketAddr> = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 53))];
        listen_dot: Vec<SocketAddr> = vec![];
        listen_doh: Vec<SocketAddr> = vec![];
        listen_doq: Vec<SocketAddr> = vec![];
        listen_doh3: Vec<SocketAddr> = vec![];
        listen_dnscrypt: Vec<SocketAddr> = vec![];
        dnscrypt_provider_name: String = "2.dnscrypt-cert.onetdns".to_string();
        dnscrypt_relay: bool = false;
        dnscrypt_relay_ports: Vec<u16> = vec![443], meta: "443";
        dnscrypt_relay_allow_targets: Vec<IpNet> = vec![], meta: "192.168.1.0/24";
        doh_path: String = "/dns-query".to_string();
        odoh_target: bool = false;
        odoh_proxy_targets: Vec<String> = vec![];
        ohttp_gateway: bool = false;
        ohttp_relays: Vec<OhttpRelay> = vec![];
        proxy_protocol_ports: Vec<u16> = vec![];
        proxy_protocol_trusted: Vec<IpNet> = vec![], meta: "127.0.0.1/32";
    }
    upstream {
        upstreams: Vec<IpAddr> = vec![];
        upstream_urls: Vec<String> = Vec::from(DEFAULT_UPSTREAM_URLS.map(String::from)),
            read: read_upstream_urls;
        bootstrap: Vec<IpAddr> = vec![];
        root_hints: Vec<IpAddr> = vec![];
        fallback_upstreams: Vec<String> = vec![], meta: "IP or URL", read: read_fallback_upstreams;
        upstream_strategy: UpstreamStrategy = UpstreamStrategy::QueryStatistics;
        upstream_concurrency: usize = 0;
        upstream_tls_key_exchange: KeyExchange = KeyExchange::PreferHybrid;
        query_source: Option<Ipv4Addr> = None;
        query_source_v6: Option<Ipv6Addr> = None;
        upstream_proxy: Option<SocketAddr> = None,
            meta: "socks5://127.0.0.1:9050",
            read: read_upstream_proxy,
            show: show_upstream_proxy;
        upstream_proxy_username: Option<String> = None;
        upstream_proxy_password: Option<SecretString> = None;
    }
    cache {
        cache_size: usize = 4096, meta: "entries";
        min_ttl: u32 = 0, meta: "seconds";
        max_ttl: u32 = 86_400, meta: "seconds";
        neg_min_ttl: u32 = 0, meta: "seconds";
        neg_max_ttl: u32 = 86_400, meta: "seconds";
        cache_enabled: bool = true;
        sharded_cache: bool = false;
        cache_shards: usize = 16;
        serve_stale_secs: u64 = 0, meta: "seconds";
        serve_expired_reply_ttl: u32 = 30, meta: "seconds";
        serve_expired_ttl_reset: bool = false;
        serve_expired_client_timeout_ms: u64 = 0, meta: "ms";
        serve_stale_refresh: bool = false;
        prefetch: bool = false;
        prefetch_ttl_pct: u32 = 90, meta: "%";
        rrset_roundrobin: bool = false;
    }
    query {
        query_timeout_secs: u64 = 5, meta: "seconds";
        max_inflight: usize = 0;
        edns_buffer_size: u16 = onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD, meta: "bytes";
        edns_padding_block: u16 = 0, meta: "bytes";
        edns_tcp_keepalive_secs: u64 = 0, meta: "seconds";
        deny_any: bool = true;
        minimal_responses: bool = false;
        ecs_mode: EcsMode = EcsMode::Off;
        ecs_custom_ip: Option<IpAddr> = None;
        dns64_prefix: Option<String> = None;
        dns64_synthall: bool = false;
    }
    recursion {
        do_ip4: bool = true;
        do_ip6: bool = true;
        prefer_ip4: bool = false;
        prefer_ip6: bool = false;
        qname_minimisation_strict: bool = false;
        use_caps_for_id: bool = true;
        lowercase_outgoing: bool = false;
        harden_large_queries: bool = false;
        harden_below_nxdomain: bool = false,
            meta: "Requires DNSSEC validation and recursive resolution";
        recurse_deny_server: Vec<IpNet> = vec![];
        recurse_allow_server: Vec<IpNet> = vec![];
        recurse_opportunistic_encryption: bool = false;
        recurse_deny_answers: Vec<IpNet> = vec![];
        recurse_allow_answers: Vec<IpNet> = vec![];
        ns_cache_size: usize = 0, meta: "entries";
        split_default: SplitTarget = SplitTarget::Forward;
        split_recurse: Vec<String> = vec![];
        split_forward: Vec<String> = vec![];
        local_a: Vec<(String, Ipv4Addr)> = vec![];
        local_aaaa: Vec<(String, Ipv6Addr)> = vec![];
        stub_zones: Vec<StubZone> = vec![];
        views: Vec<ViewConfig> = vec![];
    }
    filtering {
        blocklists: Vec<PathBuf> = vec![];
        allowlists: Vec<PathBuf> = vec![];
        blocklist_urls: Vec<String> = vec![];
        blocklist_titles: Vec<String> = vec![];
        disabled_blocklist_urls: Vec<String> = vec![];
        block_rules: Vec<String> = vec![];
        allow_rules: Vec<String> = vec![];
        list_refresh_secs: u64 = 0, meta: "seconds";
        blocked_services: Vec<String> = vec![];
        refused_domains: Vec<String> = vec![];
        safe_search: bool = false;
        safe_browsing: bool = false;
        parental_control: bool = false;
        rpz_files: Vec<PathBuf> = vec![];
        rpz_urls: Vec<String> = vec![];
        block_response: BlockResponseKind = BlockResponseKind::Nxdomain;
        block_ipv4: Option<Ipv4Addr> = None;
        block_ipv6: Option<Ipv6Addr> = None;
        blocked_response_ttl: u32 = 10, meta: "seconds";
        block_aaaa: bool = false;
        bogus_nxdomain: Vec<IpNet> = vec![];
        domain_needed: bool = false;
        bogus_priv: bool = false;
        empty_zones: bool = false;
        local_ttl: u32 = 300, meta: "seconds";
        track_rule_hits: bool = false;
        rewrites: Vec<Rewrite> = vec![];
        dynamic_records: Vec<DynamicRecord> = vec![];
        local_zones: Vec<LocalZone> = vec![];
        service_schedule: Vec<ScheduleWindow> = vec![];
    }
    security {
        acl_allow: Vec<IpNet> = Mode::Personal.preset_acl_allow();
        acl_deny: Vec<IpNet> = vec![];
        acl_drop: Vec<IpNet> = vec![];
        acl_unlisted: AclUnlisted = AclUnlisted::Deny;
        acl_allow_ids: Vec<String> = vec![];
        acl_deny_ids: Vec<String> = vec![];
        edns_mac_trusted: Vec<IpNet> = vec![], meta: "192.168.1.1/32";
        rate_limit_per_sec: u32 = 0, meta: "qps";
        rate_limit_burst: u32 = 0;
        run_as_user: Option<String> = None;
        run_as_group: Option<String> = None;
        rate_limit_allow: Vec<IpNet> = vec![];
        subnet_rrl_per_sec: u32 = 0, meta: "qps";
        subnet_rrl_burst: u32 = 0;
        name_ratelimit_per_sec: u32 = 0, meta: "qps";
        name_ratelimit_labels: usize = 2;
        cookies: CookieMode = CookieMode::Lenient;
        rebind_protection: bool = false;
        rebind_allow: Vec<String> = vec![];
        hide_identity: bool = false;
        hide_version: bool = false;
        nsid: Option<String> = None;
        identity: Option<String> = None;
        version: Option<String> = None;
    }
    dnssec {
        dnssec: bool = false;
        dnssec_strict: bool = true;
        val_permissive_mode: bool = false;
        dnssec_accept_expired: bool = false;
        ignore_cd_flag: bool = true;
        dnssec_rfc5011: bool = false;
        dnssec_anchor_file: Option<PathBuf> = None;
        dnssec_roll_interval_secs: u64 = 0, meta: "seconds";
        root_key_sentinel: bool = true;
        trust_anchor_signaling: bool = true;
        aggressive_nsec: bool = false,
            meta: "Requires DNSSEC validation and recursive resolution";
        val_nsec3_max_iterations: u16 = onetdns_dnssec::MAX_NSEC3_ITERATIONS;
        domain_insecure: Vec<String> = vec![];
    }
    tls {
        tls_cert: Option<PathBuf> = None;
        tls_key: Option<PathBuf> = None;
        tls_self_signed_host: Option<String> = None;
        tls_client_ca: Option<PathBuf> = None;
        tls_key_exchange: KeyExchange = KeyExchange::PreferHybrid;
        tls_revocation: String = "off".to_string(), values: &["off", "crl", "ocsp", "both"];
        tls_revocation_softfail: bool = true;
    }
    other {
        ddr_name: String = String::new();
    }
    acme {
        acme_directory_url: Option<String> = None;
        acme_contact_email: Option<String> = None;
        acme_domains: Vec<String> = vec![];
        acme_challenge: String = "http01".to_string(), values: &["http01", "dns01"];
        acme_account_key_file: Option<String> = None;
        acme_cert_file: Option<String> = None;
        acme_key_file: Option<String> = None;
    }
    authority {
        zones: Vec<ZoneConfig> = vec![];
        zones_dir: Option<PathBuf> = None;
        zones_db: Option<PathBuf> = None;
        zones_db_table: String = "zones".to_string();
        zones_postgres: Option<SecretString> = None, show: show_zones_postgres;
        zones_mysql: Option<SecretString> = None, show: show_zones_mysql;
        zones_lmdb: Option<PathBuf> = None;
        zones_sql_table: String = "zones".to_string();
        zones_etcd: Option<String> = None;
        zones_etcd_prefix: String = "/onetdns/zones/".to_string();
        zones_etcd_ca: Option<PathBuf> = None;
        zones_etcd_user: Option<String> = None;
        zones_etcd_password: Option<SecretString> = None, show: show_zones_etcd_password;
        secondary: Vec<SecondaryZone> = vec![];
        catalog: Vec<SecondaryZone> = vec![];
        catalog_serve: Option<String> = None;
        xfr_allow: Vec<IpNet> = vec![];
        xfr_tsig_required: bool = false;
        notify: Vec<NotifyTarget> = vec![];
        tsig_keys: Vec<TsigKeyConfig> = vec![];
        zonemd_check: bool = false;
        zonemd_reject_absence: bool = false;
        update_allow: Vec<IpNet> = vec![];
        update_policy: Vec<UpdatePolicyRule> = vec![];
        update_tsig_required: bool = false;
    }
    dhcp {
        dhcp_enable: bool = false;
        dhcp_server_ip: Option<String> = None;
        dhcp_range_start: Option<String> = None;
        dhcp_range_end: Option<String> = None;
        dhcp_subnet_mask: Option<String> = None;
        dhcp_router: Option<String> = None;
        dhcp_dns: Vec<String> = vec![];
        dhcp_lease_secs: u64 = 86_400, meta: "seconds";
        dhcp_local_domain: String = "lan".to_string();
        dhcp_tftp_server: Option<String> = None;
        dhcp_boot_file: Option<String> = None;
        dhcp_lease_file: Option<String> = None;
        dhcp_static_file: Option<String> = None;
        dhcp6_enable: bool = false;
        dhcp6_range_start: Option<String> = None;
        dhcp6_range_end: Option<String> = None;
        dhcp6_dns: Vec<String> = vec![];
        dhcp6_interface_index: u32 = 0;
        dhcp6_lease_file: Option<String> = None;
        mac_vendor_db: Option<String> = None;
        tftp_enable: bool = false;
        tftp_root: Option<String> = None;
        tftp_listen: SocketAddr = SocketAddr::from((Ipv4Addr::LOCALHOST, 69)), meta: "127.0.0.1:69";
        tftp_read_allow: Vec<IpNet> = vec![];
        tftp_writable: bool = false;
        tftp_write_allow: Vec<IpNet> = vec![];
        tftp_allow_overwrite: bool = false;
        ra_enable: bool = false;
        ra_prefix: Option<String> = None;
        ra_managed: bool = false;
        ra_other: bool = false;
        ra_router_lifetime: u16 = 1800, meta: "seconds";
        ra_interval: u64 = 600, meta: "seconds";
        ra_mtu: u32 = 0;
        ra_interface_index: u32 = 0;
        ra_dns: Vec<String> = vec![];
    }
    network {
        ipset_name_v4: Option<String> = None;
        ipset_name_v6: Option<String> = None;
        ipset_domains: Vec<String> = vec![];
        cachedb_redis_host: Option<String> = None;
        cachedb_redis_port: u16 = 6379;
        cachedb_redis_expire_secs: u64 = 0, meta: "seconds";
        cachedb_redis_secret: SecretString = SecretString::default();
        cachedb_redis_username: Option<String> = None;
        cachedb_redis_password: Option<SecretString> = None;
        cachedb_redis_tls: bool = false;
        cachedb_redis_tls_ca: Option<PathBuf> = None;
    }
    cluster {
        cluster_peers: Vec<String> = vec![];
        cluster_raft: bool = false;
        cluster_node_id: u64 = 0;
        cluster_raft_listen: Option<String> = None;
        cluster_raft_peers: Vec<String> = vec![];
        cluster_raft_secret: SecretString = SecretString::default();
        cluster_raft_node_key: SecretString = SecretString::default();
        cluster_raft_next_node_key: SecretString = SecretString::default();
    }
    policy {
        policy: Vec<PolicyRule> = vec![];
        wasm_policy: Option<PathBuf> = None;
        wasm_plugins: Vec<WasmPluginConfig> = vec![];
        wasm_fail_mode: String = "closed-refuse".to_string(), values: &WASM_FAIL_MODE_VALUES;
    }
    control {
        control_listen: Option<SocketAddr> = None;
        control_listen_https: Option<SocketAddr> = None, meta: "0.0.0.0:8554";
        control_tls_key_exchange: KeyExchange = KeyExchange::PreferHybrid;
        control_public_origins: Vec<HttpsOrigin> = vec![],
            meta: "https://admin.example.com";
        control_trusted_proxies: Vec<IpNet> = vec![], meta: "127.0.0.1/32";
        control_allow: Vec<IpNet> = vec![], meta: "198.51.100.0/24";
        control_token: SecretString = SecretString::default(), show: |_, _| {};
        control_admin_tokens: Vec<SecretString> = vec![], show: show_control_admin_tokens;
        control_readonly_tokens: Vec<SecretString> = vec![];
        users: Vec<UserConfig> = vec![];
        clients: Vec<ClientConfig> = vec![];
        log_level: Option<String> = None,
            values: &["error", "warn", "info", "debug", "trace"];
        querylog: bool = true;
        querylog_size: usize = 200, meta: "entries";
        querylog_retention_secs: u64 = 90 * 86_400, meta: "seconds";
        anonymize_client_ip: bool = false;
        anonymize_client_ip_v4_prefix: u8 = 24;
        anonymize_client_ip_v6_prefix: u8 = 48;
        querylog_ignored: Vec<String> = vec![];
        querylog_dir: Option<PathBuf> = None;
        querylog_max_bytes: u64 = 1 << 30, meta: "size";
        stats_retention_secs: u64 = 0, meta: "seconds";
        stats_file: Option<PathBuf> = None;
        persist_flush_secs: u64 = 30, meta: "seconds";
        dnstap_file: Option<PathBuf> = None;
        dnstap_identity: String = String::new();
        release_check: bool = true;
        update_channel: UpdateChannel = UpdateChannel::Stable;
    }
}

fn upstream_specs(value: &Value, plain_ip: bool) -> Result<Vec<String>, Problem> {
    let mut specs = Vec::<String>::read(value)?;
    for spec in &mut specs {
        if spec.trim().len() != spec.len() {
            *spec = spec.trim().to_string();
        }
    }
    for (index, spec) in specs.iter().enumerate() {
        if !valid_upstream_spec(spec, plain_ip) {
            let ip = if plain_ip { "an IP or " } else { "" };
            return Err(Problem::new(format_args!("expected {ip}{UPSTREAM_FORMS}")).at(index));
        }
    }
    Ok(specs)
}

fn read_upstream_urls(value: &Value, config: &mut Config) -> Result<(), Problem> {
    config.upstream_urls = upstream_specs(value, false)?;
    Ok(())
}

fn read_fallback_upstreams(value: &Value, config: &mut Config) -> Result<(), Problem> {
    config.fallback_upstreams = upstream_specs(value, true)?;
    Ok(())
}

fn read_upstream_proxy(value: &Value, config: &mut Config) -> Result<(), Problem> {
    let proxy = parse_upstream_proxy(&String::read(value)?).ok_or_else(|| {
        Problem::new("expected socks5://IP[:port], for example socks5://127.0.0.1:9050; the user name and password go in upstream_proxy_username and upstream_proxy_password")
    })?;
    config.upstream_proxy = Some(proxy);
    Ok(())
}

fn show_upstream_proxy(config: &Config, out: &mut Shown) {
    match config.upstream_proxy {
        Some(proxy) => out.text("upstream_proxy", format_args!("socks5://{proxy}")),
        None => out.raw("upstream_proxy", "null"),
    }
}

fn show_redacted_url(key: &str, url: &Option<SecretString>, out: &mut Shown) {
    match url {
        Some(url) => out.text(key, redact_url_credentials(url.as_str())),
        None => out.raw(key, "null"),
    }
}

fn show_zones_postgres(config: &Config, out: &mut Shown) {
    show_redacted_url("zones_postgres", &config.zones_postgres, out);
}

fn show_zones_mysql(config: &Config, out: &mut Shown) {
    show_redacted_url("zones_mysql", &config.zones_mysql, out);
}

fn show_zones_etcd_password(config: &Config, out: &mut Shown) {
    out.raw("zones_etcd_auth", config.zones_etcd_password.is_some());
}

fn show_control_admin_tokens(config: &Config, out: &mut Shown) {
    let tokens = config.control_admin_tokens.len() + usize::from(!config.control_token.is_empty());
    out.raw("control_admin_tokens", tokens);
}
