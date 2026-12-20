//! The values each config key takes in the live matrix. The first value of every key together is
//! the base config, which must be valid; the others are what the pairwise rows vary.
//!
//! A value is the right-hand side of `key = value` with placeholders the run fills in:
//! `{dir}` the row's directory, `{p:NAME}` a free port of this row, `{u:NAME}` a port of the
//! upstream server, `{u:stamp}` its DNSCrypt stamp, `{socks}` the SOCKS5 proxy, and `{tok}`,
//! `{tok2}`, `{ro}`, `{pwhash}`, `{raftkey}`, `{raftnext}`, `{raftpeer}` test credentials. List
//! downloads refuse loopback hosts, so list URLs only check that the refusal leaves the server
//! running.
//! An empty value leaves the key out, so the server uses its default.

pub const UNSET: &str = "";

pub struct Domain {
    pub key: &'static str,
    pub local: &'static [&'static str],
    /// `None` uses the local values.
    pub external: Option<&'static [&'static str]>,
}

impl Domain {
    pub fn values(&self, external: bool) -> &'static [&'static str] {
        match (external, self.external) {
            (true, Some(values)) => values,
            _ => self.local,
        }
    }
}

/// A key the matrix leaves at its default, and why.
pub struct Excluded {
    pub key: &'static str,
    pub reason: &'static str,
    /// The external run varies it after all.
    pub external: Option<&'static [&'static str]>,
}

macro_rules! d {
    ($key:literal, [$($value:expr),+ $(,)?]) => {
        Domain { key: $key, local: &[$($value),+], external: None }
    };
    ($key:literal, [$($value:expr),+ $(,)?], external [$($ext:expr),+ $(,)?]) => {
        Domain { key: $key, local: &[$($value),+], external: Some(&[$($ext),+]) }
    };
}

const UP_DOT: &str = r#"["tls://127.0.0.1:{u:dot}#up.live.test"]"#;

pub static DOMAINS: &[Domain] = &[
    // general
    d!("mode", [r#""personal""#, r#""public""#]),
    d!("backend", [r#""forward""#, r#""recurse""#, r#""split""#]),
    d!("workers", [UNSET, "2"]),
    // listen
    d!("do_udp", [UNSET, "false"]),
    d!("do_tcp", [UNSET, "false"]),
    d!(
        "listen",
        [
            r#"["127.0.0.1:{p:dns}"]"#,
            r#"["127.0.0.1:{p:dns}", "[::1]:{p:dns}"]"#,
            "[]",
        ]
    ),
    d!("listen_dot", [r#"["127.0.0.1:{p:dot}"]"#, UNSET]),
    d!("listen_doh", [r#"["127.0.0.1:{p:doh}"]"#, UNSET]),
    d!("listen_doq", [r#"["127.0.0.1:{p:doq}"]"#, UNSET]),
    d!("listen_doh3", [r#"["127.0.0.1:{p:doh3}"]"#, UNSET]),
    d!("listen_dnscrypt", [r#"["127.0.0.1:{p:dnscrypt}"]"#, UNSET]),
    d!(
        "dnscrypt_provider_name",
        [UNSET, r#""2.dnscrypt-cert.live.test""#]
    ),
    d!("dnscrypt_relay", ["true", UNSET]),
    d!("dnscrypt_relay_ports", ["[443, {u:dnscrypt}]", UNSET]),
    d!(
        "dnscrypt_relay_allow_targets",
        [r#"["127.0.0.1/32"]"#, UNSET]
    ),
    d!("doh_path", [UNSET, r#""/live-query""#]),
    d!("odoh_target", ["true", UNSET]),
    d!(
        "odoh_proxy_targets",
        [
            r#"["https://127.0.0.1:{u:doh}/dns-query#up.live.test"]"#,
            UNSET
        ]
    ),
    d!("ohttp_gateway", ["true", UNSET]),
    d!(
        "ohttp_relays",
        [
            r#"[{ path = "/relay/live", gateway = "https://127.0.0.1:{u:doh}/.well-known/ohttp-gateway#up.live.test" }]"#,
            UNSET,
        ]
    ),
    d!("proxy_protocol_ports", [UNSET, "[{p:dns}]"]),
    d!("proxy_protocol_trusted", [UNSET, r#"["127.0.0.1/32"]"#]),
    // upstream. odoh:// and ohttp:// are external only: the target's TLS name is its targethost,
    // which locally is either an IP the test certificate cannot name or a name only a bootstrap
    // server on port 53 could resolve.
    d!(
        "upstream_urls",
        [
            UP_DOT,
            r#"["https://127.0.0.1:{u:doh}/dns-query#up.live.test", "quic://127.0.0.1:{u:doq}#up.live.test"]"#,
            r#"["h3://127.0.0.1:{u:doh3}/dns-query#up.live.test", "{u:stamp}"]"#,
        ],
        external [
            r#"["tls://1.1.1.1#cloudflare-dns.com"]"#,
            r#"["https://9.9.9.9/dns-query#dns.quad9.net", "quic://94.140.14.140#dns.adguard-dns.com"]"#,
            r#"["h3://1.1.1.1/dns-query#cloudflare-dns.com"]"#,
            r#"["odoh://127.0.0.1:{u:doh}/dns-query?targethost=odoh.cloudflare-dns.com&targetpath=/dns-query#up.live.test"]"#,
        ]
    ),
    d!("root_hints", [UNSET, r#"["198.41.0.4", "199.9.14.201"]"#]),
    d!("fallback_upstreams", [UNSET, UP_DOT]),
    d!(
        "upstream_strategy",
        [
            r#""query_statistics""#,
            r#""user_order""#,
            r#""round_robin""#,
            r#""parallel""#,
        ]
    ),
    d!("upstream_concurrency", [UNSET, "2"]),
    // Public resolvers need not offer the hybrid.
    d!(
        "upstream_tls_key_exchange",
        [UNSET, r#""require_hybrid""#],
        external[UNSET]
    ),
    // Loopback cannot reach public upstreams, so the external run uses this host's own address.
    d!("query_source", [UNSET, r#""127.0.0.1""#], external [UNSET, r#""{src4}""#]),
    d!("query_source_v6", [UNSET, r#""::1""#], external [UNSET, r#""{src6}""#]),
    d!("upstream_proxy", [UNSET, r#""socks5://127.0.0.1:{socks}""#]),
    d!("upstream_proxy_username", [UNSET, r#""live""#]),
    d!("upstream_proxy_password", [UNSET, r#""live-pass""#]),
    // cache
    d!("cache_size", [UNSET, "16"]),
    d!("min_ttl", [UNSET, "60"]),
    d!("max_ttl", [UNSET, "3600"]),
    d!("neg_min_ttl", [UNSET, "5"]),
    d!("neg_max_ttl", [UNSET, "600"]),
    d!("cache_enabled", [UNSET, "false"]),
    d!("sharded_cache", [UNSET, "true"]),
    d!("cache_shards", [UNSET, "4"]),
    d!("serve_stale_secs", [UNSET, "3600"]),
    d!("serve_expired_reply_ttl", [UNSET, "5"]),
    d!("serve_expired_ttl_reset", [UNSET, "true"]),
    d!("serve_expired_client_timeout_ms", [UNSET, "200"]),
    d!("serve_stale_refresh", [UNSET, "true"]),
    d!("prefetch", [UNSET, "true"]),
    d!("prefetch_min_hits", [UNSET, "3"]),
    d!("prefetch_ttl_pct", [UNSET, "50"]),
    d!("prefetch_interval_secs", [UNSET, "5"]),
    d!("rrset_roundrobin", [UNSET, "true"]),
    // query
    d!("query_timeout_secs", [UNSET, "2"]),
    d!("max_inflight", [UNSET, "64"]),
    d!("edns_buffer_size", [UNSET, "512", "4096"]),
    d!("edns_padding_block", [UNSET, "468"]),
    d!("edns_tcp_keepalive_secs", [UNSET, "30"]),
    d!("deny_any", [UNSET, "false"]),
    d!("minimal_responses", [UNSET, "true"]),
    d!("recursion_limit", [UNSET, "20"]),
    d!("cname_limit", [UNSET, "2"]),
    d!("dname_limit", [UNSET, "2"]),
    d!("ecs_mode", [r#""off""#, r#""strip""#, r#""send""#]),
    d!("ecs_custom_ip", [UNSET, r#""203.0.113.1""#]),
    d!("dns64_prefix", [UNSET, r#""64:ff9b::/96""#]),
    d!("dns64_synthall", [UNSET, "true"]),
    // filtering
    d!("blocklists", [UNSET, r#"["{dir}/block.txt"]"#]),
    d!("allowlists", [UNSET, r#"["{dir}/allow.txt"]"#]),
    d!(
        "blocklist_urls",
        [UNSET, r#"["http://127.0.0.1:{p:lists}/block.txt"]"#]
    ),
    d!("blocklist_titles", [UNSET, r#"["Live list"]"#]),
    d!(
        "disabled_blocklist_urls",
        [UNSET, r#"["http://127.0.0.1:{p:lists}/old.txt"]"#]
    ),
    d!(
        "block_rules",
        [
            r#"["||blocked.probe.test^"]"#,
            r#"["||blocked.probe.test^", "||silent.probe.test^$dnsrewrite=NORESPONSE"]"#,
        ]
    ),
    d!("allow_rules", [UNSET, r#"["@@||allowed.probe.test^"]"#]),
    d!("list_refresh_secs", [UNSET, "3600"]),
    d!("blocked_services", [UNSET, r#"["youtube"]"#]),
    d!("refused_domains", [UNSET, r#"["refused.probe.test"]"#]),
    d!("safe_search", [UNSET, "true"]),
    d!("safe_browsing", [UNSET, "true"]),
    d!("parental_control", [UNSET, "true"]),
    d!("rpz_files", [UNSET, r#"["{dir}/policy.rpz"]"#]),
    d!(
        "rpz_urls",
        [UNSET, r#"["http://127.0.0.1:{p:lists}/policy.rpz"]"#]
    ),
    d!(
        "block_response",
        [
            r#""nxdomain""#,
            r#""zero_ip""#,
            r#""refused""#,
            r#""custom""#,
        ]
    ),
    d!("block_ipv4", [UNSET, r#""192.0.2.250""#]),
    d!("block_ipv6", [UNSET, r#""2001:db8::250""#]),
    d!("blocked_response_ttl", [UNSET, "30"]),
    d!("block_aaaa", [UNSET, "true"]),
    d!("bogus_nxdomain", [UNSET, r#"["198.51.100.10"]"#]),
    d!("domain_needed", [UNSET, "true"]),
    d!("bogus_priv", [UNSET, "true"]),
    d!("empty_zones", [UNSET, "true"]),
    d!("local_ttl", [UNSET, "60"]),
    d!("track_rule_hits", [UNSET, "true"]),
    d!(
        "rewrites",
        [
            UNSET,
            r#"[{ domain = "rewrite.live.test", answer = "192.0.2.20" }]"#
        ]
    ),
    d!(
        "dynamic_records",
        [
            UNSET,
            r#"[{ name = "dyn.live.test", qtype = "A", mode = "round_robin", values = ["192.0.2.30", "192.0.2.31"], ttl = 60, probe_port = 0 }]"#,
        ]
    ),
    d!(
        "local_zones",
        [
            UNSET,
            r#"[{ name = "zone.live.test", kind = "static", records = ["host.zone.live.test 192.0.2.40"] }]"#,
        ]
    ),
    d!(
        "service_schedule",
        [
            UNSET,
            r#"[{ days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], start = "00:00", end = "23:59" }]"#,
        ]
    ),
    // security
    d!("acl_allow", [UNSET, r#"["127.0.0.0/8", "::1/128"]"#]),
    d!("acl_deny", [UNSET, r#"["198.51.100.0/24"]"#]),
    d!("acl_drop", [UNSET, r#"["203.0.113.0/24"]"#]),
    d!("acl_unlisted", [r#""deny""#, r#""drop""#]),
    d!("acl_allow_ids", [UNSET, r#"["live-client"]"#]),
    d!("acl_deny_ids", [UNSET, r#"["blocked-client"]"#]),
    d!("edns_mac_trusted", [UNSET, r#"["127.0.0.1/32"]"#]),
    d!("rate_limit_per_sec", [UNSET, "1000"]),
    d!("rate_limit_burst", [UNSET, "2000"]),
    d!("rate_limit_allow", [UNSET, r#"["127.0.0.1/32"]"#]),
    d!("subnet_rrl_per_sec", [UNSET, "1000"]),
    d!("subnet_rrl_burst", [UNSET, "2000"]),
    d!("name_ratelimit_per_sec", [UNSET, "1000"]),
    d!("name_ratelimit_labels", [UNSET, "3"]),
    d!("cookies", [r#""lenient""#, r#""off""#, r#""strict""#]),
    d!("rebind_protection", [UNSET, "true"]),
    d!("rebind_allow", [UNSET, r#"["*.probe.test"]"#]),
    d!("hide_identity", [UNSET, "true"]),
    d!("hide_version", [UNSET, "true"]),
    d!("nsid", [UNSET, r#""live1""#]),
    d!("identity", [UNSET, r#""live-id""#]),
    d!("version", [UNSET, r#""live-version""#]),
    // dnssec
    d!("dnssec", [UNSET, "true"]),
    d!("dnssec_strict", [UNSET, "false"]),
    d!("val_permissive_mode", [UNSET, "true"]),
    d!("dnssec_accept_expired", [UNSET, "true"]),
    d!("ignore_cd_flag", [UNSET, "false"]),
    d!("dnssec_rfc5011", [UNSET, "true"]),
    // A generated root key, as saved state and as a DNSKEY record, which only the loopback-only
    // local run can use; the external run gets the real root's DS records.
    d!(
        "dnssec_anchor_file",
        [UNSET, r#""{dir}/root.key""#, r#""{dir}/root.dnskey""#],
        external[UNSET, r#""{dir}/root-ds.key""#]
    ),
    d!("dnssec_roll_interval_secs", [UNSET, "86400"]),
    d!("root_key_sentinel", [UNSET, "false"]),
    d!("trust_anchor_signaling", [UNSET, "false"]),
    d!("aggressive_nsec", [UNSET, "true"]),
    d!("val_nsec3_max_iterations", [UNSET, "50"]),
    // The probe names are unsigned, so they are insecure in every row.
    d!(
        "domain_insecure",
        [
            r#"["probe.test", "live.test"]"#,
            r#"["probe.test", "live.test", "corp.example"]"#,
        ]
    ),
    // recursion
    d!("do_ip4", [UNSET, "false"]),
    d!("do_ip6", [UNSET, "false"]),
    d!("prefer_ip4", [UNSET, "true"]),
    d!("prefer_ip6", [UNSET, "true"]),
    d!("qname_minimisation_strict", [UNSET, "true"]),
    d!("harden_referral_path", [UNSET, "true"]),
    d!("use_caps_for_id", [UNSET, "false"]),
    d!("lowercase_outgoing", [UNSET, "true"]),
    d!("harden_large_queries", [UNSET, "true"]),
    d!("harden_below_nxdomain", [UNSET, "true"]),
    d!("recurse_deny_server", [UNSET, r#"["198.51.100.0/24"]"#]),
    d!("recurse_allow_server", [UNSET, r#"["0.0.0.0/0", "::/0"]"#]),
    d!("recurse_opportunistic_encryption", [UNSET, "true"]),
    d!("recurse_deny_answers", [UNSET, r#"["198.51.100.0/24"]"#]),
    d!("recurse_allow_answers", [UNSET, r#"["192.168.1.0/24"]"#]),
    d!("ns_recursion_limit", [UNSET, "10"]),
    d!("ns_cache_size", [UNSET, "256"]),
    d!("split_default", [r#""forward""#, r#""recurse""#]),
    d!("split_recurse", [UNSET, r#"["recurse.live.test"]"#]),
    d!("split_forward", [UNSET, r#"["probe.test"]"#]),
    d!("local_a", [UNSET, r#"[["local.live.test", "192.0.2.50"]]"#]),
    d!(
        "local_aaaa",
        [UNSET, r#"[["local.live.test", "2001:db8::50"]]"#]
    ),
    d!(
        "stub_zones",
        [
            UNSET,
            r#"[{ suffix = "stub.live.test", servers = ["192.0.2.53"] }]"#
        ]
    ),
    d!(
        "views",
        [
            UNSET,
            r#"[{ name = "loop", clients = ["127.0.0.0/8"], local_a = [["view.live.test", "192.0.2.60"]] }]"#,
        ]
    ),
    // tls
    d!("tls_cert", [r#""{dir}/server.pem""#, UNSET]),
    d!("tls_key", [r#""{dir}/server.key""#, UNSET]),
    d!("tls_self_signed_host", [UNSET, r#""live.test""#]),
    d!("tls_client_ca", [UNSET, r#""{dir}/client-ca.pem""#]),
    // kdig need not offer the hybrid.
    d!(
        "tls_key_exchange",
        [UNSET, r#""require_hybrid""#],
        external[UNSET]
    ),
    d!("tls_revocation", [UNSET, r#""ocsp""#]),
    d!("tls_revocation_softfail", [UNSET, "false"]),
    d!("ddr_name", [UNSET, r#""live.test""#]),
    // acme: issuance runs only when asked through the API, which the matrix never does
    d!(
        "acme_directory_url",
        [UNSET, r#""https://127.0.0.1:{p:acme}/directory""#]
    ),
    d!("acme_contact_email", [UNSET, r#""admin@live.test""#]),
    d!("acme_domains", [UNSET, r#"["live.test"]"#]),
    d!("acme_challenge", [r#""http01""#, r#""dns01""#]),
    d!(
        "acme_account_key_file",
        [UNSET, r#""{dir}/acme/account.pem""#]
    ),
    d!("acme_cert_file", [UNSET, r#""{dir}/acme/fullchain.pem""#]),
    d!("acme_key_file", [UNSET, r#""{dir}/acme/privkey.pem""#]),
    // authority
    d!(
        "zones",
        [
            UNSET,
            r#"[{ origin = "auth.live.test.", file = "{dir}/auth.zone" }]"#
        ]
    ),
    d!("zones_dir", [UNSET, r#""{dir}/zones""#]),
    d!("zones_db", [UNSET, r#""{dir}/zones.sqlite""#]),
    d!("zones_db_table", [UNSET, r#""live_zones""#]),
    d!("zones_lmdb", [UNSET, r#""{dir}/zones.lmdb""#]),
    d!(
        "secondary",
        [
            UNSET,
            r#"[{ origin = "secondary.live.test.", primary = "127.0.0.1", primary_port = {u:dns}, file = "{dir}/secondary.zone" }]"#,
        ]
    ),
    d!(
        "catalog",
        [
            UNSET,
            r#"[{ origin = "catalog.live.test.", primary = "127.0.0.1", primary_port = {u:dns} }]"#,
        ]
    ),
    d!("catalog_serve", [UNSET, r#""catalog-out.live.test""#]),
    d!("xfr_allow", [UNSET, r#"["127.0.0.1/32"]"#]),
    d!("xfr_tsig_required", [UNSET, "true"]),
    d!(
        "notify",
        [UNSET, r#"[{ address = "127.0.0.1:{p:notify}" }]"#]
    ),
    d!(
        "tsig_keys",
        [
            UNSET,
            r#"[{ name = "live-key.", secret = "bGl2ZS1zZWNyZXQtbGl2ZS1zZWNyZXQtbGl2ZQ==" }]"#,
        ]
    ),
    d!("zonemd_check", [UNSET, "true"]),
    d!("zonemd_reject_absence", [UNSET, "true"]),
    d!("update_allow", [UNSET, r#"["127.0.0.1/32"]"#]),
    d!(
        "update_policy",
        [
            UNSET,
            r#"[{ action = "deny", identity = "live-key.", name = "auth.live.test.", types = ["A"] }]"#,
        ]
    ),
    d!("update_tsig_required", [UNSET, "true"]),
    // edge services that stay on loopback
    d!("mac_vendor_db", [UNSET, r#""{dir}/oui.txt""#]),
    d!("tftp_enable", [UNSET, "true"]),
    d!("tftp_root", [r#""{dir}/tftp""#, UNSET]),
    d!(
        "tftp_listen",
        [r#""127.0.0.1:{p:tftp}""#, r#""[::1]:{p:tftp}""#]
    ),
    d!("tftp_read_allow", [UNSET, r#"["127.0.0.1/32", "::1/128"]"#]),
    d!("tftp_writable", [UNSET, "true"]),
    d!("tftp_write_allow", [UNSET, r#"["127.0.0.1/32"]"#]),
    d!("tftp_allow_overwrite", [UNSET, "true"]),
    // network
    d!("ipset_name_v4", [UNSET, r#""onetdns-live-v4""#]),
    d!("ipset_name_v6", [UNSET, r#""onetdns-live-v6""#]),
    d!("ipset_domains", [UNSET, r#"["probe.test"]"#]),
    // Nothing listens on the Redis port: the cache must keep working while Redis is down.
    d!("cachedb_redis_host", [UNSET, r#""127.0.0.1""#]),
    d!("cachedb_redis_port", [UNSET, "{p:redis}"]),
    d!("cachedb_redis_expire_secs", [UNSET, "60"]),
    d!(
        "cachedb_redis_secret",
        [UNSET, r#""live-secret-live-secret-live-secret""#]
    ),
    d!("cachedb_redis_username", [UNSET, r#""live""#]),
    d!("cachedb_redis_password", [UNSET, r#""live-pass""#]),
    d!("cachedb_redis_tls", [UNSET, "true"]),
    d!("cachedb_redis_tls_ca", [UNSET, r#""{dir}/client-ca.pem""#]),
    // cluster: the peers never answer, as when the other nodes are down
    d!("cluster_peers", [UNSET, r#"["http://127.0.0.1:{p:peer}"]"#]),
    d!("cluster_raft", [UNSET, "true"]),
    d!("cluster_node_id", [UNSET, "1"]),
    d!("cluster_raft_listen", [UNSET, r#""127.0.0.1:{p:raft}""#]),
    d!(
        "cluster_raft_peers",
        [UNSET, r#"["2@127.0.0.1:{p:raft2}#{raftpeer}"]"#]
    ),
    d!(
        "cluster_raft_secret",
        [UNSET, r#""live-cluster-secret-live-cluster-secret""#]
    ),
    d!("cluster_raft_node_key", [UNSET, r#""{raftkey}""#]),
    d!("cluster_raft_next_node_key", [UNSET, r#""{raftnext}""#]),
    // policy
    d!(
        "policy",
        [
            UNSET,
            r#"[{ action = "block", clients = ["192.0.2.0/24"], suffixes = ["policy.live.test"], qtypes = ["A"] }]"#,
        ]
    ),
    d!("wasm_policy", [UNSET, r#""{dir}/policy.wasm""#]),
    d!(
        "wasm_plugins",
        [
            UNSET,
            r#"[{ path = "{dir}/policy.wasm", name = "live", fail_mode = "open" }]"#,
        ]
    ),
    d!(
        "wasm_fail_mode",
        [r#""closed-refuse""#, r#""closed-block""#, r#""open""#]
    ),
    // control
    d!("control_listen", [r#""127.0.0.1:{p:control}""#, UNSET]),
    // The last value shares the DoH address when listen_doh is set.
    d!(
        "control_listen_https",
        [
            UNSET,
            r#""127.0.0.1:{p:controls}""#,
            r#""127.0.0.1:{p:doh}""#
        ]
    ),
    d!("control_tls_key_exchange", [UNSET, r#""require_hybrid""#]),
    d!(
        "control_public_origins",
        [UNSET, r#"["https://live.test"]"#]
    ),
    d!("control_trusted_proxies", [UNSET, r#"["127.0.0.1/32"]"#]),
    d!("control_allow", [UNSET, r#"["127.0.0.0/8"]"#]),
    d!("control_token", [UNSET, r#""{tok2}""#]),
    d!(
        "control_admin_tokens",
        [r#"["{tok}"]"#, r#"["{tok}", "{tok2}x"]"#]
    ),
    d!("control_readonly_tokens", [UNSET, r#"["{ro}"]"#]),
    d!(
        "users",
        [
            UNSET,
            r#"[{ name = "viewer", password_hash = "{pwhash}", role = "readonly" }]"#,
        ]
    ),
    d!(
        "clients",
        [
            UNSET,
            r#"[{ name = "Loop", ids = ["127.0.0.1/32"], disable_filtering = false }]"#,
        ]
    ),
    d!(
        "log_level",
        [
            UNSET,
            r#""error""#,
            r#""warn""#,
            r#""info""#,
            r#""debug""#,
            r#""trace""#,
        ]
    ),
    d!("querylog", [UNSET, "false"]),
    d!("querylog_size", [UNSET, "16"]),
    d!("querylog_retention_secs", [UNSET, "3600"]),
    d!("anonymize_client_ip", [UNSET, "true"]),
    d!("anonymize_client_ip_v4_prefix", [UNSET, "16", "0"]),
    d!("anonymize_client_ip_v6_prefix", [UNSET, "64", "0"]),
    d!("querylog_ignored", [UNSET, r#"["ignored.probe.test"]"#]),
    d!("querylog_dir", [UNSET, r#""""#, r#""{dir}/querylog""#]),
    d!("querylog_max_bytes", [UNSET, r#""16MiB""#]),
    d!("stats_retention_secs", [UNSET, "86400"]),
    d!("stats_file", [UNSET, r#""{dir}/stats.json""#]),
    d!("persist_flush_secs", [UNSET, "1"]),
    d!("dnstap_file", [UNSET, r#""{dir}/queries.dnstap""#]),
    d!("dnstap_identity", [UNSET, r#""live1""#]),
    d!("update_channel", [r#""stable""#, r#""alpha""#]),
];

const NETWORK_SERVICE: &str =
    "serves leases or router advertisements to a real network segment from privileged ports";
const DATABASE: &str = "needs a running database server";
const PORT_53: &str =
    "takes addresses only and always queries port 53, where the harness cannot listen";

/// Values this platform cannot serve, with the reason.
pub static UNIX_ONLY: &[(&str, &str, &str)] = &[(
    "tftp_enable",
    "true",
    "TFTP needs file access relative to a directory handle",
)];

macro_rules! x {
    ($key:literal, $reason:expr) => {
        Excluded { key: $key, reason: $reason, external: None }
    };
    ($key:literal, $reason:expr, external [$($ext:expr),+ $(,)?]) => {
        Excluded { key: $key, reason: $reason, external: Some(&[$($ext),+]) }
    };
}

pub static EXCLUDED: &[Excluded] = &[
    x!("upstreams", PORT_53, external [UNSET, r#"["9.9.9.9"]"#]),
    // Externally always set: the odoh:// target is named by host.
    x!("bootstrap", PORT_53, external [r#"["9.9.9.9"]"#, r#"["1.1.1.1", "9.9.9.9"]"#]),
    x!("release_check", "asks GitHub for releases", external [UNSET, "false"]),
    x!("run_as_user", "dropping privileges needs root"),
    x!("run_as_group", "dropping privileges needs root"),
    x!("zones_postgres", DATABASE),
    x!("zones_mysql", DATABASE),
    x!("zones_sql_table", DATABASE),
    x!("zones_etcd", DATABASE),
    x!("zones_etcd_prefix", DATABASE),
    x!("zones_etcd_ca", DATABASE),
    x!("zones_etcd_user", DATABASE),
    x!("zones_etcd_password", DATABASE),
    x!("dhcp_enable", NETWORK_SERVICE),
    x!("dhcp_server_ip", NETWORK_SERVICE),
    x!("dhcp_range_start", NETWORK_SERVICE),
    x!("dhcp_range_end", NETWORK_SERVICE),
    x!("dhcp_subnet_mask", NETWORK_SERVICE),
    x!("dhcp_router", NETWORK_SERVICE),
    x!("dhcp_dns", NETWORK_SERVICE),
    x!("dhcp_lease_secs", NETWORK_SERVICE),
    x!("dhcp_local_domain", NETWORK_SERVICE),
    x!("dhcp_tftp_server", NETWORK_SERVICE),
    x!("dhcp_boot_file", NETWORK_SERVICE),
    x!("dhcp_lease_file", NETWORK_SERVICE),
    x!("dhcp_static_file", NETWORK_SERVICE),
    x!("dhcp6_enable", NETWORK_SERVICE),
    x!("dhcp6_range_start", NETWORK_SERVICE),
    x!("dhcp6_range_end", NETWORK_SERVICE),
    x!("dhcp6_dns", NETWORK_SERVICE),
    x!("dhcp6_interface_index", NETWORK_SERVICE),
    x!("dhcp6_lease_file", NETWORK_SERVICE),
    x!("ra_enable", NETWORK_SERVICE),
    x!("ra_prefix", NETWORK_SERVICE),
    x!("ra_managed", NETWORK_SERVICE),
    x!("ra_other", NETWORK_SERVICE),
    x!("ra_router_lifetime", NETWORK_SERVICE),
    x!("ra_interval", NETWORK_SERVICE),
    x!("ra_mtu", NETWORK_SERVICE),
    x!("ra_interface_index", NETWORK_SERVICE),
    x!("ra_dns", NETWORK_SERVICE),
];
