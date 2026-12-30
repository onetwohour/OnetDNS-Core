use super::*;

#[test]
/// The control API lists keys in table order.
fn table_covers_every_known_key_once() {
    let table: Vec<&str> = KEYS.iter().map(|spec| spec.key).collect();
    let mut unique = table.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), table.len(), "같은 키가 표에 두 번 있습니다");
    let keys: Vec<&str> = onetdns_config::KEYS.iter().map(|key| key.name).collect();
    assert_eq!(table, keys, "표와 설정 키 목록이 다릅니다");
}

fn blockers(lane: Lane) -> Vec<&'static str> {
    KEYS.iter()
        .filter(|spec| spec.lanes.get(lane).is_some())
        .map(|spec| spec.key)
        .collect()
}

#[test]
/// A key whose condition goes missing answers as if its feature did not exist; dropping one
/// needs proof that its value leaves responses determined by the request alone.
fn lane_blockers_are_pinned() {
    assert_eq!(
        blockers(Lane::Wire),
        [
            "cache_size",
            "min_ttl",
            "cache_enabled",
            "prefetch",
            "rrset_roundrobin",
            "edns_padding_block",
            "ecs_mode",
            "dns64_prefix",
            "views",
            "block_aaaa",
            "domain_needed",
            "bogus_priv",
            "empty_zones",
            "dynamic_records",
            "name_ratelimit_per_sec",
            "cookies",
            "acme_directory_url",
            "zones",
            "zones_dir",
            "zones_db",
            "zones_postgres",
            "zones_mysql",
            "zones_lmdb",
            "zones_etcd",
            "secondary",
            "catalog",
            "policy",
            "wasm_policy",
            "wasm_plugins",
            "clients",
            "dnstap_file",
        ]
    );
    assert_eq!(
        blockers(Lane::Reactor),
        [
            "backend",
            "fallback_upstreams",
            "serve_stale_secs",
            "harden_below_nxdomain",
            "recurse_opportunistic_encryption",
            "recurse_deny_answers",
            "stub_zones",
            "bogus_nxdomain",
            "name_ratelimit_per_sec",
            "rebind_protection",
            "dnssec",
            "aggressive_nsec",
            "cachedb_redis_host",
        ]
    );
    assert_eq!(
        blockers(Lane::Authority),
        [
            "rrset_roundrobin",
            "dns64_prefix",
            "recurse_deny_answers",
            "views",
            "block_aaaa",
            "bogus_nxdomain",
            "dynamic_records",
            "cookies",
            "rebind_protection",
            "policy",
            "wasm_policy",
            "wasm_plugins",
            "dnstap_file",
        ]
    );
}

#[test]
fn only_privilege_drop_needs_a_new_generation() {
    let cold: Vec<&str> = KEYS
        .iter()
        .filter(|spec| matches!(spec.reload, Reload::NewGeneration))
        .map(|spec| spec.key)
        .collect();
    assert_eq!(cold, ["run_as_user", "run_as_group"]);
}

#[test]
/// The listen certificate group only rebuilds the server configs; there, the value would be
/// saved but upstream connections still made under the old policy.
fn upstream_tls_keys_reinstall_the_upstream_policy() {
    for key in [
        "tls_revocation",
        "tls_revocation_softfail",
        "upstream_tls_key_exchange",
    ] {
        assert!(is_hot(key), "{key}");
        assert_eq!(hot_group(key), Some(ApplyGroup::UpstreamTls), "{key}");
    }
}

#[test]
fn cluster_local_keys_cover_identity_secrets_and_paths_only() {
    for key in [
        "listen",
        "listen_doh",
        "control_token",
        "control_admin_tokens",
        "users",
        "tsig_keys",
        "cluster_raft_secret",
        "cachedb_redis_secret",
        "cachedb_redis_password",
        "upstream_proxy",
        "upstream_proxy_password",
        "cluster_node_id",
        "tls_cert",
        "acme_domains",
        "dhcp_enable",
        "dhcp6_range_start",
        "ra_prefix",
        "tftp_root",
        "zones",
        "zones_postgres",
        "blocklists",
        "querylog_dir",
        "nsid",
    ] {
        assert!(node_local(key), "{key}");
    }
    for key in [
        "mode",
        "block_rules",
        "blocklist_urls",
        "clients",
        "local_zones",
        "rewrites",
        "upstreams",
        "safe_browsing",
        "block_response",
        "acl_allow",
    ] {
        assert!(!node_local(key), "{key}");
    }
}

#[test]
/// Left out of the group, changing such a key at runtime would keep resolving list and
/// revocation names through the old servers.
fn blocklist_resolver_inputs_rebuild_the_resolver_when_changed() {
    for key in [
        "backend",
        "upstreams",
        "upstream_urls",
        "upstream_strategy",
        "upstream_concurrency",
        "query_timeout_secs",
        "bootstrap",
        "split_default",
        "split_recurse",
        "split_forward",
        "root_hints",
        "max_ttl",
    ] {
        assert!(
            matches!(
                hot_group(key),
                Some(ApplyGroup::Chain | ApplyGroup::Forward)
            ),
            "{key}"
        );
    }
}

#[test]
fn hot_reload_key_classification() {
    assert!(is_hot("block_rules"));
    assert!(is_hot("clients"));
    assert!(is_hot("acl_allow"));
    assert!(is_hot("querylog"));
    assert!(is_hot("listen"));
    assert!(is_hot("upstream_urls"));
    for key in [
        "block_aaaa",
        "dns64_prefix",
        "policy",
        "views",
        "querylog_dir",
        "stats_file",
    ] {
        assert!(is_hot(key), "{key} must remain hot-reloadable");
    }
    let mut cold_keys: Vec<_> = onetdns_config::KEYS
        .iter()
        .map(|key| key.name)
        .filter(|key| !is_hot(key))
        .collect();
    cold_keys.sort_unstable();
    assert_eq!(cold_keys, ["run_as_group", "run_as_user"]);
    assert!(is_hot("tls_cert"));
}

#[test]
fn a_list_change_rebuilds_the_filter() {
    for key in [
        "blocklist_urls",
        "disabled_blocklist_urls",
        "rpz_urls",
        "safe_browsing",
        "parental_control",
    ] {
        assert_eq!(hot_group(key), Some(ApplyGroup::Filter), "{key}");
    }
}

#[test]
fn unrelated_hot_reload_groups_remain_independently_classified() {
    let mut groups = ["block_rules", "acl_allow"]
        .iter()
        .filter_map(|key| hot_group(key))
        .collect::<Vec<_>>();
    groups.sort_unstable();
    groups.dedup();
    assert_eq!(groups, [ApplyGroup::Acl, ApplyGroup::Filter]);
}
