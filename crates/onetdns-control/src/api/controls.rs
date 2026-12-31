use std::fmt::{self, Write};

use onetdns_core::json;

use super::route::result_resp;
use super::ApiResponse;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterApply {
    Wait,
    Background,
}

#[derive(Debug)]
pub enum ChangeError {
    Invalid(String),
    Missing(String),
    Refused(String),
    Exists(String),
    Failed(String),
}

impl std::fmt::Display for ChangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Invalid(reason)
        | Self::Missing(reason)
        | Self::Refused(reason)
        | Self::Exists(reason)
        | Self::Failed(reason)) = self;
        f.write_str(reason)
    }
}

pub fn cluster_status_without_raft(
    role: &str,
    backend: &str,
    listeners: usize,
    version: Option<&str>,
    peers: &str,
) -> String {
    format!(
        "{{\"self\":{{\"id\":null,\"role\":{},\"backend\":{},\"listeners\":{listeners},\"leader\":null,\"term\":null,\"commit_index\":null,\"last_applied\":null,\"last_index\":null,\"snapshot_index\":null,\"retained_log_entries\":null,\"voters\":null,\"majority_without\":null,\"fatal\":null,\"healthy\":true,\"version\":{}}},\"peers\":[{peers}]}}",
        json::escape(role),
        json::escape(backend),
        json::nullable(version.map(json::escape)),
    )
}

impl From<String> for ChangeError {
    fn from(reason: String) -> Self {
        Self::Invalid(reason)
    }
}

impl From<&str> for ChangeError {
    fn from(reason: &str) -> Self {
        Self::Invalid(reason.to_string())
    }
}

pub type ClusterWrite =
    dyn Fn(&str, &str, &str, &mut dyn FnMut() -> ApiResponse) -> ApiResponse + Send + Sync;

pub type Listing = Box<dyn Fn(&mut dyn Write) -> fmt::Result + Send + Sync>;

pub struct Controls {
    pub reload: Box<dyn Fn() -> Result<ListCounts, String> + Send + Sync>,
    pub block_add: Box<dyn Fn(&str) -> Result<ListCounts, String> + Send + Sync>,
    pub allow_add: Box<dyn Fn(&str) -> Result<ListCounts, String> + Send + Sync>,

    pub service_set:
        Box<dyn Fn(&str, bool, FilterApply) -> Result<ListCounts, String> + Send + Sync>,

    pub safesearch_set: Box<dyn Fn(bool) -> Result<(), String> + Send + Sync>,

    pub export: Listing,

    pub import: Box<dyn Fn(&str) -> Result<ListCounts, String> + Send + Sync>,

    pub config_validate: Box<dyn Fn(&str) -> Result<(), String> + Send + Sync>,

    pub config_diff: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub config_apply: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// The most heap that parsing a config fragment can hold.
    pub config_parse_memory: fn(&str) -> usize,

    pub config_set: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    pub config_set_diff: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub config_schema: Listing,

    pub upstream_test: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub cache_flush: Box<dyn Fn() -> String + Send + Sync>,

    pub rewrites_list: Listing,

    pub rewrite_add: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    pub rewrite_delete: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    pub services_catalog: Listing,

    pub access_list: Listing,

    pub tls_status: Box<dyn Fn() -> String + Send + Sync>,

    pub tls_validate: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    pub tls_configure: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub tls_revocation_check: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub client_stamps: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub client_apple_profile: Box<dyn Fn(&str) -> Result<Vec<u8>, String> + Send + Sync>,

    pub acme_issue: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub tokens_list: Listing,

    pub token_add: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub token_delete: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub config_rollback: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    pub policy_simulate: Box<dyn Fn(&str) -> String + Send + Sync>,

    pub zones_list: Listing,

    pub zone_get: Box<dyn Fn(&str, &mut dyn Write) -> Result<fmt::Result, String> + Send + Sync>,

    pub zone_put: Box<dyn Fn(&str, &str, bool) -> Result<String, ChangeError> + Send + Sync>,

    pub zone_delete: Box<dyn Fn(&str) -> Result<String, ChangeError> + Send + Sync>,

    pub zone_record_add: Box<dyn Fn(&str, &str) -> Result<String, ChangeError> + Send + Sync>,

    pub zone_record_delete: Box<dyn Fn(&str, &str) -> Result<String, ChangeError> + Send + Sync>,

    pub zone_dnssec: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Gives the ETag of the file it read.
    pub config_desired: Box<dyn Fn(&mut dyn Write) -> Option<String> + Send + Sync>,

    pub config_etag: Box<dyn Fn() -> Option<String> + Send + Sync>,

    pub config_effective: Listing,

    pub config_status: Box<dyn Fn() -> String + Send + Sync>,

    pub config_reload: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    pub plugins_metrics: Box<dyn Fn() -> String + Send + Sync>,

    pub filter_report: Box<dyn Fn() -> String + Send + Sync>,

    pub filter_top_rules: Box<dyn Fn() -> String + Send + Sync>,

    pub filter_sources: Listing,

    pub subscriptions_list: Listing,

    /// Runs without the change lock: see `requires_control_mutation_lock`.
    pub subscription_add: Box<dyn Fn(&str) -> ApiResponse + Send + Sync>,

    pub subscription_remove: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    pub subscription_update: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    pub subscription_refresh: Box<dyn Fn(&str, FilterApply) -> ApiResponse + Send + Sync>,

    pub filter_rules_list: Listing,

    pub filter_rule_mutate:
        Box<dyn Fn(&str, bool, FilterApply) -> Result<String, String> + Send + Sync>,

    pub filter_apply_status: Box<dyn Fn() -> String + Send + Sync>,

    pub clients_list: Listing,

    pub upstreams_list: Listing,

    pub authority_encryption: Listing,

    pub jobs_list: Box<dyn Fn() -> String + Send + Sync>,

    pub job_get: Box<dyn Fn(u64) -> Result<String, String> + Send + Sync>,

    pub job_refresh: Box<dyn Fn() -> ApiResponse + Send + Sync>,

    pub dhcp_leases: Listing,

    pub dhcp_lease_put: Box<dyn Fn(&str) -> Result<String, ChangeError> + Send + Sync>,

    pub dhcp_static_list: Listing,

    pub dhcp_static_add: Box<dyn Fn(&str) -> Result<String, ChangeError> + Send + Sync>,

    pub dhcp_static_remove: Box<dyn Fn(&str) -> Result<String, ChangeError> + Send + Sync>,

    pub client_add: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    pub client_remove: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    pub client_update: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    pub client_token_issue: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    pub client_token_revoke: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    pub password_change: Box<dyn Fn(&str, &str) -> Result<String, String> + Send + Sync>,

    pub user_create: Box<dyn Fn(&str, &str) -> Result<String, String> + Send + Sync>,

    pub upstream_add: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub upstream_remove: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub explain: Box<dyn Fn(&str) -> String + Send + Sync>,

    pub cluster_status: Box<dyn Fn() -> String + Send + Sync>,

    pub cluster_propose: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub cluster_voters: Box<dyn Fn(&str) -> Result<String, ChangeError> + Send + Sync>,

    /// Calls `dispatch` once, and undoes the change when the cluster does not commit it.
    pub cluster_write: Box<ClusterWrite>,

    pub listeners_status: Box<dyn Fn() -> String + Send + Sync>,

    pub net_adapters: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    pub firewall_set: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub dns_client_set: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub dns_client_restore: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Unlike `explain`, sends the query through access control, filters and cache.
    pub resolve_probe: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub boot_service_status: Box<dyn Fn() -> String + Send + Sync>,

    pub boot_service_set: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub update_status: Box<dyn Fn() -> String + Send + Sync>,

    pub update_check: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    pub update_apply: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub update_rollback: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    pub metrics_extra: Listing,
}

impl Controls {
    #[expect(clippy::too_many_lines)]
    pub fn noop() -> Self {
        let counts = || Ok(ListCounts { block: 0, allow: 0 });
        Self {
            reload: Box::new(counts),
            block_add: Box::new(move |_| counts()),
            allow_add: Box::new(move |_| counts()),
            service_set: Box::new(move |_, _, _| counts()),
            safesearch_set: Box::new(|_| Ok(())),
            export: Box::new(|out| out.write_str("{}")),
            import: Box::new(move |_| counts()),
            config_validate: Box::new(|_| Ok(())),
            config_diff: Box::new(|_| {
                Ok("{\"added\":[],\"removed\":[],\"changed\":[]}".to_string())
            }),
            config_apply: Box::new(|_| Err("No config file path".to_string())),
            config_parse_memory: |_| 0,
            config_set: Box::new(|_, _| Err("No config file path".to_string())),
            config_set_diff: Box::new(|_| {
                Ok("{\"added\":[],\"removed\":[],\"changed\":[]}".to_string())
            }),
            config_schema: Box::new(|out| out.write_str("{\"keys\":[]}")),
            upstream_test: Box::new(|_| Err("The requested feature is not available".to_string())),
            cache_flush: Box::new(|| "{\"flushed\":0}".to_string()),
            rewrites_list: Box::new(|out| out.write_str("{\"rewrites\":[]}")),
            rewrite_add: Box::new(|_, _| Err("No config file path".to_string())),
            rewrite_delete: Box::new(|_, _| Err("No config file path".to_string())),
            services_catalog: Box::new(|out| out.write_str("{\"services\":[]}")),
            access_list: Box::new(|out| {
                out.write_str("{\"allowed\":[],\"blocked\":[],\"dropped\":[],\"unlisted\":\"allow\",\"refused_domains\":[]}")
            }),
            tls_status: Box::new(|| "{\"configured\":false}".to_string()),
            tls_validate: Box::new(|| Err("No TLS certificate is configured".to_string())),
            tls_configure: Box::new(|_| Err("No config file path".to_string())),
            tls_revocation_check: Box::new(|_| Err("Certificate chain not found".to_string())),
            client_stamps: Box::new(|_| Err("The requested feature is not available".to_string())),
            client_apple_profile: Box::new(|_| {
                Err("The requested feature is not available".to_string())
            }),
            acme_issue: Box::new(
                |_| Err("ACME certificate issuance is not configured".to_string()),
            ),
            tokens_list: Box::new(|out| out.write_str("{\"tokens\":[]}")),
            token_add: Box::new(|_| Err("No config file path".to_string())),
            token_delete: Box::new(|_| Err("No config file path".to_string())),
            config_rollback: Box::new(|| Err("No previous config to roll back to".to_string())),
            policy_simulate: Box::new(|_| "{\"action\":\"continue\"}".to_string()),
            zones_list: Box::new(|out| out.write_str("[]")),
            zone_get: Box::new(|_, _| Err("Authoritative DNS is not available".to_string())),
            zone_put: Box::new(|_, _, _| Err("Authoritative DNS is not available".into())),
            zone_delete: Box::new(|_| Err("Authoritative DNS is not available".into())),
            zone_record_add: Box::new(|_, _| Err("Authoritative DNS is not available".into())),
            zone_record_delete: Box::new(|_, _| Err("Authoritative DNS is not available".into())),
            zone_dnssec: Box::new(|_| Err("Authoritative DNS is not available".to_string())),
            config_desired: Box::new(|out| {
                let _ = out.write_str("{}");
                None
            }),
            config_etag: Box::new(|| None),
            config_effective: Box::new(|out| out.write_str("{}")),
            config_status: Box::new(|| "{\"in_sync\":true,\"changed_keys\":[]}".to_string()),
            config_reload: Box::new(|| Ok("{\"accepted\":true}".to_string())),
            plugins_metrics: Box::new(|| "[]".to_string()),
            filter_report: Box::new(|| {
                "{\"rules_total\":0,\"rules_applied\":0,\"rules_skipped\":0}".to_string()
            }),
            filter_top_rules: Box::new(|| "{\"enabled\":false,\"top\":[]}".to_string()),
            filter_sources: Box::new(|out| {
                out.write_str("{\"hits_enabled\":false,\"sources\":[]}")
            }),
            subscriptions_list: Box::new(|out| {
                out.write_str("{\"urls\":[],\"count\":0,\"block_domains\":0}")
            }),
            subscription_add: Box::new(|_| {
                result_resp(Err("Blocklist subscriptions are not available".to_string()))
            }),
            subscription_remove: Box::new(|_, _| {
                Err("Blocklist subscriptions are not available".to_string())
            }),
            subscription_update: Box::new(|_, _| {
                Err("Blocklist subscriptions are not available".to_string())
            }),
            subscription_refresh: Box::new(|_, _| {
                result_resp(Err("Blocklist subscriptions are not available".to_string()))
            }),
            filter_rules_list: Box::new(|out| {
                out.write_str("{\"block\":[],\"allow\":[],\"refused_domains\":[]}")
            }),
            filter_rule_mutate: Box::new(|_, _, _| Err("Filtering is not available".to_string())),
            filter_apply_status: Box::new(|| "{\"pending\":false,\"error\":null}".to_string()),
            clients_list: Box::new(|out| out.write_str("[]")),
            upstreams_list: Box::new(|out| out.write_str("[]")),
            authority_encryption: Box::new(|out| out.write_str("[]")),
            jobs_list: Box::new(|| "[]".to_string()),
            job_get: Box::new(|_| Err("Job not found".to_string())),
            job_refresh: Box::new(|| {
                result_resp(Ok("{\"id\":0,\"status\":\"running\"}".to_string()))
            }),
            dhcp_leases: Box::new(|out| out.write_str("{\"v4\":[],\"v6\":[]}")),
            dhcp_lease_put: Box::new(|_| Err("DHCP is not configured".into())),
            dhcp_static_list: Box::new(|out| {
                out.write_str("{\"available\":false,\"reservations\":[]}")
            }),
            dhcp_static_add: Box::new(|_| Err("DHCP is not configured".into())),
            dhcp_static_remove: Box::new(|_| Err("DHCP is not configured".into())),
            client_add: Box::new(|_, _| Err("No config file path".to_string())),
            client_remove: Box::new(|_, _| Err("No config file path".to_string())),
            client_update: Box::new(|_, _| Err("No config file path".to_string())),
            client_token_issue: Box::new(|_, _| Err("No config file path".to_string())),
            client_token_revoke: Box::new(|_, _| Err("No config file path".to_string())),
            password_change: Box::new(|_, _| Err("No config file path".to_string())),
            user_create: Box::new(|_, _| Err("No config file path".to_string())),
            upstream_add: Box::new(|_| Err("No config file path".to_string())),
            upstream_remove: Box::new(|_| Err("No config file path".to_string())),
            explain: Box::new(|_| "{\"decision\":\"continue\"}".to_string()),
            cluster_status: Box::new(|| {
                cluster_status_without_raft("standalone", "unknown", 0, None, "")
            }),
            cluster_propose: Box::new(|_| {
                Err("Raft high availability is not configured".to_string())
            }),
            cluster_voters: Box::new(|_| {
                Err(ChangeError::Refused(
                    "Raft high availability is not configured".to_string(),
                ))
            }),
            cluster_write: Box::new(|_, _, _, dispatch| dispatch()),
            listeners_status: Box::new(|| "[]".to_string()),
            net_adapters: Box::new(|| {
                Err("Listing network adapters is not supported on this OS".to_string())
            }),
            firewall_set: Box::new(|_| {
                Err("Changing firewall settings is not supported on this OS".to_string())
            }),
            dns_client_set: Box::new(|_| {
                Err("Changing the system DNS server is not supported on this OS".to_string())
            }),
            dns_client_restore: Box::new(|_| {
                Err("Restoring system DNS settings is not supported on this OS".to_string())
            }),
            resolve_probe: Box::new(|_| Err("No DNS listen address".to_string())),
            boot_service_status: Box::new(|| {
                "{\"supported\":false,\"installed\":false,\"running\":false}".to_string()
            }),
            boot_service_set: Box::new(|_| {
                Err("Installing a boot service is not supported on this OS".to_string())
            }),
            update_status: Box::new(|| {
                "{\"participating\":false,\"reason\":\"Updates are not available\"}".to_string()
            }),
            update_check: Box::new(|| Err("Updates are not available".to_string())),
            update_apply: Box::new(|_| Err("Updates are not available".to_string())),
            update_rollback: Box::new(|| Err("Updates are not available".to_string())),
            metrics_extra: Box::new(|_| Ok(())),
        }
    }
}

#[derive(Clone, Copy)]
pub struct ListCounts {
    pub block: usize,
    pub allow: usize,
}
