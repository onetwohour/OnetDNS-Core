use std::fmt::{self, Write};
use std::sync::Arc;

use onetdns_core::json;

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

#[derive(Clone, Copy, Debug)]
pub struct ListCounts {
    pub block: usize,
    pub allow: usize,
}

pub trait Controls:
    Accounts
    + Clients
    + ClientSetup
    + Dhcp
    + Filtering
    + Runtime
    + Settings
    + Subscriptions
    + System
    + Tls
    + Upstreams
    + Zones
    + Send
    + Sync
{
}

pub trait Accounts {
    fn tokens_list(&self, out: &mut dyn Write) -> fmt::Result;
    fn token_add(&self, body: &str) -> Result<String, String>;
    fn token_delete(&self, body: &str) -> Result<String, String>;
    fn password_change(&self, name: &str, hash: &str) -> Result<String, String>;
    fn user_create(&self, name: &str, hash: &str) -> Result<String, String>;
}

pub trait Clients {
    fn clients_list(&self, out: &mut dyn Write) -> fmt::Result;
    fn client_add(&self, body: &str, apply: FilterApply) -> Result<String, String>;
    fn client_remove(&self, name: &str, apply: FilterApply) -> Result<String, String>;
    fn client_update(&self, body: &str, apply: FilterApply) -> Result<String, String>;
    fn client_token_issue(&self, name: &str, apply: FilterApply) -> Result<String, String>;
    fn client_token_revoke(&self, id: &str, apply: FilterApply) -> Result<String, String>;
}

pub trait ClientSetup {
    fn client_stamps(&self, body: &str) -> Result<String, String>;
    fn client_apple_profile(&self, body: &str) -> Result<Vec<u8>, String>;
}

pub trait Dhcp {
    fn dhcp_leases(&self, out: &mut dyn Write) -> fmt::Result;
    fn dhcp_lease_put(&self, body: &str) -> Result<String, ChangeError>;
    fn dhcp_static_list(&self, out: &mut dyn Write) -> fmt::Result;
    fn dhcp_static_add(&self, body: &str) -> Result<String, ChangeError>;
    fn dhcp_static_remove(&self, identity: &str) -> Result<String, ChangeError>;
}

pub trait Filtering {
    fn rebuild_filter(&self) -> Result<ListCounts, String>;
    fn block_add(&self, rule: &str) -> Result<ListCounts, String>;
    fn allow_add(&self, rule: &str) -> Result<ListCounts, String>;
    fn service_set(
        &self,
        id: &str,
        blocked: bool,
        apply: FilterApply,
    ) -> Result<ListCounts, String>;
    fn safesearch_set(&self, enable: bool) -> Result<(), String>;
    fn export(&self, out: &mut dyn Write) -> fmt::Result;
    fn import(&self, body: &str) -> Result<ListCounts, String>;
    fn rewrites_list(&self, out: &mut dyn Write) -> fmt::Result;
    fn rewrite_add(&self, body: &str, apply: FilterApply) -> Result<String, String>;
    fn rewrite_delete(&self, body: &str, apply: FilterApply) -> Result<String, String>;
    fn services_catalog(&self, out: &mut dyn Write) -> fmt::Result;
    fn access_list(&self, out: &mut dyn Write) -> fmt::Result;
    fn filter_report(&self) -> String;
    fn filter_top_rules(&self) -> String;
    fn filter_sources(&self, out: &mut dyn Write) -> fmt::Result;
    fn filter_rules_list(&self, out: &mut dyn Write) -> fmt::Result;
    fn filter_rule_mutate(
        &self,
        body: &str,
        add: bool,
        apply: FilterApply,
    ) -> Result<String, String>;
    fn filter_apply_status(&self) -> String;
}

pub trait Runtime {
    fn cache_flush(&self) -> String;
    fn policy_simulate(&self, body: &str) -> String;
    /// Unlike `explain`, sends the query through access control, filters and cache.
    fn resolve_probe(&self, body: &str) -> Result<String, String>;
    fn explain(&self, body: &str) -> String;
    fn listeners_status(&self) -> String;
    fn plugins_metrics(&self) -> String;
    fn metrics_extra(&self, out: &mut dyn Write) -> fmt::Result;
    fn jobs_list(&self) -> String;
    fn job_get(&self, id: u64) -> Result<String, String>;
    fn cluster_status(&self) -> String;
    fn cluster_propose(&self, body: &str) -> Result<String, String>;
    fn cluster_voters(&self, body: &str) -> Result<String, ChangeError>;
    /// Calls `dispatch` once, and undoes the change when the cluster does not commit it.
    fn cluster_write(
        &self,
        method: &str,
        path: &str,
        body: &str,
        dispatch: &mut dyn FnMut() -> ApiResponse,
    ) -> ApiResponse;
}

pub trait Settings {
    fn config_validate(&self, toml: &str) -> Result<(), String>;
    fn config_diff(&self, proposed: &str) -> Result<String, String>;
    fn config_set_diff(&self, body: &str) -> Result<String, String>;
    fn config_apply(&self, toml: &str) -> Result<String, String>;
    fn config_set(&self, body: &str, apply: FilterApply) -> Result<String, String>;
    /// The most heap that parsing a config fragment can hold.
    fn config_parse_memory(&self, fragment: &str) -> usize;
    fn config_schema(&self, out: &mut dyn Write) -> fmt::Result;
    fn config_rollback(&self) -> Result<String, String>;
    /// Gives the ETag of the file it read.
    fn config_desired(&self, out: &mut dyn Write) -> Option<String>;
    fn config_etag(&self) -> Option<String>;
    fn config_effective(&self, out: &mut dyn Write) -> fmt::Result;
    fn config_status(&self) -> String;
    fn config_reload(&self) -> Result<String, String>;
}

pub trait Subscriptions {
    fn subscriptions_list(&self, out: &mut dyn Write) -> fmt::Result;
    /// Runs without the change lock: see `requires_control_mutation_lock`.
    fn subscription_add(self: Arc<Self>, body: &str) -> ApiResponse;
    fn subscription_remove(&self, url: &str, apply: FilterApply) -> Result<String, String>;
    fn subscription_update(
        self: Arc<Self>,
        body: &str,
        apply: FilterApply,
    ) -> Result<String, String>;
    fn subscription_refresh(self: Arc<Self>, body: &str, apply: FilterApply) -> ApiResponse;
    fn job_refresh(self: Arc<Self>) -> ApiResponse;
}

pub trait System {
    fn net_adapters(&self) -> Result<String, String>;
    fn firewall_set(&self, body: &str) -> Result<String, String>;
    fn dns_client_set(&self, body: &str) -> Result<String, String>;
    fn dns_client_restore(&self, body: &str) -> Result<String, String>;
    fn boot_service_status(&self) -> String;
    fn boot_service_set(&self, body: &str) -> Result<String, String>;
    fn update_status(&self) -> String;
    fn update_check(&self) -> Result<String, String>;
    fn update_apply(&self, version: &str) -> Result<String, String>;
    fn update_rollback(&self) -> Result<String, String>;
}

pub trait Tls {
    fn tls_status(&self) -> String;
    fn tls_validate(&self) -> Result<String, String>;
    fn tls_configure(&self, body: &str) -> Result<String, String>;
    fn tls_revocation_check(&self, body: &str) -> Result<String, String>;
    fn acme_issue(&self, body: &str) -> Result<String, String>;
}

pub trait Upstreams {
    fn upstreams_list(&self, out: &mut dyn Write) -> fmt::Result;
    fn authority_encryption(&self, out: &mut dyn Write) -> fmt::Result;
    fn upstream_test(&self, body: &str) -> Result<String, String>;
    fn upstream_add(&self, entry: &str) -> Result<String, String>;
    fn upstream_remove(&self, entry: &str) -> Result<String, String>;
}

pub trait Zones {
    fn zones_list(&self, out: &mut dyn Write) -> fmt::Result;
    fn zone_get(&self, origin: &str, out: &mut dyn Write) -> Result<fmt::Result, String>;
    fn zone_put(&self, origin: &str, text: &str, only_new: bool) -> Result<String, ChangeError>;
    fn zone_delete(&self, origin: &str) -> Result<String, ChangeError>;
    fn zone_record_add(&self, origin: &str, text: &str) -> Result<String, ChangeError>;
    fn zone_record_delete(&self, origin: &str, body: &str) -> Result<String, ChangeError>;
    fn zone_dnssec(&self, origin: &str) -> Result<String, String>;
}
