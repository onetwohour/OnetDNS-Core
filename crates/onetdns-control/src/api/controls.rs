//! The callbacks through which the API reads and changes the running server.

use onetdns_core::json;

use super::route::result_resp;
use super::ApiResponse;

/// When a change reaches the running filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterApply {
    /// The request answers after the rebuild, and a failed rebuild undoes the change.
    Wait,
    /// The request answers once the change is saved; the filter catches up afterward.
    Background,
}

/// Why a change was not made as asked.
#[derive(Debug)]
pub enum ChangeError {
    /// The request is malformed or gives data that cannot be used.
    Invalid(String),
    /// What the request names is not there.
    Missing(String),
    /// What the request names does not take this change.
    Refused(String),
    /// The request was only to create, and what it names is there.
    Exists(String),
    /// The server could not make the change, or made it and could not save it.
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

/// `/v1/cluster/nodes` for a node without Raft, in the shape of the Raft status. `peers` holds the
/// peer objects, comma-separated.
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
        version.map_or_else(|| "null".into(), json::escape),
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

/// Runs a state-changing request through cluster consensus.
pub type ClusterWrite =
    dyn Fn(&str, &str, &str, &mut dyn FnMut() -> ApiResponse) -> ApiResponse + Send + Sync;

/// The config file as `GET /v1/config` shows it.
pub struct SavedConfig {
    /// The values in the file, or why it cannot be read or parsed.
    pub json: String,
    /// The `ETag` of the text `json` came from; `None` when no file was read.
    pub etag: Option<String>,
}

/// Callbacks into the data path, so the control plane and the data path do not depend on each
/// other's types.
pub struct Controls {
    /// Rereads config and lists.
    pub reload: Box<dyn Fn() -> Result<ListCounts, String> + Send + Sync>,
    pub block_add: Box<dyn Fn(&str) -> Result<ListCounts, String> + Send + Sync>,
    pub allow_add: Box<dyn Fn(&str) -> Result<ListCounts, String> + Send + Sync>,

    /// Turns blocking of a service on or off.
    pub service_set:
        Box<dyn Fn(&str, bool, FilterApply) -> Result<ListCounts, String> + Send + Sync>,

    pub safesearch_set: Box<dyn Fn(bool) -> Result<(), String> + Send + Sync>,

    /// Current config and lists.
    pub export: Box<dyn Fn() -> String + Send + Sync>,

    pub import: Box<dyn Fn(&str) -> Result<ListCounts, String> + Send + Sync>,

    /// Checks a config without applying it.
    pub config_validate: Box<dyn Fn(&str) -> Result<(), String> + Send + Sync>,

    /// Difference between the given config and the current one.
    pub config_diff: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Applies a config by swapping it in or restarting.
    pub config_apply: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// The most heap parsing a config fragment can hold, which its request pays for before a
    /// handler takes the fragment.
    pub config_parse_memory: fn(&str) -> usize,

    /// Changes a few config keys.
    pub config_set: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    /// What `config_set` would change and how it would be applied, without applying it.
    pub config_set_diff: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Config description the dashboard renders its forms from.
    pub config_schema: Box<dyn Fn() -> String + Send + Sync>,

    /// Checks that the upstream answers.
    pub upstream_test: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub cache_flush: Box<dyn Fn() -> String + Send + Sync>,

    pub rewrites_list: Box<dyn Fn() -> String + Send + Sync>,

    pub rewrite_add: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    pub rewrite_delete: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    /// Services that can be blocked.
    pub services_catalog: Box<dyn Fn() -> String + Send + Sync>,

    pub access_list: Box<dyn Fn() -> String + Send + Sync>,

    pub tls_status: Box<dyn Fn() -> String + Send + Sync>,

    /// Checks that the current certificate can actually serve.
    pub tls_validate: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    /// Replaces the certificate and key.
    pub tls_configure: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub tls_revocation_check: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// DNS stamps for the open listeners.
    pub client_stamps: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// An Apple configuration profile: plist XML, or its CMS SignedData in DER when signed.
    pub client_apple_profile: Box<dyn Fn(&str) -> Result<Vec<u8>, String> + Send + Sync>,

    /// Starts certificate issuance.
    pub acme_issue: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Control tokens, without the token values.
    pub tokens_list: Box<dyn Fn() -> String + Send + Sync>,

    pub token_add: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub token_delete: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Restores the previous config.
    pub config_rollback: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    /// How a query would be decided, without resolving it.
    pub policy_simulate: Box<dyn Fn(&str) -> String + Send + Sync>,

    /// Authoritative zones.
    pub zones_list: Box<dyn Fn() -> String + Send + Sync>,

    /// Records of a zone.
    pub zone_get: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Replaces a whole zone or creates one; with `true`, only creates.
    pub zone_put: Box<dyn Fn(&str, &str, bool) -> Result<String, ChangeError> + Send + Sync>,

    pub zone_delete: Box<dyn Fn(&str) -> Result<String, ChangeError> + Send + Sync>,

    pub zone_record_add: Box<dyn Fn(&str, &str) -> Result<String, ChangeError> + Send + Sync>,

    pub zone_record_delete: Box<dyn Fn(&str, &str) -> Result<String, ChangeError> + Send + Sync>,

    /// Whether a zone is signed, its keys, and the DS to give the parent.
    pub zone_dnssec: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Config as written in the file.
    pub config_desired: Box<dyn Fn() -> SavedConfig + Send + Sync>,

    /// The `ETag` of the config file as saved now; `None` when it cannot be read.
    pub config_etag: Box<dyn Fn() -> Option<String> + Send + Sync>,

    /// Config in effect.
    pub config_effective: Box<dyn Fn() -> String + Send + Sync>,

    /// Whether the file and the config in effect differ.
    pub config_status: Box<dyn Fn() -> String + Send + Sync>,

    /// Rereads the config file.
    pub config_reload: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    /// Metrics per policy plugin.
    pub plugins_metrics: Box<dyn Fn() -> String + Send + Sync>,

    /// Blocking summary.
    pub filter_report: Box<dyn Fn() -> String + Send + Sync>,

    /// Most-matched blocking rules.
    pub filter_top_rules: Box<dyn Fn() -> String + Send + Sync>,

    /// Blocking per list source.
    pub filter_sources: Box<dyn Fn() -> String + Send + Sync>,

    /// Subscribed blocklists.
    pub subscriptions_list: Box<dyn Fn() -> String + Send + Sync>,

    /// Runs without the request-level lock and cluster routing; see
    /// `requires_control_mutation_lock`.
    pub subscription_add: Box<dyn Fn(&str) -> ApiResponse + Send + Sync>,

    pub subscription_remove: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    /// Changes a subscription's settings.
    pub subscription_update: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    /// Downloads a subscribed list now, or starts a job for it under `FilterApply::Background`.
    pub subscription_refresh: Box<dyn Fn(&str, FilterApply) -> ApiResponse + Send + Sync>,

    /// Rules the user added.
    pub filter_rules_list: Box<dyn Fn() -> String + Send + Sync>,

    /// Adds or removes a user rule.
    pub filter_rule_mutate:
        Box<dyn Fn(&str, bool, FilterApply) -> Result<String, String> + Send + Sync>,

    /// Whether changes saved under `FilterApply::Background` have reached the filter.
    pub filter_apply_status: Box<dyn Fn() -> String + Send + Sync>,

    pub clients_list: Box<dyn Fn() -> String + Send + Sync>,

    /// Upstream servers and their scores.
    pub upstreams_list: Box<dyn Fn() -> String + Send + Sync>,

    /// Authoritative servers recursion asks over DoT or DoQ (RFC 9539).
    pub authority_encryption: Box<dyn Fn() -> String + Send + Sync>,

    /// Long-running jobs.
    pub jobs_list: Box<dyn Fn() -> String + Send + Sync>,

    /// Progress of a job.
    pub job_get: Box<dyn Fn(u64) -> Result<String, String> + Send + Sync>,

    /// Starts a list refresh job.
    pub job_refresh: Box<dyn Fn() -> ApiResponse + Send + Sync>,

    /// Active DHCP leases.
    pub dhcp_leases: Box<dyn Fn() -> String + Send + Sync>,

    /// Accepts a lease from another server.
    pub dhcp_lease_put: Box<dyn Fn(&str) -> Result<String, ChangeError> + Send + Sync>,

    /// DHCP static assignments.
    pub dhcp_static_list: Box<dyn Fn() -> String + Send + Sync>,

    pub dhcp_static_add: Box<dyn Fn(&str) -> Result<String, ChangeError> + Send + Sync>,

    pub dhcp_static_remove: Box<dyn Fn(&str) -> Result<String, ChangeError> + Send + Sync>,

    /// Adds a client group.
    pub client_add: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    /// Removes a client group.
    pub client_remove: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    /// Changes a client group.
    pub client_update: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    /// Issues a path token to the named client group.
    pub client_token_issue: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    /// Revokes the path token with the given identity.
    pub client_token_revoke: Box<dyn Fn(&str, FilterApply) -> Result<String, String> + Send + Sync>,

    /// Changes the dashboard sign-in password.
    pub password_change: Box<dyn Fn(&str, &str) -> Result<String, String> + Send + Sync>,

    /// Writes the first admin account to the config file when there is none.
    pub user_create: Box<dyn Fn(&str, &str) -> Result<String, String> + Send + Sync>,

    pub upstream_add: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    pub upstream_remove: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Explains why a query was decided as it was.
    pub explain: Box<dyn Fn(&str) -> String + Send + Sync>,

    pub cluster_status: Box<dyn Fn() -> String + Send + Sync>,

    /// Proposes a config change to the cluster.
    pub cluster_propose: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Runs a state-changing request through Raft. Compares the config before and after `dispatch`,
    /// which is called once, and proposes the change when cluster-shared config changed; an
    /// uncommitted change is rolled back and the request fails. Without Raft it just calls
    /// `dispatch`.
    pub cluster_write: Box<ClusterWrite>,

    /// Listeners currently open.
    pub listeners_status: Box<dyn Fn() -> String + Send + Sync>,

    /// System network adapters.
    pub net_adapters: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    /// Changes firewall rules.
    pub firewall_set: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Points the system DNS settings at this server.
    pub dns_client_set: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Restores the system DNS settings.
    pub dns_client_restore: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Sends a real query for one name to this server's listen address, so the answer passes
    /// access control, filters and cache. Diagnosis only explains the decision; this shows what the
    /// name actually resolves to.
    pub resolve_probe: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Boot service registration, and whether this OS supports it.
    pub boot_service_status: Box<dyn Fn() -> String + Send + Sync>,

    /// Registers or removes the boot service.
    pub boot_service_set: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Self-update state.
    pub update_status: Box<dyn Fn() -> String + Send + Sync>,

    /// Starts a job that checks for a new release; an error means it cannot start in the current
    /// state.
    pub update_check: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    /// Starts a job installing the version the last check found, refusing a `version` that differs
    /// from that result. An error means it cannot start in the current state.
    pub update_apply: Box<dyn Fn(&str) -> Result<String, String> + Send + Sync>,

    /// Starts a job rolling back a committed update; an error means it cannot start in the current
    /// state.
    pub update_rollback: Box<dyn Fn() -> Result<String, String> + Send + Sync>,

    /// Metrics the data path exports itself.
    pub metrics_extra: Box<dyn Fn() -> String + Send + Sync>,
}

impl Controls {
    /// Does nothing; for tests and running the dashboard alone.
    #[expect(clippy::too_many_lines)]
    pub fn noop() -> Self {
        let counts = || Ok(ListCounts { block: 0, allow: 0 });
        Self {
            reload: Box::new(counts),
            block_add: Box::new(move |_| counts()),
            allow_add: Box::new(move |_| counts()),
            service_set: Box::new(move |_, _, _| counts()),
            safesearch_set: Box::new(|_| Ok(())),
            export: Box::new(|| "{}".to_string()),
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
            config_schema: Box::new(|| "{\"keys\":[]}".to_string()),
            upstream_test: Box::new(|_| Err("The requested feature is not available".to_string())),
            cache_flush: Box::new(|| "{\"flushed\":0}".to_string()),
            rewrites_list: Box::new(|| "{\"rewrites\":[]}".to_string()),
            rewrite_add: Box::new(|_, _| Err("No config file path".to_string())),
            rewrite_delete: Box::new(|_, _| Err("No config file path".to_string())),
            services_catalog: Box::new(|| "{\"services\":[]}".to_string()),
            access_list: Box::new(|| {
                "{\"allowed\":[],\"blocked\":[],\"dropped\":[],\"unlisted\":\"allow\",\"refused_domains\":[]}"
                    .to_string()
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
            tokens_list: Box::new(|| "{\"tokens\":[]}".to_string()),
            token_add: Box::new(|_| Err("No config file path".to_string())),
            token_delete: Box::new(|_| Err("No config file path".to_string())),
            config_rollback: Box::new(|| Err("No previous config to roll back to".to_string())),
            policy_simulate: Box::new(|_| "{\"action\":\"continue\"}".to_string()),
            zones_list: Box::new(|| "[]".to_string()),
            zone_get: Box::new(|_| Err("Authoritative DNS is not available".to_string())),
            zone_put: Box::new(|_, _, _| Err("Authoritative DNS is not available".into())),
            zone_delete: Box::new(|_| Err("Authoritative DNS is not available".into())),
            zone_record_add: Box::new(|_, _| Err("Authoritative DNS is not available".into())),
            zone_record_delete: Box::new(|_, _| Err("Authoritative DNS is not available".into())),
            zone_dnssec: Box::new(|_| Err("Authoritative DNS is not available".to_string())),
            config_desired: Box::new(|| SavedConfig {
                json: "{}".to_string(),
                etag: None,
            }),
            config_etag: Box::new(|| None),
            config_effective: Box::new(|| "{}".to_string()),
            config_status: Box::new(|| "{\"in_sync\":true,\"changed_keys\":[]}".to_string()),
            config_reload: Box::new(|| Ok("{\"accepted\":true}".to_string())),
            plugins_metrics: Box::new(|| "[]".to_string()),
            filter_report: Box::new(|| {
                "{\"rules_total\":0,\"rules_applied\":0,\"rules_skipped\":0}".to_string()
            }),
            filter_top_rules: Box::new(|| "{\"enabled\":false,\"top\":[]}".to_string()),
            filter_sources: Box::new(|| "{\"hits_enabled\":false,\"sources\":[]}".to_string()),
            subscriptions_list: Box::new(|| {
                "{\"urls\":[],\"count\":0,\"block_domains\":0}".to_string()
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
            filter_rules_list: Box::new(|| {
                "{\"block\":[],\"allow\":[],\"refused_domains\":[]}".to_string()
            }),
            filter_rule_mutate: Box::new(|_, _, _| Err("Filtering is not available".to_string())),
            filter_apply_status: Box::new(|| "{\"pending\":false,\"error\":null}".to_string()),
            clients_list: Box::new(|| "[]".to_string()),
            upstreams_list: Box::new(|| "[]".to_string()),
            authority_encryption: Box::new(|| "[]".to_string()),
            jobs_list: Box::new(|| "[]".to_string()),
            job_get: Box::new(|_| Err("Job not found".to_string())),
            job_refresh: Box::new(|| {
                result_resp(Ok("{\"id\":0,\"status\":\"running\"}".to_string()))
            }),
            dhcp_leases: Box::new(|| "{\"v4\":[],\"v6\":[]}".to_string()),
            dhcp_lease_put: Box::new(|_| Err("DHCP is not configured".into())),
            dhcp_static_list: Box::new(|| "{\"available\":false,\"reservations\":[]}".to_string()),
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
            metrics_extra: Box::new(String::new),
        }
    }
}

#[derive(Clone, Copy)]
/// Rule counts returned after a list change.
pub struct ListCounts {
    pub block: usize,
    pub allow: usize,
}
