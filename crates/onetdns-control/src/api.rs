//! Control-plane REST API and dashboard server, a hand-written HTTP/1.1 server. Non-blocking
//! admission hands only complete requests to connection threads. Routes before authentication
//! stay minimal, and state-changing requests are serialized.

mod admission;
mod audit;
mod auth;
mod caller;
mod controls;
mod failures;
mod guesses;
mod http;
mod login;
mod openapi;
mod precondition;
mod route;
mod serve;
mod stats;
#[cfg(test)]
#[path = "../tests/unit/api/testing.rs"]
mod testing;
mod websocket;

pub use admission::request_budget;
pub use audit::AuditLog;
pub use auth::{
    adopt_credential_key, credential_key, Auth, Role, SessionCheckpoint, SessionStore, UserCred,
};
pub use caller::ProxyPolicy;
pub use controls::{
    cluster_status_without_raft, ChangeError, ClusterWrite, Controls, FilterApply, ListCounts,
    SavedConfig,
};
pub use guesses::PasswordGuesses;
pub use precondition::config_etag;
pub use route::{clear_acme_http01, control_mutation_lock, set_acme_http01};
pub use serve::{
    serve_https_listener, serve_listener, CertificateSource, HandoffSignals, SharedWeb,
};

use std::sync::Arc;

use onetdns_core::memory::Budget;
use onetdns_core::SnapshotCell;

use crate::metrics::Stats;

/// Status line, content type and body.
pub type ApiResponse = (&'static str, &'static str, String);

#[derive(Clone)]
/// Everything the control server needs to handle requests; shared by connection threads.
pub struct AppState {
    pub stats: Stats,
    pub auth: Arc<Auth>,
    pub audit: AuditLog,
    pub controls: Arc<Controls>,

    /// Until set, the server reports not ready.
    pub readiness: Arc<std::sync::atomic::AtomicBool>,

    /// Replaced whole on config reload.
    pub proxy: Arc<SnapshotCell<ProxyPolicy>>,

    /// Pays for requests from the first byte read until they are answered, their bodies and the
    /// JSON parsed from them included; `request_budget` in production.
    pub requests: Arc<Budget>,
}
