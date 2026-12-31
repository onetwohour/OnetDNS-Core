mod admission;
mod audit;
mod auth;
mod body;
mod caller;
mod connection;
mod controls;
mod failures;
mod guesses;
mod head;
mod http;
mod live;
mod login;
mod openapi;
mod precondition;
mod reads;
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
pub use connection::ControlConnection;
pub use controls::{
    cluster_status_without_raft, ChangeError, ClusterWrite, Controls, FilterApply, ListCounts,
    Listing,
};
pub use guesses::PasswordGuesses;
pub use http::Response;
pub use precondition::config_etag;
pub use route::{clear_acme_http01, control_mutation_lock, set_acme_http01};
pub use serve::{control_streams, ControlRequest, ControlServer, PlainControl};

use std::sync::Arc;

use onetdns_core::memory::Budget;
use onetdns_core::SnapshotCell;

use crate::metrics::Stats;

pub type ApiResponse = (&'static str, &'static str, String);

#[derive(Clone)]
pub struct AppState {
    pub stats: Stats,
    pub auth: Arc<Auth>,
    pub audit: AuditLog,
    pub controls: Arc<Controls>,

    pub readiness: Arc<std::sync::atomic::AtomicBool>,

    pub proxy: Arc<SnapshotCell<ProxyPolicy>>,

    /// Pays for each request from its first byte until it is answered.
    pub requests: Arc<Budget>,
}
