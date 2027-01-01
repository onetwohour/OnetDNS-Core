mod admission;
mod answer;
mod audit;
mod auth;
mod body;
mod caller;
mod connection;
pub mod controls;
mod failures;
mod guesses;
mod halt;
mod head;
mod http;
mod live;
mod login;
mod openapi;
mod precondition;
mod public;
mod reads;
mod request;
mod response;
mod route;
mod serve;
mod stats;
#[cfg(test)]
#[path = "../tests/unit/api/testing.rs"]
mod testing;
mod websocket;

pub use crate::api::connection::{control_streams, PlainControl};
pub use crate::api::public::{clear_acme_http01, set_acme_http01};
pub use crate::api::request::control_mutation_lock;
pub use crate::api::response::Response;
pub use admission::request_budget;
pub use audit::AuditLog;
pub use auth::{
    adopt_credential_key, credential_key, Auth, Role, SessionCheckpoint, SessionStore, UserCred,
};
pub use caller::ProxyPolicy;
pub use connection::ControlConnection;
pub use controls::{cluster_status_without_raft, Controls, FilterApply, ListCounts};
pub use guesses::PasswordGuesses;
pub use precondition::config_etag;
pub use serve::{ControlRequest, ControlServer};

use std::sync::Arc;

use onetdns_core::memory::Budget;
use onetdns_core::SnapshotCell;

use crate::recording::Stats;

pub type ApiResponse = (&'static str, &'static str, String);

#[derive(Clone)]
pub struct AppState {
    pub stats: Stats,
    pub auth: Arc<Auth>,
    pub audit: AuditLog,
    pub controls: Arc<dyn Controls>,

    pub readiness: Arc<std::sync::atomic::AtomicBool>,

    pub proxy: Arc<SnapshotCell<ProxyPolicy>>,

    /// Pays for each request from its first byte until it is answered.
    pub requests: Arc<Budget>,
}
