//! Control plane: REST API, dashboard, and metrics. Never blocks the data path.

pub mod api;
pub mod dnstap;
pub mod metrics;
pub mod password;
mod persist;
pub mod querylog;

#[cfg(test)]
#[global_allocator]
static ALLOCATOR: onetdns_core::test_alloc::Counting = onetdns_core::test_alloc::Counting;

pub use api::{
    adopt_credential_key, clear_acme_http01, cluster_status_without_raft, config_etag,
    credential_key, request_budget, serve_https_listener, serve_listener, set_acme_http01,
    ApiResponse, AppState, AuditLog, Auth, CertificateSource, ChangeError, ClusterWrite, Controls,
    FilterApply, HandoffSignals, ListCounts, PasswordGuesses, ProxyPolicy, Role, SavedConfig,
    SessionStore, SharedWeb, UserCred,
};
pub use dnstap::{DnstapProtocol, DnstapWriter};
pub use metrics::{
    channel, Action, AnonymizePrefixes, Metrics, PendingResponse, PersistChange, PersistOpts,
    QueryEvent, QueryName, Recorder, RecorderOpts, RequestTimer, Stats, StoreOpts, TopLists,
    Totals,
};
pub use password::{hash_password, PasswordError, MIN_PASSWORD_CHARS};
pub use querylog::{flag, Answers, EventDiag, Rcode};
