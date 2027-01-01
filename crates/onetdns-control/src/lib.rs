mod action;
mod anonymize;
pub mod api;
pub mod dnstap;
mod metrics;
pub mod password;
mod persist;
pub mod querylog;
mod recording;

pub use action::Action;
pub use anonymize::AnonymizePrefixes;
pub use api::{
    adopt_credential_key, clear_acme_http01, cluster_status_without_raft, config_etag,
    control_streams, controls, credential_key, request_budget, set_acme_http01, ApiResponse,
    AppState, AuditLog, Auth, ControlConnection, ControlRequest, ControlServer, Controls,
    FilterApply, ListCounts, PasswordGuesses, PlainControl, ProxyPolicy, Response, Role,
    SessionStore, UserCred,
};
pub use dnstap::{DnstapProtocol, DnstapWriter};
pub use metrics::{Metrics, TopLists, Totals};
pub use password::{hash_password, PasswordError, MIN_PASSWORD_CHARS};
pub use querylog::{flag, Answers, EventDiag, QueryEvent, Rcode};
pub use recording::{
    channel, PersistChange, PersistOpts, QueryName, QueryRecord, Recorder, RecorderOpts, Stats,
    StoreOpts,
};

#[cfg(test)]
#[path = "../tests/unit/testing.rs"]
mod testing;
