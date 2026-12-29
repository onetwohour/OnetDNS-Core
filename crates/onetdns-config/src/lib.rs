//! Config file parsing and validation, with our own TOML parser. Unknown keys are rejected rather
//! than ignored, so one typo cannot silently disable what was intended. Validation fails closed: a
//! dangerous combination refuses to start unless the operator explicitly accepts it.

mod key;
mod keys;
pub mod mode;
/// Per-key UI metadata the dashboard builds its settings screens from.
pub mod schema;
pub mod settings;
pub mod stamp;
pub mod toml;
pub mod units;

pub use key::{Key, Kind};
pub use keys::{Config, KEYS};
pub use mode::Mode;
pub use onetdns_core::SecretString;
pub use settings::validate_acme_request;
pub use settings::{
    bind_overlap, configured_name_key, dns_endpoint_conflicts, parse_hhmm,
    parse_oblivious_upstream_path, parse_update_rtype, redact_url_credentials, AclUnlisted,
    BackendKind, BlockResponseKind, ClientConfig, ConfigError, CookieMode, DynamicRecord, EcsMode,
    KeyExchange, ListenAddrs, LocalAnswer, LocalZone, LocalZoneKind, NotifyTarget,
    ObliviousUpstreamPath, OhttpRelay, PolicyRule, RaftPeer, Rewrite, ScheduleWindow,
    SecondaryZone, SplitTarget, StubZone, TsigKeyConfig, UpdateChannel, UpdatePolicyRule,
    UpstreamStrategy, UserConfig, ViewConfig, WasmPluginConfig, WhenDown, ZoneConfig,
    MAX_DYNAMIC_RECORD_VALUES,
};
