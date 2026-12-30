mod authority;
mod cache;
mod choices;
mod cluster;
mod control;
mod dhcp;
mod dnssec;
mod entries;
mod filtering;
mod formats;
mod listen;
mod load;
mod nested;
mod network;
mod query;
mod recursion;
mod security;
#[cfg(test)]
#[path = "../tests/unit/settings/testing.rs"]
mod testing;
mod tls;
mod upstream;

pub use authority::parse_update_rtype;
pub use choices::{
    AclUnlisted, BackendKind, BlockResponseKind, CookieMode, EcsMode, KeyExchange, SplitTarget,
    UpdateChannel, UpstreamStrategy,
};
pub use cluster::RaftPeer;
pub(crate) use entries::WASM_FAIL_MODE_VALUES;
pub use entries::{
    ClientConfig, DynamicRecord, LocalAnswer, LocalZone, LocalZoneKind, NotifyTarget, OhttpRelay,
    PolicyRule, Rewrite, ScheduleWindow, SecondaryZone, StubZone, TsigKeyConfig, UpdatePolicyRule,
    UserConfig, ViewConfig, WasmPluginConfig, WhenDown, ZoneConfig,
};
pub(crate) use formats::valid_dns_name;
pub use formats::{configured_name_key, parse_hhmm};
pub use listen::{bind_overlap, dns_endpoint_conflicts, ListenAddrs};
pub use load::{decode_config, ConfigError};
pub use tls::validate_acme_request;
pub use upstream::{parse_oblivious_upstream_path, redact_url_credentials, ObliviousUpstreamPath};
pub(crate) use upstream::{parse_upstream_proxy, valid_upstream_spec, DEFAULT_UPSTREAM_URLS};

use std::collections::HashSet;

use crate::key::Shown;
use crate::keys::{Config, KEYS};

impl Config {
    /// Checks relations between values; formats were checked while parsing. Fails closed: not
    /// starting beats running with a dangerous config.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.check(&mut Vec::new())
    }

    /// Settings that will not work under current conditions, and risky choices. Not refused: the
    /// operator decides. Logged when a generation starts and printed by `check`.
    pub fn advisories(&self) -> Vec<String> {
        let mut out = Vec::new();
        let _ = self.check(&mut out);
        out
    }

    /// The advisories this config has and `previous` did not: what a change brought.
    pub fn advisories_since(&self, previous: &Config) -> Vec<String> {
        let before: HashSet<String> = previous.advisories().into_iter().collect();
        let mut out = self.advisories();
        out.retain(|advisory| !before.contains(advisory));
        out
    }

    /// Refuses only values that are wrong in themselves; settings that will not work under current
    /// conditions go to `soft`.
    fn check(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        self.check_listen(soft)?;
        self.check_upstream(soft)?;
        self.check_cache(soft)?;
        self.check_query()?;
        self.check_recursion(soft)?;
        self.check_filtering(soft)?;
        self.check_security(soft)?;
        self.check_dnssec(soft)?;
        self.check_tls(soft)?;
        self.check_authority(soft)?;
        self.check_dhcp(soft)?;
        self.check_network(soft)?;
        self.check_cluster()?;
        self.check_control(soft)?;
        Ok(())
    }

    /// Secrets are masked.
    pub fn effective_json(&self) -> String {
        let mut out = Shown::default();
        for key in KEYS {
            (key.show)(self, &mut out);
        }
        out.raw("mtls_enforced", self.tls_authenticated());
        out.finish()
    }
}

fn invalid(message: String) -> Result<(), ConfigError> {
    Err(ConfigError::Invalid(message))
}

#[cfg(test)]
#[path = "../tests/unit/settings.rs"]
mod tests;
