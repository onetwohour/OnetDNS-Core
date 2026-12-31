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
pub use formats::{configured_name_key, configured_suffix, parse_hhmm};
pub use listen::{bind_overlap, dns_endpoint_conflicts, ListenAddrs};
pub use load::{decode_config, ConfigError};
pub use tls::validate_acme_request;
pub use upstream::{
    parse_oblivious_upstream_path, redact_url_credentials, ObliviousUpstreamPath, UpstreamScheme,
};
pub(crate) use upstream::{
    parse_upstream_proxy, valid_upstream_spec, DEFAULT_UPSTREAM_URLS, UPSTREAM_FORMS,
};

use std::collections::HashSet;
use std::fmt::Display;

use crate::key::{Object, Shown};
use crate::keys::{Config, KEYS};

impl Config {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.check(&mut Vec::new())
    }

    /// Settings that will not work now and risky choices: the operator decides.
    pub fn advisories(&self) -> Vec<String> {
        let mut out = Vec::new();
        let _ = self.check(&mut out);
        out
    }

    pub fn advisories_since(&self, previous: &Config) -> Vec<String> {
        let before: HashSet<String> = previous.advisories().into_iter().collect();
        let mut out = self.advisories();
        out.retain(|advisory| !before.contains(advisory));
        out
    }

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

    pub fn effective_json(&self) -> impl Display + '_ {
        Object(|out: &mut Shown| {
            for key in KEYS {
                (key.show)(self, out);
            }
            out.raw("mtls_enforced", self.tls_authenticated());
        })
    }
}

fn invalid(message: String) -> Result<(), ConfigError> {
    Err(ConfigError::Invalid(message))
}

#[cfg(test)]
#[path = "../tests/unit/settings.rs"]
mod tests;
