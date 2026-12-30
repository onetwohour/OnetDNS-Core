//! Security keys: access lists, rate limits, cookies, rebinding protection, identity answers, and
//! the account the server runs as.

use onetdns_core::canonical_client_id;
use onetdns_core::mac::parse_mac;
use onetdns_core::token::is_token_identity;

use super::choices::AclUnlisted;
use super::formats::{valid_client_id, valid_dns_name, TOKEN_IDENTITY_HINT};
use super::load::ConfigError;
use crate::keys::Config;

impl Config {
    pub(super) fn check_security(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        if self.cookies.is_strict() && self.do_udp && !self.do_tcp && !self.listen.is_empty() {
            soft.push("`cookies = \"strict\"` sends UDP queries without a cookie to TCP, but `do_tcp` is off, so clients that send no cookie get no answer on `listen`; turn on `do_tcp` or set `cookies = \"lenient\"`".into());
        }
        match (self.run_as_user.as_deref(), self.run_as_group.as_deref()) {
            (None, Some(_)) => {
                soft.push("`run_as_group` also needs `run_as_user`".into());
            }
            (Some(user), group) => {
                let user = user.trim();
                if user.is_empty() {
                    return Err(ConfigError::Invalid(
                        "Set `run_as_user` to the user that should run the server".into(),
                    ));
                }
                if user.eq_ignore_ascii_case("root") || user.parse::<u32>() == Ok(0) {
                    return Err(ConfigError::Invalid(
                        "Set `run_as_user` to a user other than root".into(),
                    ));
                }
                if let Some(group) = group {
                    let group = group.trim();
                    if group.is_empty() {
                        return Err(ConfigError::Invalid(
                            "Set `run_as_group` to the group that should run the server".into(),
                        ));
                    }
                    if group.eq_ignore_ascii_case("root") || group.parse::<u32>() == Ok(0) {
                        return Err(ConfigError::Invalid(
                            "Set `run_as_group` to a group other than root".into(),
                        ));
                    }
                }
                if !cfg!(target_os = "linux") {
                    soft.push("`run_as_user` and `run_as_group` work only on Linux; on this operating system the server keeps running as the current account".into());
                }
            }
            (None, None) => {}
        }
        for (key, ids) in [
            ("acl_allow_ids", &self.acl_allow_ids),
            ("acl_deny_ids", &self.acl_deny_ids),
        ] {
            if let Some(at) = ids.iter().position(|id| !valid_client_id(id)) {
                return Err(ConfigError::Invalid(format!(
                    "{key}[{at}]: expected {TOKEN_IDENTITY_HINT}"
                )));
            }
        }
        if let Some(mac) = self.acl_allow_ids.iter().find(|id| parse_mac(id).is_some()) {
            soft.push(format!("`acl_allow_ids` has the MAC address '{mac}', which allows no client: anyone on the network can forge one"));
        }
        if let Some((key, id)) = self.tokens_no_client_lists() {
            soft.push(format!("`{key}` has the token identity '{id}', which no client lists; the server refuses a token until a client entry lists it"));
        }
        if self.acl_unlisted == AclUnlisted::Drop && self.acl_default_allow() {
            soft.push("`acl_unlisted = \"drop\"` applies to clients outside `acl_allow` and `acl_allow_ids`; both are empty, so every client is allowed and nothing is dropped".into());
        }
        for name in &self.rebind_allow {
            let trimmed = name.trim();
            if !valid_dns_name(trimmed.strip_prefix("*.").unwrap_or(trimmed)) {
                return Err(ConfigError::Invalid(format!(
                    "'{name}' in rebind_allow is not a valid DNS name"
                )));
            }
        }
        for (key, value) in [
            ("nsid", &self.nsid),
            ("identity", &self.identity),
            ("version", &self.version),
        ] {
            if value.as_ref().is_some_and(|text| text.len() > 255) {
                return Err(ConfigError::Invalid(format!(
                    "{key} cannot exceed 255 bytes; the server name and version are sent in a single TXT string"
                )));
            }
        }
        if !(1..=127).contains(&self.name_ratelimit_labels) {
            return Err(ConfigError::Invalid(
                "name_ratelimit_labels must be between 1 and 127".into(),
            ));
        }
        if self.rate_limit_burst != 0 && self.rate_limit_burst < self.rate_limit_per_sec {
            return Err(ConfigError::Invalid(
                "The burst allowance cannot be smaller than the per-second rate".into(),
            ));
        }

        Ok(())
    }

    /// A token identity that `acl_allow_ids` or a view lists and no client entry does, so the rule
    /// never applies.
    fn tokens_no_client_lists(&self) -> Option<(&'static str, String)> {
        let listed: Vec<String> = self
            .clients
            .iter()
            .flat_map(|client| &client.client_ids)
            .map(|id| canonical_client_id(id))
            .collect();
        let allowed = self.acl_allow_ids.iter().map(|id| ("acl_allow_ids", id));
        let viewed = self
            .views
            .iter()
            .flat_map(|view| view.clients.iter().map(|id| ("views", id)));
        allowed
            .chain(viewed)
            .map(|(key, id)| (key, canonical_client_id(id)))
            .find(|(_, id)| is_token_identity(id) && !listed.contains(id))
    }

    pub fn acl_default_allow(&self) -> bool {
        self.acl_allow.is_empty() && self.acl_allow_ids.is_empty()
    }

    /// `None` when there is no allow list and every client is accepted; `acl_unlisted` has no
    /// effect then.
    pub fn acl_unlisted_effect(&self) -> Option<AclUnlisted> {
        (!self.acl_default_allow()).then_some(self.acl_unlisted)
    }

    /// Amplification and reflection need a listener other hosts can reach.
    pub fn reachable_from_other_hosts(&self) -> bool {
        [
            &self.listen,
            &self.listen_dot,
            &self.listen_doh,
            &self.listen_doq,
            &self.listen_doh3,
            &self.listen_dnscrypt,
        ]
        .into_iter()
        .flatten()
        .any(|addr| !addr.ip().is_loopback())
    }

    /// Judged by actual exposure, not the mode name: reachable from other hosts with an empty allow
    /// list is an open resolver even in Personal mode. Rate limits are the operator's choice, so
    /// this does not refuse to start; the warnings are logged at every start.
    pub fn open_resolver_warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.reachable_from_other_hosts() && self.acl_default_allow() {
            if self.rate_limit_per_sec == 0 || self.rate_limit_burst == 0 {
                out.push(
                    "This server is reachable from other hosts and accepts queries from every source with no per-client rate limit. It could be abused for DNS amplification and reflection attacks; set rate_limit_per_sec and rate_limit_burst.".into(),
                );
            }
            out.push(
                "This server is reachable from other hosts and accepts requests from every source address. Set acl_allow to only the address ranges you actually serve.".into(),
            );
        }
        out
    }
}

#[cfg(test)]
#[path = "../../tests/unit/settings/security.rs"]
mod tests;
