//! Control keys: the dashboard and API listeners, tokens, users, and the query log.

use std::net::{IpAddr, SocketAddr};

use onetdns_core::{HttpsOrigin, IpNet};

use super::load::ConfigError;
use crate::keys::Config;

/// Larger values are read as this cap rather than refused, since a released version accepted them.
const MAX_QUERYLOG_SIZE: usize = 1_000_000;
/// Below this, segments would be deleted about as fast as they fill.
const MIN_QUERYLOG_MAX_BYTES: u64 = 16 << 20;

impl Config {
    /// Entries the query log keeps in memory.
    pub fn querylog_capacity(&self) -> usize {
        self.querylog_size.clamp(1, MAX_QUERYLOG_SIZE)
    }

    /// The most the query log directory may hold.
    pub fn querylog_store_bytes(&self) -> u64 {
        self.querylog_max_bytes.max(MIN_QUERYLOG_MAX_BYTES)
    }

    #[expect(clippy::too_many_lines)]
    pub(super) fn check_control(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        for (key, value, max) in [
            (
                "anonymize_client_ip_v4_prefix",
                self.anonymize_client_ip_v4_prefix,
                31,
            ),
            (
                "anonymize_client_ip_v6_prefix",
                self.anonymize_client_ip_v6_prefix,
                64,
            ),
        ] {
            if value > max {
                return Err(ConfigError::Invalid(format!(
                    "Set `{key}` to a value from 0 to {max}"
                )));
            }
        }
        if self.querylog_size > MAX_QUERYLOG_SIZE {
            soft.push(format!(
                "`querylog_size` is above {MAX_QUERYLOG_SIZE}; the query log keeps the newest {MAX_QUERYLOG_SIZE} entries"
            ));
        }
        if self.querylog_max_bytes < MIN_QUERYLOG_MAX_BYTES {
            soft.push(format!(
                "`querylog_max_bytes` is below {MIN_QUERYLOG_MAX_BYTES}; the query log directory may hold {MIN_QUERYLOG_MAX_BYTES} bytes"
            ));
        }
        let mut admin_tokens = std::collections::HashSet::new();
        let mut readonly_tokens = std::collections::HashSet::new();
        for (field, tokens, readonly) in [
            (
                "control_token",
                std::slice::from_ref(&self.control_token),
                false,
            ),
            (
                "control_admin_tokens",
                self.control_admin_tokens.as_slice(),
                false,
            ),
            (
                "control_readonly_tokens",
                self.control_readonly_tokens.as_slice(),
                true,
            ),
        ] {
            for token in tokens.iter().filter(|token| !token.is_empty()) {
                if token.chars().count() < 24 {
                    soft.push(format!(
                        "Set the control token (`{field}`) to at least 24 characters"
                    ));
                }
                if readonly {
                    readonly_tokens.insert(token.as_str());
                } else {
                    admin_tokens.insert(token.as_str());
                }
            }
        }
        if admin_tokens.intersection(&readonly_tokens).next().is_some() {
            soft.push("The same token cannot have both administrator and read-only access".into());
        }
        if let Some(addr) = self.control_listen {
            if !addr.ip().is_loopback() {
                return Err(ConfigError::Invalid(format!(
                    "control_listen serves plain HTTP, so it can listen only on a local address; use control_listen_https to reach the dashboard from other machines: {addr}"
                )));
            }
        }
        validate_control_proxy(
            &self.control_trusted_proxies,
            &self.control_public_origins,
            &self.control_allow,
            self.control_listen_https.is_some(),
        )?;
        if self.control_listen_https.is_some() && !self.has_cert_source() {
            return Err(ConfigError::Invalid(
                "control_listen_https needs tls_cert and tls_key, or a self-signed certificate from tls_self_signed_host".into(),
            ));
        }

        for u in &self.users {
            if u.name.is_empty() {
                return Err(ConfigError::Invalid(
                    "A [[users]] entry needs a name".into(),
                ));
            }
            if u.password_hash.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "User '{}' needs a password_hash",
                    u.name
                )));
            }
            if !matches!(u.role.as_str(), "admin" | "readonly") {
                return Err(ConfigError::Invalid(format!(
                    "The role of user '{}' must be admin or readonly; got: '{}'",
                    u.name, u.role
                )));
            }
        }
        if self.users.iter().any(|u| !u.name.is_empty()) {
            let mut names: Vec<&str> = self.users.iter().map(|u| u.name.as_str()).collect();
            names.sort_unstable();
            if names.windows(2).any(|w| w[0] == w[1]) {
                return Err(ConfigError::Invalid(
                    "The same user name appears twice in [[users]]".into(),
                ));
            }
        }

        Ok(())
    }

    /// `control_listen_https` when it is also a `listen_doh` address.
    pub fn shared_dashboard_addr(&self) -> Option<SocketAddr> {
        self.control_listen_https
            .filter(|addr| self.listen_doh.contains(addr))
    }
}

/// The two keys go together; either alone does nothing. The control server listens only on
/// loopback, so the proxy connects from loopback too.
/// `https` is whether `control_listen_https` is set; it answers only at a public origin.
fn validate_control_proxy(
    proxies: &[IpNet],
    origins: &[HttpsOrigin],
    allow: &[IpNet],
    https: bool,
) -> Result<(), ConfigError> {
    if !allow.is_empty() && !https && proxies.is_empty() {
        return Err(ConfigError::Invalid(
            "control_allow needs control_listen_https or control_trusted_proxies".into(),
        ));
    }
    if origins.is_empty() && (https || !proxies.is_empty()) {
        return Err(ConfigError::Invalid(
            "Set control_public_origins to the HTTPS address the dashboard is reached at, like https://admin.example.com; control_listen_https and control_trusted_proxies answer only there".into(),
        ));
    }
    if !origins.is_empty() && proxies.is_empty() && !https {
        return Err(ConfigError::Invalid(
            "control_public_origins needs control_listen_https, or control_trusted_proxies with the address of the reverse proxy serving the dashboard".into(),
        ));
    }
    for net in proxies {
        let loopback = net.network().is_loopback()
            && match net.network() {
                IpAddr::V4(_) => net.prefix_len() >= 8,
                IpAddr::V6(_) => net.prefix_len() == 128,
            };
        if !loopback {
            return Err(ConfigError::Invalid(format!(
                "control_trusted_proxies can hold only local addresses, because the management server listens only on a local address: {net}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
