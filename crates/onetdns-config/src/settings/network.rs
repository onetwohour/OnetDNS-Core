//! Network keys: ipset sets and the shared Redis cache.

use super::load::ConfigError;
use crate::keys::Config;

impl Config {
    pub(super) fn check_network(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        for (key, name) in [
            ("ipset_name_v4", &self.ipset_name_v4),
            ("ipset_name_v6", &self.ipset_name_v6),
        ] {
            if let Some(name) = name {
                // ipset refuses longer names and reads a leading `-` as an option.
                if name.is_empty() || name.len() > 31 || name.starts_with('-') {
                    soft.push(format!(
                        "`{key}` must be a set name of 1 to 31 bytes that does not start with `-`; ipset refuses {name:?}, so no addresses are added"
                    ));
                }
            }
        }
        let ipset_named = self.ipset_name_v4.is_some() || self.ipset_name_v6.is_some();
        if ipset_named == self.ipset_domains.is_empty() {
            soft.push(
                "ipset needs `ipset_name_v4` or `ipset_name_v6` together with `ipset_domains`"
                    .into(),
            );
        } else if ipset_named && !cfg!(target_os = "linux") {
            soft.push("ipset works only on Linux; on this operating system answer addresses are not added to address sets".into());
        }
        if self.cachedb_redis_port == 0 {
            return Err(ConfigError::Invalid(
                "cachedb_redis_port must be between 1 and 65535".into(),
            ));
        }
        if self.cachedb_redis_host.is_some() && self.cachedb_redis_secret.len() < 32 {
            return Err(ConfigError::Invalid(
                "With a shared Redis cache, set `cachedb_redis_secret` to at least 32 bytes".into(),
            ));
        }
        if self.cachedb_redis_username.is_some() && self.cachedb_redis_password.is_none() {
            return Err(ConfigError::Invalid(
                "Set `cachedb_redis_password` together with `cachedb_redis_username`".into(),
            ));
        }
        if self.cachedb_redis_tls_ca.is_some() && !self.cachedb_redis_tls {
            return Err(ConfigError::Invalid(
                "Set `cachedb_redis_tls = true` to use `cachedb_redis_tls_ca`".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/settings/network.rs"]
mod tests;
