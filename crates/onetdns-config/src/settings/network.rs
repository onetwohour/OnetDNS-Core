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
mod tests {
    use super::*;

    #[test]
    /// Without the secret, anyone able to write to Redis could plant answers this server sends.
    fn shared_cache_requires_secret_and_masks_credentials() {
        let base = Config {
            cachedb_redis_host: Some("127.0.0.1".into()),
            cachedb_redis_secret: "s".repeat(32).into(),
            ..Config::default()
        };
        assert!(base.validate().is_ok());

        let mut short_secret = base.clone();
        short_secret.cachedb_redis_secret = "s".repeat(31).into();
        assert!(short_secret.validate().is_err());

        let mut without_cache = short_secret.clone();
        without_cache.cachedb_redis_host = None;
        assert!(without_cache.validate().is_ok(), "공유 캐시를 쓸 때만 요구");

        let mut username_only = base.clone();
        username_only.cachedb_redis_username = Some("dns".into());
        assert!(username_only.validate().is_err());

        let mut ca_without_tls = base.clone();
        ca_without_tls.cachedb_redis_tls_ca = Some("redis-ca.pem".into());
        assert!(ca_without_tls.validate().is_err());

        let toml = concat!(
            "cachedb_redis_host = \"127.0.0.1\"\n",
            "cachedb_redis_secret = \"shared-cache-secret-0123456789abcdef\"\n",
            "cachedb_redis_username = \"dns\"\n",
            "cachedb_redis_password = \"redis-password-secret\"\n",
            "cachedb_redis_tls = true\n",
            "cachedb_redis_tls_ca = \"redis-ca.pem\"\n",
        );
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.cachedb_redis_username.as_deref(), Some("dns"));
        assert!(cfg.cachedb_redis_tls);
        assert_eq!(
            cfg.cachedb_redis_tls_ca.as_deref(),
            Some(std::path::Path::new("redis-ca.pem"))
        );
        let json = cfg.effective_json();
        assert!(!json.contains("shared-cache-secret"), "비밀 키 마스킹");
        assert!(!json.contains("redis-password-secret"), "비밀번호 마스킹");
        assert!(json.contains("\"cachedb_redis_secret_set\":true"));
        assert!(json.contains("\"cachedb_redis_password_set\":true"));
    }

    #[test]
    fn ipset_names_ipset_refuses_are_reported() {
        for name in ["", "-exist", &"x".repeat(32)] {
            let cfg = Config::from_toml_str(&format!(
                "ipset_name_v4 = {name:?}\nipset_domains = [\"example.com\"]\n"
            ))
            .expect("이전 릴리스가 받던 값입니다");
            assert!(
                cfg.advisories()
                    .iter()
                    .any(|line| line.contains("ipset_name_v4")),
                "{name:?}"
            );
        }
        let cfg = Config::from_toml_str(
            "ipset_name_v4 = \"dns-v4\"\nipset_domains = [\"example.com\"]\n",
        )
        .unwrap();
        assert!(!cfg
            .advisories()
            .iter()
            .any(|line| line.contains("ipset_name_v4")));
    }
}
