//! Cache keys: TTL bounds, serve-stale, and prefetch.

use super::load::ConfigError;
use crate::keys::Config;

impl Config {
    pub(super) fn check_cache(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        if self.min_ttl > self.max_ttl {
            return Err(ConfigError::Invalid(
                "The minimum TTL cannot be greater than the maximum TTL".into(),
            ));
        }
        if self.serve_stale_secs > 31_536_000 {
            return Err(ConfigError::Invalid(
                "Set `serve_stale_secs` to at most 31,536,000 seconds (1 year)".into(),
            ));
        }
        if self.serve_expired_client_timeout_ms > 3_600_000 {
            return Err(ConfigError::Invalid(
                "Set `serve_expired_client_timeout_ms` to at most 3,600,000 milliseconds (1 hour)"
                    .into(),
            ));
        }
        if self.prefetch && !(1..=3_600).contains(&self.prefetch_interval_secs) {
            return Err(ConfigError::Invalid(
                "With prefetch on, set `prefetch_interval_secs` between 1 and 3,600 seconds".into(),
            ));
        }
        let response_cache_available =
            self.cache_enabled && self.max_ttl > 0 && self.cache_size > 0;
        if self.prefetch && !response_cache_available {
            soft.push("`prefetch` needs an enabled response cache with a TTL above 0".into());
        }
        if self.serve_stale_secs > 0 && !response_cache_available {
            soft.push(
                "`serve_stale_secs` needs an enabled response cache with a TTL above 0".into(),
            );
        }
        if !(10..=99).contains(&self.prefetch_ttl_pct) {
            return Err(ConfigError::Invalid(
                "Set `prefetch_ttl_pct` between 10 and 99".into(),
            ));
        }
        if self.neg_min_ttl > self.neg_max_ttl {
            return Err(ConfigError::Invalid(
                "The minimum negative-response TTL cannot be greater than the maximum negative-response TTL".into(),
            ));
        }

        if self.cache_size > 10_000_000 {
            return Err(ConfigError::Invalid(
                "Set `cache_size` to at most 10,000,000".into(),
            ));
        }

        if self.cache_shards > 4096 {
            return Err(ConfigError::Invalid(
                "Set `cache_shards` to at most 4,096".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_cache_time_values_that_overflow_runtime_or_wire_ranges() {
        assert!(Config::from_toml_str("max_ttl = 4294967296\n").is_err());

        let mut config = Config::default();
        config.serve_stale_secs = 31_536_001;
        assert!(config.validate().is_err());

        config = Config::default();
        config.serve_expired_client_timeout_ms = 3_600_001;
        assert!(config.validate().is_err());

        config = Config::default();
        config.prefetch = true;
        config.prefetch_interval_secs = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn neg_ttl_order_checked() {
        let toml = "neg_min_ttl = 100\nneg_max_ttl = 10\n";
        assert!(Config::from_toml_str(toml).is_err());
    }

    #[test]
    fn invalid_prefetch_ttl_percentage_is_rejected_instead_of_ignored() {
        assert!(Config::from_toml_str("prefetch_ttl_pct = 9\n").is_err());
        assert!(Config::from_toml_str("prefetch_ttl_pct = 100\n").is_err());
        assert_eq!(
            Config::from_toml_str("prefetch_ttl_pct = 10\n")
                .unwrap()
                .prefetch_ttl_pct,
            10
        );
    }

    #[test]
    /// Without a cache there is nothing to prefetch.
    fn prefetch_requires_an_enabled_nonzero_response_cache() {
        let mut disabled = Config {
            prefetch: true,
            cache_enabled: false,
            ..Config::default()
        };
        assert!(!disabled.advisories().is_empty());

        disabled.cache_enabled = true;
        disabled.min_ttl = 0;
        disabled.max_ttl = 0;
        assert!(!disabled.advisories().is_empty());

        disabled.max_ttl = 60;
        disabled.cache_size = 0;
        assert!(!disabled.advisories().is_empty());

        disabled.cache_size = 16;
        assert!(disabled.validate().is_ok());
    }

    #[test]
    fn serve_stale_requires_an_enabled_nonzero_response_cache() {
        let mut disabled = Config {
            serve_stale_secs: 60,
            cache_enabled: false,
            ..Config::default()
        };
        assert!(!disabled.advisories().is_empty());

        disabled.cache_enabled = true;
        disabled.min_ttl = 0;
        disabled.max_ttl = 0;
        assert!(!disabled.advisories().is_empty());

        disabled.max_ttl = 60;
        disabled.cache_size = 0;
        assert!(!disabled.advisories().is_empty());

        disabled.cache_size = 16;
        assert!(disabled.validate().is_ok());
    }
}
