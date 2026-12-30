//! Cache keys: TTL bounds, serve-stale, and prefetch.

use onetdns_core::bounded_map::MAX_CAPACITY;

use super::load::ConfigError;
use crate::keys::Config;

impl Config {
    pub(super) fn check_cache(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        if self.min_ttl > self.max_ttl {
            return Err(ConfigError::Invalid(
                "The minimum TTL cannot be greater than the maximum TTL".into(),
            ));
        }
        if self.prefetch && self.prefetch_interval_secs == 0 {
            return Err(ConfigError::Invalid(
                "With prefetch on, set `prefetch_interval_secs` to at least 1 second".into(),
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
        if !(1..=99).contains(&self.prefetch_ttl_pct) {
            return Err(ConfigError::Invalid(
                "Set `prefetch_ttl_pct` between 1 and 99".into(),
            ));
        }
        if self.neg_min_ttl > self.neg_max_ttl {
            return Err(ConfigError::Invalid(
                "The minimum negative-response TTL cannot be greater than the maximum negative-response TTL".into(),
            ));
        }

        if self.cache_size > MAX_CAPACITY {
            return Err(ConfigError::Invalid(format!(
                "Set `cache_size` to at most {MAX_CAPACITY}"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/settings/cache.rs"]
mod tests;
