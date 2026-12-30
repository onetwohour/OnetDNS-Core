use super::*;

#[test]
fn rejects_cache_time_values_that_overflow_runtime_or_wire_ranges() {
    assert!(Config::from_toml_str("max_ttl = 4294967296\n").is_err());

    let mut config = Config::default();
    config.prefetch = true;
    config.prefetch_interval_secs = 0;
    assert!(config.validate().is_err());
}

#[test]
fn cache_settings_accept_whatever_their_types_and_the_map_hold() {
    let config = Config {
        serve_stale_secs: u64::MAX,
        serve_expired_client_timeout_ms: u64::MAX,
        cache_size: MAX_CAPACITY,
        cache_shards: usize::MAX,
        prefetch: true,
        prefetch_interval_secs: u64::MAX,
        ..Config::default()
    };
    assert!(config.validate().is_ok());

    let config = Config {
        cache_size: MAX_CAPACITY + 1,
        ..Config::default()
    };
    assert!(config.validate().is_err());
}

#[test]
fn neg_ttl_order_checked() {
    let toml = "neg_min_ttl = 100\nneg_max_ttl = 10\n";
    assert!(Config::from_toml_str(toml).is_err());
}

#[test]
fn invalid_prefetch_ttl_percentage_is_rejected_instead_of_ignored() {
    assert!(Config::from_toml_str("prefetch_ttl_pct = 0\n").is_err());
    assert!(Config::from_toml_str("prefetch_ttl_pct = 100\n").is_err());
    assert_eq!(
        Config::from_toml_str("prefetch_ttl_pct = 1\n")
            .unwrap()
            .prefetch_ttl_pct,
        1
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
