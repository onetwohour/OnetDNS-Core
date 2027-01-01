use super::*;
use crate::keys::Config;

#[test]
fn cookie_default_and_explicit_modes_are_distinct() {
    assert_eq!(
        Config::from_toml_str("").unwrap().cookies,
        CookieMode::Lenient
    );
    assert_eq!(
        Config::from_toml_str("cookies = \"off\"\n")
            .unwrap()
            .cookies,
        CookieMode::Off
    );
    assert_eq!(
        Config::from_toml_str("cookies = \"strict\"\n")
            .unwrap()
            .cookies,
        CookieMode::Strict
    );
}

#[test]
fn update_channel_defaults_to_stable() {
    assert_eq!(Config::default().update_channel, UpdateChannel::Stable);
    let cfg = Config::from_toml_str("update_channel = \"alpha\"\n").expect("alpha");
    assert_eq!(cfg.update_channel, UpdateChannel::Alpha);
}

#[test]
fn upstream_strategy_values() {
    for (text, strategy) in [
        ("parallel", UpstreamStrategy::Parallel),
        ("user_order", UpstreamStrategy::UserOrder),
        ("round_robin", UpstreamStrategy::RoundRobin),
        ("query_statistics", UpstreamStrategy::QueryStatistics),
    ] {
        let config = Config::from_toml_str(&format!("upstream_strategy = \"{text}\"\n")).unwrap();
        assert_eq!(config.upstream_strategy, strategy);
    }
    assert!(Config::from_toml_str("upstream_strategy = \"???\"\n").is_err());
}

#[test]
fn a_split_backend_forwards_too() {
    use BackendKind::*;
    let forwards = [Forward, Split, Recurse].map(BackendKind::forwards);
    assert_eq!(forwards, [true, true, false]);
}
