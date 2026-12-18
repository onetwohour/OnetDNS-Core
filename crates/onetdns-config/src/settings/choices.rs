//! Keys that take one of a fixed set of names.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
/// Forward, recurse, or split by name.
pub enum BackendKind {
    #[default]
    Forward,

    /// Follows referrals from the root.
    Recurse,

    /// Forwards or recurses by name.
    Split,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
/// Which releases an update check offers.
pub enum UpdateChannel {
    #[default]
    Stable,

    /// Pre-releases as well as stable releases.
    Alpha,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Alpha => "alpha",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SplitTarget {
    #[default]
    Forward,
    Recurse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockResponseKind {
    #[default]
    Nxdomain,
    ZeroIp,
    Refused,

    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CookieMode {
    Off,

    #[default]
    Lenient,

    Strict,
}

impl CookieMode {
    pub fn is_enabled(self) -> bool {
        !matches!(self, CookieMode::Off)
    }
    pub fn is_strict(self) -> bool {
        matches!(self, CookieMode::Strict)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
/// Applies only with an allow list; without one, every client is accepted.
pub enum AclUnlisted {
    #[default]
    Deny,
    /// Reveals nothing, not even that a server is there.
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpstreamStrategy {
    #[default]
    /// Prefers upstreams with better statistics.
    QueryStatistics,

    UserOrder,

    RoundRobin,

    /// Asks several at once and uses the first answer.
    Parallel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EcsMode {
    #[default]
    Off,

    /// Removes client subnet options that came with the query.
    Strip,

    Send,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
/// Which key exchanges a TLS connection may settle on.
pub enum KeyExchange {
    /// A post-quantum hybrid when the peer has one, else a classical key exchange.
    #[default]
    PreferHybrid,

    /// A post-quantum hybrid over TLS 1.3 or no connection.
    RequireHybrid,
}

#[cfg(test)]
mod tests {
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
            let config =
                Config::from_toml_str(&format!("upstream_strategy = \"{text}\"\n")).unwrap();
            assert_eq!(config.upstream_strategy, strategy);
        }
        assert!(Config::from_toml_str("upstream_strategy = \"???\"\n").is_err());
    }
}
