#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendKind {
    #[default]
    Forward,

    Recurse,

    Split,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpdateChannel {
    #[default]
    Stable,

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
pub enum AclUnlisted {
    #[default]
    Deny,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpstreamStrategy {
    #[default]
    QueryStatistics,

    UserOrder,

    RoundRobin,

    Parallel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EcsMode {
    #[default]
    Off,

    Strip,

    Send,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyExchange {
    #[default]
    PreferHybrid,

    RequireHybrid,
}

#[cfg(test)]
#[path = "../../tests/unit/settings/choices.rs"]
mod tests;
