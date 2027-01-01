use crate::mode::Mode;
use crate::toml::Value;
use crate::value::{choose, Kind, Problem, Setting, Shown};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendKind {
    #[default]
    Forward,

    Recurse,

    Split,
}

impl BackendKind {
    pub fn forwards(self) -> bool {
        self != Self::Recurse
    }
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

macro_rules! choices {
    ($($ty:ty { $($variant:ident = $name:literal),* $(,)? })*) => {$(
        impl Setting for $ty {
            const KIND: Kind = Kind::Enum(&[$($name),*]);

            fn read(value: &Value) -> Result<Self, Problem> {
                match choose(value, &[$($name),*])? {
                    $($name => Ok(<$ty>::$variant),)*
                    _ => unreachable!("choose returns one of the names"),
                }
            }

            fn show(&self, key: &str, out: &mut Shown) {
                out.text(key, match self {
                    $(<$ty>::$variant => $name,)*
                });
            }
        }
    )*};
}

choices! {
    Mode { Personal = "personal", Public = "public" }
    BackendKind { Forward = "forward", Recurse = "recurse", Split = "split" }
    BlockResponseKind {
        Nxdomain = "nxdomain",
        ZeroIp = "zero_ip",
        Refused = "refused",
        Custom = "custom",
    }
    CookieMode { Off = "off", Lenient = "lenient", Strict = "strict" }
    AclUnlisted { Deny = "deny", Drop = "drop" }
    SplitTarget { Forward = "forward", Recurse = "recurse" }
    UpstreamStrategy {
        QueryStatistics = "query_statistics",
        UserOrder = "user_order",
        RoundRobin = "round_robin",
        Parallel = "parallel",
    }
    EcsMode { Off = "off", Strip = "strip", Send = "send" }
    UpdateChannel { Stable = "stable", Alpha = "alpha" }
    KeyExchange { PreferHybrid = "prefer_hybrid", RequireHybrid = "require_hybrid" }
}

#[cfg(test)]
#[path = "../tests/unit/choices.rs"]
mod tests;
