use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use onetdns_proto::{Name, RData};

use crate::client::ClientInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclDecision {
    Allow,
    Deny,
    Drop(DropReason),
}

/// Scanning traffic would bury the drop-list entries, so the two are counted apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    DropList,
    Unlisted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDecision {
    Permit,
    Throttle,
}

pub trait RateLimiter: Send + Sync {
    /// A throttle spends nothing.
    fn check(&self, client: &ClientInfo) -> RateDecision;

    /// For a query that goes on to a path that checks it again.
    fn refund(&self, client: &ClientInfo);
}

/// A throttle spends from none of them.
impl RateLimiter for [Arc<dyn RateLimiter>] {
    fn check(&self, client: &ClientInfo) -> RateDecision {
        for (index, limiter) in self.iter().enumerate() {
            if limiter.check(client) == RateDecision::Throttle {
                self[..index].iter().for_each(|spent| spent.refund(client));
                return RateDecision::Throttle;
            }
        }
        RateDecision::Permit
    }

    fn refund(&self, client: &ClientInfo) {
        self.iter().for_each(|limiter| limiter.refund(client));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BlockResponse {
    /// Default; clients give up fastest.
    #[default]
    NxDomain,

    ZeroIp,
    Refused,

    /// The name exists but has no record of that type.
    NoData,

    Custom {
        v4: Option<Ipv4Addr>,
        v6: Option<Ipv6Addr>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RewriteTarget {
    Records(Vec<RData>),

    Cname(CnameTarget),
}

impl RewriteTarget {
    pub fn ip(ip: std::net::IpAddr) -> Self {
        let rdata = match ip {
            std::net::IpAddr::V4(v4) => RData::A(v4),
            std::net::IpAddr::V6(v6) => RData::Aaaa(v6),
        };
        RewriteTarget::Records(vec![rdata])
    }

    pub fn cname(target: Name) -> Self {
        RewriteTarget::Cname(CnameTarget::Name(target))
    }
}

impl RewriteTarget {
    pub fn heap_bytes(&self) -> usize {
        match self {
            Self::Records(rdatas) => {
                onetdns_proto::heap_block(rdatas.capacity() * std::mem::size_of::<RData>())
                    + rdatas.iter().map(RData::heap_bytes).sum::<usize>()
            }
            Self::Cname(CnameTarget::Name(name) | CnameTarget::Wildcard(name)) => name.heap_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CnameTarget {
    Name(Name),
    /// RPZ's `*.suffix`: the query name with `suffix` appended.
    Wildcard(Name),
}

impl CnameTarget {
    /// None when a wildcard target makes it pass 255 octets.
    pub fn for_query(&self, qname: &Name) -> Option<Name> {
        match self {
            CnameTarget::Name(target) => Some(target.clone()),
            CnameTarget::Wildcard(suffix) => qname.replace_suffix(0, suffix),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FilterVerdict {
    /// The only verdict the wire fast path may store.
    Allow,
    Block(BlockResponse),

    Rewrite(RewriteTarget),

    /// Not a BlockResponse, or it could be picked as the default one.
    Drop,
}

impl FilterVerdict {
    pub fn heap_bytes(&self) -> usize {
        match self {
            Self::Rewrite(target) => target.heap_bytes(),
            Self::Allow | Self::Block(_) | Self::Drop => 0,
        }
    }
}

/// Declaration order is priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchStage {
    ClientPolicyDisable,

    ClientPolicyAllow,
    ClientPolicyBlock,

    RpzClientIp,
    RpzIp,
    RpzNameserver,

    ClientRuleAllow,
    ClientRuleRewrite,
    ClientRuleBlock,

    ImportantAllow,

    NoResponse,

    ImportantBlock,

    Refuse,

    NoData,

    Rewrite,

    Allow,
    RegexAllow,

    Block,
    RegexBlock,
    TypedBlock,

    DefaultAllow,
}

impl MatchStage {
    /// Stable; the dashboard reads it as is.
    pub fn as_str(self) -> &'static str {
        match self {
            MatchStage::ClientPolicyDisable => "client-policy:disable-filtering",
            MatchStage::ClientPolicyAllow => "client-policy:allow",
            MatchStage::ClientPolicyBlock => "client-policy:block",
            MatchStage::RpzClientIp => "rpz-client-ip",
            MatchStage::RpzIp => "rpz-ip",
            MatchStage::RpzNameserver => "rpz-ns",
            MatchStage::ClientRuleAllow => "client-rule:allow",
            MatchStage::ClientRuleRewrite => "client-rule:rewrite",
            MatchStage::ClientRuleBlock => "client-rule:block",
            MatchStage::ImportantAllow => "important:allow",
            MatchStage::NoResponse => "noresponse",
            MatchStage::ImportantBlock => "important:block",
            MatchStage::Refuse => "refuse",
            MatchStage::NoData => "nodata",
            MatchStage::Rewrite => "rewrite",
            MatchStage::Allow => "allow",
            MatchStage::RegexAllow => "regex:allow",
            MatchStage::Block => "block",
            MatchStage::RegexBlock => "regex:block",
            MatchStage::TypedBlock => "typed-block",
            MatchStage::DefaultAllow => "default-allow",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FilterExplanation<'a> {
    pub verdict: FilterVerdict,
    pub stage: MatchStage,

    pub matched: Option<Cow<'a, str>>,
    /// A path for file lists, a URL for subscriptions, None for rules entered directly.
    pub source: Option<&'a str>,
    pub hits: Option<&'a AtomicU64>,
}

impl FilterExplanation<'_> {
    pub fn count_hit(&self) {
        if let Some(hits) = self.hits {
            hits.fetch_add(1, Ordering::Relaxed);
        }
    }
}
