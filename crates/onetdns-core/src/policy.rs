use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use onetdns_proto::{Name, RData, RecordType};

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

pub trait AccessControl: Send + Sync {
    /// Called per query, so it must not block.
    fn check(&self, client: &ClientInfo) -> AclDecision;

    /// Transports ask before reading a query; `check` must then agree.
    fn drops(&self, ip: IpAddr) -> Option<DropReason>;

    /// The wire fast path then skips the check, so true with any rule bypasses the ACL.
    fn is_trivially_allow(&self) -> bool {
        false
    }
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

    /// Public mode requires an active one, or the server is an amplifier.
    fn is_active(&self) -> bool {
        true
    }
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

    fn is_active(&self) -> bool {
        self.iter().any(|limiter| limiter.is_active())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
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

#[derive(Debug, Clone, PartialEq)]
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

#[derive(Debug, Clone, PartialEq)]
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

#[derive(Debug, Clone)]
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
            Self::Rewrite(RewriteTarget::Records(rdatas)) => {
                onetdns_proto::heap_block(rdatas.capacity() * std::mem::size_of::<RData>())
                    + rdatas.iter().map(RData::heap_bytes).sum::<usize>()
            }
            Self::Rewrite(RewriteTarget::Cname(
                CnameTarget::Name(name) | CnameTarget::Wildcard(name),
            )) => name.heap_bytes(),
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
}

pub trait FilterEngine: Send + Sync {
    /// Called per query; implementations must not allocate.
    fn verdict(&self, name: &Name, qtype: RecordType, client: &ClientInfo) -> FilterVerdict;

    /// The default cannot know the exact stage.
    fn explain(
        &self,
        name: &Name,
        qtype: RecordType,
        client: &ClientInfo,
    ) -> FilterExplanation<'_> {
        let verdict = self.verdict(name, qtype, client);
        let stage = match &verdict {
            FilterVerdict::Allow => MatchStage::DefaultAllow,
            FilterVerdict::Block(_) => MatchStage::Block,
            FilterVerdict::Rewrite(_) => MatchStage::Rewrite,
            FilterVerdict::Drop => MatchStage::NoResponse,
        };
        FilterExplanation {
            verdict,
            stage,
            matched: None,
            source: None,
        }
    }
}
