//! Response policy zone rules on query names, addresses, and nameservers.

mod qname;

pub use qname::RpzQnames;
pub(super) use qname::RpzTrigger;

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::IpAddr;

use onetdns_core::{FilterVerdict, IpNet, NetIndex};
use onetdns_proto::name::{parent_canonical_key, MAX_NAME_LEN};
use onetdns_proto::Name;

use super::BlockEngine;

#[derive(Debug, Clone)]
pub struct RpzIpRule {
    pub net: IpNet,
    pub verdict: FilterVerdict,
    /// Shown to identify the rule.
    pub display: Box<str>,
}

impl RpzIpRule {
    pub fn new(net: IpNet, verdict: FilterVerdict) -> Self {
        let display = net.to_string().into_boxed_str();
        Self {
            net,
            verdict,
            display,
        }
    }
}

#[derive(Debug, Clone)]
/// rpz-nsdname rule. It matches the nameserver `name` itself, or with `subdomains` (a `*.` owner)
/// only the names under it.
pub struct RpzNameRule {
    pub(crate) name: Name,
    pub(crate) subdomains: bool,
    pub verdict: FilterVerdict,
}

impl RpzNameRule {
    pub fn new(domain: &str, subdomains: bool, verdict: FilterVerdict) -> Option<Self> {
        let name = Name::from_str(domain.trim_end_matches('.')).ok()?;
        Some(Self {
            name,
            subdomains,
            verdict,
        })
    }
}

/// rpz-nsdname rule positions by lowercase name, so a nameserver looks up only its own name and
/// its parents. Of two rules on one owner, the later stays.
#[derive(Debug, Default)]
pub(super) struct NsdnameIndex {
    exact: HashMap<Name, usize>,
    /// By the name after `*.`.
    wildcard: HashMap<Name, usize>,
}

impl NsdnameIndex {
    pub(super) fn new(rules: &[RpzNameRule]) -> Self {
        let mut index = Self::default();
        for (at, rule) in rules.iter().enumerate() {
            let names = if rule.subdomains {
                &mut index.wildcard
            } else {
                &mut index.exact
            };
            names.insert(rule.name.to_ascii_lower_name().into_owned(), at);
        }
        index
    }

    /// The rule `ns` triggers: an exact owner first, then the nearest `*.` owner above it.
    fn triggered(&self, ns: &Name) -> Option<usize> {
        if self.exact.is_empty() && self.wildcard.is_empty() {
            return None;
        }
        let mut buf = [0; MAX_NAME_LEN];
        let key = ns.canonical_key_into(&mut buf)?;
        let found = self.exact.get(key).or_else(|| {
            std::iter::successors(parent_canonical_key(key), |key| parent_canonical_key(key))
                .find_map(|parent| self.wildcard.get(parent))
        });
        found.copied()
    }
}

impl BlockEngine {
    pub fn has_rpz_ip(&self) -> bool {
        !self.parts.rpz_ip.is_empty()
    }

    /// The rule the answer addresses `ips` trigger. RPZ precedence: the longest prefix, an IPv4 one
    /// counted inside IPv4-mapped IPv6, then the rule that matches the smallest address.
    pub fn rpz_ip_verdict(&self, ips: impl IntoIterator<Item = IpAddr>) -> Option<&FilterVerdict> {
        address_trigger(&self.rpz_ip_nets, ips).map(|at| &self.parts.rpz_ip[at].verdict)
    }

    pub fn has_rpz_ns(&self) -> bool {
        !self.parts.rpz_nsdname.is_empty() || !self.parts.rpz_nsip.is_empty()
    }

    /// RPZ precedence: a name rule beats an address rule. Of the nameservers whose names trigger a
    /// rule, the one last in DNSSEC canonical order decides; address rules are chosen as
    /// [`Self::rpz_ip_verdict`] chooses them.
    pub fn rpz_ns_verdict(&self, ns_names: &[Name], ns_ips: &[IpAddr]) -> Option<FilterVerdict> {
        if !self.has_rpz_ns() {
            return None;
        }
        let by_name = ns_names
            .iter()
            .filter_map(|ns| Some((ns, self.rpz_nsdname.triggered(ns)?)))
            .max_by(|(a, _), (b, _)| a.canonical_cmp(b))
            .map(|(_, at)| &self.parts.rpz_nsdname[at].verdict);
        let by_address = || {
            address_trigger(&self.rpz_nsip_nets, ns_ips.iter().copied())
                .map(|at| &self.parts.rpz_nsip[at].verdict)
        };
        by_name.or_else(by_address).cloned()
    }
}

/// The position of the rule [`BlockEngine::rpz_ip_verdict`] describes.
fn address_trigger(nets: &NetIndex, ips: impl IntoIterator<Item = IpAddr>) -> Option<usize> {
    ips.into_iter()
        .filter_map(|ip| {
            let (prefix, at) = nets.longest(&ip)?;
            let (prefix, address) = match ip {
                IpAddr::V4(v4) => (prefix + 96, v4.to_ipv6_mapped()),
                IpAddr::V6(v6) => (prefix, v6),
            };
            Some(((prefix, Reverse(address)), at))
        })
        .max_by_key(|&(order, _)| order)
        .map(|(_, at)| at)
}

#[cfg(test)]
mod tests;
