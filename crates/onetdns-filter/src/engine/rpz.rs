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

use super::client::FilterClient;
use super::name::{normalize_into, MAX_NAME};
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

impl<'e> FilterClient<'e, '_> {
    /// The rule the answer addresses `ips` trigger for this client's query for `name`. RPZ ranks
    /// a trigger on the client's address or on the query name above it, and none applies to a
    /// client whose filtering is off.
    pub fn rpz_ip_verdict(
        &self,
        name: &Name,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> Option<&'e FilterVerdict> {
        let engine = self.engine;
        let rule = engine.answer_rule(ips)?;
        let outranked = self.policy.is_some_and(|policy| policy.disable_filtering)
            || engine.rpz_client_ip_nets.longest(&self.source_ip).is_some()
            || engine.has_qname_trigger(name);
        (!outranked).then_some(rule)
    }
}

impl BlockEngine {
    pub fn has_rpz_ip(&self) -> bool {
        !self.parts.rpz_ip.is_empty()
    }

    pub fn has_rpz_ns(&self) -> bool {
        !self.parts.rpz_nsdname.is_empty() || !self.parts.rpz_nsip.is_empty()
    }

    /// The rule the nameservers met while resolving `name` trigger. RPZ ranks a trigger on the
    /// query name or on an answer address in `answer_ips` above it.
    pub fn rpz_ns_verdict(
        &self,
        name: &Name,
        ns_names: &[Name],
        ns_ips: &[IpAddr],
        answer_ips: impl IntoIterator<Item = IpAddr>,
    ) -> Option<FilterVerdict> {
        let rule = self.nameserver_rule(ns_names, ns_ips)?;
        let outranked = self.answer_rule(answer_ips).is_some() || self.has_qname_trigger(name);
        (!outranked).then(|| rule.clone())
    }

    fn answer_rule(&self, ips: impl IntoIterator<Item = IpAddr>) -> Option<&FilterVerdict> {
        if !self.has_rpz_ip() {
            return None;
        }
        address_trigger(&self.rpz_ip_nets, ips).map(|at| &self.parts.rpz_ip[at].verdict)
    }

    /// RPZ precedence: a name rule beats an address rule. Of the nameservers whose names trigger a
    /// rule, the one last in DNSSEC canonical order decides.
    fn nameserver_rule(&self, ns_names: &[Name], ns_ips: &[IpAddr]) -> Option<&FilterVerdict> {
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
        by_name.or_else(by_address)
    }

    fn has_qname_trigger(&self, name: &Name) -> bool {
        if self.parts.rpz_qnames.is_empty() {
            return false;
        }
        let mut buf = [0; MAX_NAME];
        normalize_into(name, &mut buf)
            .is_some_and(|key| self.parts.rpz_qnames.lookup(&key).is_some())
    }
}

/// The rule in `nets` the addresses `ips` trigger. RPZ precedence: the longest prefix, an IPv4 one
/// counted inside IPv4-mapped IPv6, then the rule that matches the smallest address.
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
