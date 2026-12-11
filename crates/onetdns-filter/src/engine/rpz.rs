//! Response policy zone rules on addresses and nameservers.

use std::collections::HashMap;

use onetdns_core::{FilterVerdict, IpNet};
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

    pub fn rpz_ip_verdict(&self, ip: std::net::IpAddr) -> Option<&FilterVerdict> {
        self.rpz_ip_nets
            .longest(&ip)
            .map(|(_, at)| &self.parts.rpz_ip[at].verdict)
    }

    pub fn has_rpz_ns(&self) -> bool {
        !self.parts.rpz_nsdname.is_empty() || !self.parts.rpz_nsip.is_empty()
    }

    /// RPZ precedence: a name rule beats an address rule. Of the nameservers whose names trigger a
    /// rule, the one last in DNSSEC canonical order decides; of address rules, the longest prefix.
    pub fn rpz_ns_verdict(
        &self,
        ns_names: &[Name],
        ns_ips: &[std::net::IpAddr],
    ) -> Option<FilterVerdict> {
        if !self.has_rpz_ns() {
            return None;
        }
        let by_name = ns_names
            .iter()
            .filter_map(|ns| Some((ns, self.rpz_nsdname.triggered(ns)?)))
            .max_by(|(a, _), (b, _)| a.canonical_cmp(b))
            .map(|(_, at)| &self.parts.rpz_nsdname[at].verdict);
        let by_address = || {
            ns_ips
                .iter()
                .filter_map(|ip| self.rpz_nsip_nets.longest(ip))
                .max_by_key(|&(prefix, _)| prefix)
                .map(|(_, at)| &self.parts.rpz_nsip[at].verdict)
        };
        by_name.or_else(by_address).cloned()
    }
}

#[cfg(test)]
mod tests;
