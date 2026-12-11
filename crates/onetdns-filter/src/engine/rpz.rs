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
/// Nameserver-based RPZ rule. It covers its name and every name under it.
pub struct RpzNameRule {
    pub(crate) suffix: Name,
    pub verdict: FilterVerdict,
}

impl RpzNameRule {
    pub fn new(domain: &str, verdict: FilterVerdict) -> Option<Self> {
        let suffix = Name::from_str(domain.trim_end_matches('.')).ok()?;
        Some(Self { suffix, verdict })
    }
}

/// rpz-nsdname rule positions by lowercase name, so a nameserver looks up only its own name and
/// its parents. Of two rules on one name, the later stays.
#[derive(Debug, Default)]
pub(super) struct NsdnameIndex(HashMap<Name, usize>);

impl NsdnameIndex {
    pub(super) fn new(rules: &[RpzNameRule]) -> Self {
        Self(
            rules
                .iter()
                .enumerate()
                .map(|(at, rule)| (rule.suffix.to_ascii_lower_name().into_owned(), at))
                .collect(),
        )
    }

    /// The most specific rule covering `ns`, with how many labels its name has.
    fn most_specific(&self, ns: &Name) -> Option<(usize, usize)> {
        if self.0.is_empty() {
            return None;
        }
        let labels = ns.num_labels();
        let mut buf = [0; MAX_NAME_LEN];
        let key = ns.canonical_key_into(&mut buf);
        std::iter::successors(key, |key| parent_canonical_key(key))
            .enumerate()
            .find_map(|(dropped, key)| self.0.get(key).map(|&at| (labels - dropped, at)))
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

    /// The most specific rule wins.
    pub fn rpz_ns_verdict(
        &self,
        ns_names: &[Name],
        ns_ips: &[std::net::IpAddr],
    ) -> Option<FilterVerdict> {
        if !self.has_rpz_ns() {
            return None;
        }
        if let Some((_, at)) = ns_ips
            .iter()
            .filter_map(|ip| self.rpz_nsip_nets.longest(ip))
            .max_by_key(|(prefix, _)| *prefix)
        {
            return Some(self.parts.rpz_nsip[at].verdict.clone());
        }
        ns_names
            .iter()
            .filter_map(|name| self.rpz_nsdname.most_specific(name))
            .max_by_key(|&(labels, _)| labels)
            .map(|(_, at)| self.parts.rpz_nsdname[at].verdict.clone())
    }
}

#[cfg(test)]
mod tests;
