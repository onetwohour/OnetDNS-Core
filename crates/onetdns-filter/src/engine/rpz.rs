mod names;

pub use names::RpzNames;
pub(super) use names::RpzTrigger;

use std::cmp::Reverse;
use std::net::IpAddr;

use onetdns_core::{FilterVerdict, IpNet, NetIndex};
use onetdns_proto::{heap_block, Name};

use super::client::FilterClient;
use super::BlockEngine;
use crate::names::NameKey;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RpzAction {
    pub(crate) zone: u32,
    pub(crate) verdict: FilterVerdict,
}

#[derive(Debug, Clone)]
pub struct RpzIpRule {
    pub net: IpNet,
    pub verdict: FilterVerdict,
    pub display: Box<str>,
    pub(crate) zone: u32,
}

impl RpzIpRule {
    pub fn new(net: IpNet, verdict: FilterVerdict, zone: u32) -> Self {
        let display = net.to_string().into_boxed_str();
        Self {
            net,
            verdict,
            display,
            zone,
        }
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        NetIndex::MOST_BYTES_A_NET + heap_block(self.display.len()) + self.verdict.heap_bytes()
    }
}

impl<'e> FilterClient<'e, '_> {
    pub fn rpz_ip_verdict(
        &self,
        name: &Name,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> Option<&'e FilterVerdict> {
        let rule = self.engine.answer_rule(ips)?;
        (!self.answer_rules_outranked(name)).then_some(rule)
    }

    pub fn rpz_nameserver_verdict<'v>(
        &self,
        name: &Name,
        rule: &'v FilterVerdict,
    ) -> Option<&'v FilterVerdict> {
        (!self.answer_rules_outranked(name)).then_some(rule)
    }

    /// RPZ ranks triggers on the client's address and the query name above the others.
    fn answer_rules_outranked(&self, name: &Name) -> bool {
        let engine = self.engine;
        self.policy().is_some_and(|policy| policy.disable_filtering)
            || engine.rpz_client_ip_nets.contains(&self.source_ip)
            || engine.has_qname_trigger(name)
    }
}

impl BlockEngine {
    pub fn has_rpz_ip(&self) -> bool {
        !self.parts.rpz_ip.is_empty()
    }

    pub fn has_rpz_ns(&self) -> bool {
        !self.parts.rpz_nsdnames.is_empty() || !self.parts.rpz_nsip.is_empty()
    }

    pub fn rpz_ip_rules(
        &self,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> impl Iterator<Item = &FilterVerdict> {
        ips.into_iter()
            .filter_map(|ip| Some(&self.parts.rpz_ip[self.rpz_ip_nets.find(&ip)?].verdict))
    }

    pub fn rpz_ns_verdict<'n>(
        &self,
        name: &Name,
        ns_names: impl IntoIterator<Item = &'n Name>,
        ns_ips: impl IntoIterator<Item = IpAddr>,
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
        address_trigger(&self.rpz_ip_nets, &self.parts.rpz_ip, ips).map(|rule| &rule.verdict)
    }

    /// First zone, then the last name in DNSSEC canonical order.
    fn nameserver_rule<'n>(
        &self,
        ns_names: impl IntoIterator<Item = &'n Name>,
        ns_ips: impl IntoIterator<Item = IpAddr>,
    ) -> Option<&FilterVerdict> {
        if !self.has_rpz_ns() {
            return None;
        }
        let triggers = &self.parts.rpz_nsdnames;
        let mut key = NameKey::default();
        let by_name = ns_names
            .into_iter()
            .filter_map(|ns| Some((ns, triggers.action(key.normalize(ns.labels())?)?)))
            .max_by(|(a, x), (b, y)| y.zone.cmp(&x.zone).then_with(|| a.canonical_cmp(b)))
            .map(|(_, action)| &action.verdict);
        let by_address = || {
            address_trigger(&self.rpz_nsip_nets, &self.parts.rpz_nsip, ns_ips)
                .map(|rule| &rule.verdict)
        };
        by_name.or_else(by_address)
    }

    fn has_qname_trigger(&self, name: &Name) -> bool {
        if self.parts.rpz_qnames.is_empty() {
            return false;
        }
        NameKey::default()
            .normalize(name.labels())
            .is_some_and(|key| self.parts.rpz_qnames.lookup(key).is_some())
    }
}

/// RPZ takes the first zone's rule, however narrow a later zone's network is.
pub(super) fn net_index(rules: &[RpzIpRule]) -> NetIndex {
    let nets = rules.iter().map(|rule| &rule.net).zip(0..);
    NetIndex::ranked(nets, |wider, narrower| {
        rules[narrower].zone <= rules[wider].zone
    })
}

/// First zone, then longest prefix, then smallest address.
fn address_trigger<'r>(
    nets: &NetIndex,
    rules: &'r [RpzIpRule],
    ips: impl IntoIterator<Item = IpAddr>,
) -> Option<&'r RpzIpRule> {
    ips.into_iter()
        .filter_map(|ip| {
            let rule = &rules[nets.find(&ip)?];
            let prefix = rule.net.prefix_len();
            let (prefix, address) = match ip {
                IpAddr::V4(v4) => (prefix + 96, v4.to_ipv6_mapped()),
                IpAddr::V6(v6) => (prefix, v6),
            };
            Some(((Reverse(rule.zone), prefix, Reverse(address)), rule))
        })
        .max_by_key(|&(order, _)| order)
        .map(|(_, rule)| rule)
}

#[cfg(test)]
#[path = "../../tests/unit/engine/rpz.rs"]
mod tests;
