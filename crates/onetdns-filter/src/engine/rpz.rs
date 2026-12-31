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
use super::name::NameKey;
use super::BlockEngine;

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
}

#[derive(Debug, Clone)]
/// With `subdomains`, only the names under `name`.
pub struct RpzNameRule {
    pub(crate) name: Name,
    pub(crate) subdomains: bool,
    pub verdict: FilterVerdict,
    pub(crate) zone: u32,
}

impl RpzNameRule {
    pub fn new(domain: &str, subdomains: bool, verdict: FilterVerdict, zone: u32) -> Option<Self> {
        let name = Name::from_str(domain.trim_end_matches('.')).ok()?;
        Some(Self {
            name,
            subdomains,
            verdict,
            zone,
        })
    }
}

/// On one owner the first zone's rule stays, and within one zone the later one.
#[derive(Debug, Default)]
pub(super) struct NsdnameIndex {
    exact: HashMap<Name, usize>,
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
            let kept = names
                .entry(rule.name.to_ascii_lower_name().into_owned())
                .or_insert(at);
            if rule.zone <= rules[*kept].zone {
                *kept = at;
            }
        }
        let first_zone = rules.first().map(|rule| rule.zone);
        if rules.iter().any(|rule| Some(rule.zone) != first_zone) {
            index.drop_covered(rules);
        }
        index
    }

    /// RPZ takes the first zone's rule, so these can never apply.
    fn drop_covered(&mut self, rules: &[RpzNameRule]) {
        let covered = |name: &Name, at: usize| {
            let mut buf = [0; MAX_NAME_LEN];
            name.canonical_key_into(&mut buf).is_some_and(|key| {
                std::iter::successors(parent_canonical_key(key), |key| parent_canonical_key(key))
                    .filter_map(|parent| self.wildcard.get(parent))
                    .any(|&other| rules[other].zone < rules[at].zone)
            })
        };
        let dead: Vec<(bool, Name)> = [(false, &self.exact), (true, &self.wildcard)]
            .into_iter()
            .flat_map(|(subdomains, names)| {
                names
                    .iter()
                    .filter(|&(name, &at)| covered(name, at))
                    .map(move |(name, _)| (subdomains, name.clone()))
            })
            .collect();
        for (subdomains, name) in dead {
            let names = if subdomains {
                &mut self.wildcard
            } else {
                &mut self.exact
            };
            names.remove(&name);
        }
    }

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
            || engine.rpz_client_ip_nets.longest(&self.source_ip).is_some()
            || engine.has_qname_trigger(name)
    }
}

impl BlockEngine {
    pub fn has_rpz_ip(&self) -> bool {
        !self.parts.rpz_ip.is_empty()
    }

    pub fn has_rpz_ns(&self) -> bool {
        !self.parts.rpz_nsdname.is_empty() || !self.parts.rpz_nsip.is_empty()
    }

    pub fn rpz_ip_rules(
        &self,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> impl Iterator<Item = &FilterVerdict> {
        ips.into_iter()
            .filter_map(|ip| Some(&self.parts.rpz_ip[self.rpz_ip_nets.longest(&ip)?.1].verdict))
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
        let rules = &self.parts.rpz_nsdname;
        let by_name = ns_names
            .into_iter()
            .filter_map(|ns| Some((ns, &rules[self.rpz_nsdname.triggered(ns)?])))
            .max_by(|(a, x), (b, y)| y.zone.cmp(&x.zone).then_with(|| a.canonical_cmp(b)))
            .map(|(_, rule)| &rule.verdict);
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

/// RPZ takes the first zone's rule, so one inside an earlier zone's network is left out.
pub(super) fn net_index(rules: &[RpzIpRule]) -> NetIndex {
    let first_zone = rules.first().map(|rule| rule.zone);
    if rules.iter().all(|rule| Some(rule.zone) == first_zone) {
        return NetIndex::new(rules.iter().map(|rule| &rule.net));
    }
    let mut first: HashMap<IpNet, u32> = HashMap::new();
    for rule in rules {
        let zone = first.entry(rule.net).or_insert(rule.zone);
        *zone = (*zone).min(rule.zone);
    }
    let mut prefixes: Vec<u8> = rules.iter().map(|rule| rule.net.prefix_len()).collect();
    prefixes.sort_unstable();
    prefixes.dedup();
    let covered = |rule: &RpzIpRule| {
        prefixes
            .iter()
            .take_while(|&&prefix| prefix <= rule.net.prefix_len())
            .filter_map(|&prefix| IpNet::new(rule.net.network(), prefix))
            .any(|net| first.get(&net).is_some_and(|&zone| zone < rule.zone))
    };
    NetIndex::with_positions(
        rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| !covered(rule))
            .map(|(at, rule)| (&rule.net, at)),
    )
}

/// First zone, then longest prefix, then smallest address.
fn address_trigger<'r>(
    nets: &NetIndex,
    rules: &'r [RpzIpRule],
    ips: impl IntoIterator<Item = IpAddr>,
) -> Option<&'r RpzIpRule> {
    ips.into_iter()
        .filter_map(|ip| {
            let (prefix, at) = nets.longest(&ip)?;
            let rule = &rules[at];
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
