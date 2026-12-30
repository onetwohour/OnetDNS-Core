//! Rules that apply to some clients, and the policy of a client group.

use std::collections::HashMap;

use onetdns_core::{ClientIndex, ClientInfo, ClientSource, IpNet};

use super::domain_set::DomainSet;
use super::name::{covers, suffixes};
use super::report::RuleKind;
use super::BlockEngine;

#[derive(Debug, Clone, PartialEq)]
pub enum ClientCond {
    Net { negated: bool, net: IpNet },
    Id { negated: bool, id: String },
}

#[derive(Debug, Clone, Default, PartialEq)]
/// A rule that applies only to certain clients.
pub struct ClientRule {
    pub domain: String,

    /// Used instead of the name.
    pub regex: Option<String>,

    pub allow: bool,

    pub clients: Vec<ClientCond>,

    pub ctags: Vec<(bool, String)>,

    /// Names excluded from this rule.
    pub denyallow: Vec<String>,
}

/// Client rule positions by domain, so a query checks only the rules for its name and its parents
/// and the rules without a domain.
#[derive(Debug, Default)]
pub(super) struct ClientRuleIndex {
    by_domain: HashMap<Box<str>, Vec<u32>>,
    any_domain: Vec<u32>,
}

impl ClientRuleIndex {
    pub(super) fn new(rules: &[ClientRule]) -> Self {
        let mut index = Self::default();
        for (position, rule) in rules.iter().enumerate() {
            let position = u32::try_from(position).expect("client rules stay under 2^32");
            if rule.domain.is_empty() {
                index.any_domain.push(position);
            } else {
                index
                    .by_domain
                    .entry(rule.domain.as_str().into())
                    .or_default()
                    .push(position);
            }
        }
        index
    }

    /// In no particular order.
    pub(super) fn candidates<'a>(&'a self, key: &'a str) -> impl Iterator<Item = usize> + 'a {
        suffixes(key)
            .filter_map(|suffix| self.by_domain.get(suffix))
            .flatten()
            .chain(&self.any_domain)
            .map(|&position| position as usize)
    }
}

impl ClientRule {
    pub(super) fn applies(&self, key: &str, client: &ClientInfo, tags: &[String]) -> bool {
        if !self.domain.is_empty() && !covers(&self.domain, key) {
            return false;
        }

        if self.denyallow.iter().any(|d| covers(d, key)) {
            return false;
        }

        if !self.clients.is_empty() {
            let mut has_pos = false;
            let mut pos_hit = false;
            for c in &self.clients {
                let (neg, hit) = match c {
                    ClientCond::Net { negated, net } => (*negated, net.contains(&client.source_ip)),
                    ClientCond::Id { negated, id } => (
                        *negated,
                        client
                            .client_id
                            .as_deref()
                            .is_some_and(|x| x == id.as_str()),
                    ),
                };
                if neg {
                    if hit {
                        return false;
                    }
                } else {
                    has_pos = true;
                    if hit {
                        pos_hit = true;
                    }
                }
            }
            if has_pos && !pos_hit {
                return false;
            }
        }

        if !self.ctags.is_empty() {
            let mut has_pos = false;
            let mut pos_hit = false;
            for (neg, tag) in &self.ctags {
                let hit = tags.iter().any(|t| t.eq_ignore_ascii_case(tag));
                if *neg {
                    if hit {
                        return false;
                    }
                } else {
                    has_pos = true;
                    if hit {
                        pos_hit = true;
                    }
                }
            }
            if has_pos && !pos_hit {
                return false;
            }
        }
        true
    }
}

#[derive(Debug)]
/// Policy for one client group.
pub struct ClientPolicy {
    /// The client entry's name, which the query log shows.
    name: String,

    nets: Vec<IpNet>,

    ids: Vec<String>,

    tags: Vec<String>,
    pub(super) block: DomainSet,
    pub(super) allow: DomainSet,

    pub(super) disable_filtering: bool,

    /// None follows the global setting.
    safe_search: Option<bool>,

    ignore_querylog: bool,
    ignore_stats: bool,
}

impl ClientPolicy {
    pub fn new(
        nets: Vec<IpNet>,
        block: &[String],
        allow: &[String],
        disable_filtering: bool,
    ) -> Self {
        Self::with_options(nets, vec![], vec![], block, allow, disable_filtering, None)
    }

    pub(super) fn affects_verdict(&self) -> bool {
        !self.block.is_empty() || !self.allow.is_empty() || self.disable_filtering
    }

    pub fn with_options(
        nets: Vec<IpNet>,
        ids: Vec<String>,
        tags: Vec<String>,
        block: &[String],
        allow: &[String],
        disable_filtering: bool,
        safe_search: Option<bool>,
    ) -> Self {
        let mut b = DomainSet::default();
        for d in block {
            b.add_suffix(d);
        }
        b.finalize();
        let mut a = DomainSet::default();
        for d in allow {
            a.add_suffix(d);
        }
        a.finalize();
        Self {
            name: String::new(),
            nets,
            ids,
            tags,
            block: b,
            allow: a,
            disable_filtering,
            safe_search,
            ignore_querylog: false,
            ignore_stats: false,
        }
    }

    pub fn named(mut self, name: &str) -> Self {
        name.clone_into(&mut self.name);
        self
    }

    pub fn with_log_flags(mut self, ignore_querylog: bool, ignore_stats: bool) -> Self {
        self.ignore_querylog = ignore_querylog;
        self.ignore_stats = ignore_stats;
        self
    }

    pub(super) fn enable_hits(&mut self) {
        self.block.enable_hits();
        self.allow.enable_hits();
    }

    pub fn tags(&self) -> &[String] {
        &self.tags
    }
}

/// Client policies. Of the policies a client matches, the first in the list wins.
#[derive(Debug, Default)]
pub(super) struct ClientPolicies {
    list: Vec<ClientPolicy>,
    index: ClientIndex,
    affects_verdict: bool,
}

impl ClientPolicies {
    pub(super) fn new(list: Vec<ClientPolicy>) -> Self {
        let index = ClientIndex::new(
            list.iter()
                .map(|policy| (policy.nets.as_slice(), &policy.ids)),
        );
        let affects_verdict = list.iter().any(ClientPolicy::affects_verdict);
        Self {
            list,
            index,
            affects_verdict,
        }
    }

    pub(super) fn find(&self, client: &ClientInfo) -> Option<(&ClientPolicy, ClientSource)> {
        let (at, source) = self.index.matched(client)?;
        Some((self.list.get(at)?, source))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Whether a policy can change a verdict, rather than only safe search or logging.
    pub(super) fn affects_verdict(&self) -> bool {
        self.affects_verdict
    }

    /// Every policy's block and allow rules, with its name.
    pub(super) fn rule_sets(&self) -> impl Iterator<Item = (&str, RuleKind, &DomainSet)> {
        self.list.iter().flat_map(|policy| {
            [
                (policy.name.as_str(), RuleKind::Block, &policy.block),
                (policy.name.as_str(), RuleKind::Allow, &policy.allow),
            ]
        })
    }

    pub(super) fn enable_hits(&mut self) {
        for policy in &mut self.list {
            policy.enable_hits();
        }
    }
}

/// A query's client with the engine that judges it and the policy it matches there, found once.
/// Everything asked of it comes from that one engine, so a reload during the query cannot mix
/// the verdict of one engine with the settings of another.
#[derive(Clone, Copy)]
pub struct FilterClient<'e, 'c> {
    pub(super) engine: &'e BlockEngine,
    matched: Option<(&'e ClientPolicy, ClientSource)>,
    info: ClientInfo<'c>,
}

impl BlockEngine {
    pub fn client<'c>(&self, info: ClientInfo<'c>) -> FilterClient<'_, 'c> {
        FilterClient {
            engine: self,
            matched: self.clients.find(&info),
            info,
        }
    }

    /// Whether a client entry lists `id`, written as `canonical_client_id` writes it.
    pub fn lists_client_id(&self, id: &str) -> bool {
        self.clients.index.lists(id)
    }
}

impl<'e> FilterClient<'e, '_> {
    pub fn engine(&self) -> &'e BlockEngine {
        self.engine
    }

    pub(super) fn policy(&self) -> Option<&'e ClientPolicy> {
        self.matched.map(|(policy, _)| policy)
    }

    /// The name of the client entry this client matched, and what matched it.
    pub fn profile(&self) -> Option<(&'e str, ClientSource)> {
        self.matched
            .map(|(policy, source)| (policy.name.as_str(), source))
    }

    /// None follows the global setting.
    pub fn safe_search(&self) -> Option<bool> {
        self.policy().and_then(|policy| policy.safe_search)
    }

    /// Whether this client's queries go to the query log and to the stats.
    pub fn log_stat(&self) -> (bool, bool) {
        self.policy().map_or((true, true), |policy| {
            (!policy.ignore_querylog, !policy.ignore_stats)
        })
    }
}

impl<'c> std::ops::Deref for FilterClient<'_, 'c> {
    type Target = ClientInfo<'c>;

    fn deref(&self) -> &ClientInfo<'c> {
        &self.info
    }
}

pub(super) fn rule_key(r: &ClientRule) -> Option<&str> {
    if !r.domain.is_empty() {
        Some(&r.domain)
    } else {
        r.regex.as_deref()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/client.rs"]
mod tests;
