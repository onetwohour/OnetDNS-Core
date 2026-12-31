use std::collections::HashMap;

use onetdns_core::memory::{map_entry_bytes, queue_entry_bytes};
use onetdns_core::{ClientIndex, ClientInfo, ClientSource, IpNet};
use onetdns_proto::heap_block;

use super::domain_set::DomainSet;
use super::name::{covers, suffixes};
use super::report::RuleKind;
use super::BlockEngine;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ClientCond {
    Net { negated: bool, net: IpNet },
    Id { negated: bool, id: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ClientRule {
    pub domain: String,

    pub regex: Option<String>,

    pub allow: bool,

    pub clients: Vec<ClientCond>,

    pub ctags: Vec<(bool, String)>,

    pub denyallow: Vec<String>,
}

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
            if rule.regex.is_some() {
                continue;
            }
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

    pub(super) fn candidates<'a>(&'a self, key: &'a str) -> impl Iterator<Item = usize> + 'a {
        suffixes(key)
            .filter_map(|suffix| self.by_domain.get(suffix))
            .flatten()
            .chain(&self.any_domain)
            .map(|&position| position as usize)
    }
}

fn list_bytes<T>(list: &Vec<T>, heap: impl Fn(&T) -> usize) -> usize {
    heap_block(list.capacity() * size_of::<T>()) + list.iter().map(heap).sum::<usize>()
}

impl ClientRule {
    /// The most that it takes, here and in the index.
    pub(crate) fn held(&self) -> usize {
        let text = |text: &String| heap_block(text.capacity());
        queue_entry_bytes::<Self>()
            + map_entry_bytes::<(Box<str>, Vec<u32>)>()
            + heap_block(queue_entry_bytes::<u32>())
            + 2 * text(&self.domain)
            + self.regex.as_ref().map_or(0, text)
            + list_bytes(&self.denyallow, text)
            + list_bytes(&self.ctags, |(_, tag)| text(tag))
            + list_bytes(&self.clients, |client| match client {
                ClientCond::Net { .. } => 0,
                ClientCond::Id { id, .. } => text(id),
            })
    }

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
pub struct ClientPolicy {
    name: String,

    nets: Vec<IpNet>,

    ids: Vec<String>,

    tags: Vec<String>,
    pub(super) block: DomainSet,
    pub(super) allow: DomainSet,

    pub(super) disable_filtering: bool,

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
        Self {
            name: String::new(),
            nets,
            ids,
            tags,
            block: DomainSet::of_domains(block),
            allow: DomainSet::of_domains(allow),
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

    pub(super) fn affects_verdict(&self) -> bool {
        self.affects_verdict
    }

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

/// One engine for the whole query, so a reload cannot mix two engines' answers.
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

    pub fn profile(&self) -> Option<(&'e str, ClientSource)> {
        self.matched
            .map(|(policy, source)| (policy.name.as_str(), source))
    }

    pub fn safe_search(&self) -> Option<bool> {
        self.policy().and_then(|policy| policy.safe_search)
    }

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
