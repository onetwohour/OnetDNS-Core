//! Rules that apply to some clients, and the policy of a client group.

use std::collections::HashMap;

use onetdns_core::{ClientInfo, IpNet, NetIndex};

use super::domain_set::DomainSet;
use super::name::{covers, suffixes};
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
                            .is_some_and(|x| x.eq_ignore_ascii_case(id)),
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

/// Client policies, indexed by network and client ID so a lookup does not scan them. Of the
/// policies a client matches, the first in the list wins; IDs ignore ASCII case.
#[derive(Debug, Default)]
pub(super) struct ClientPolicies {
    list: Vec<ClientPolicy>,
    /// Every policy's networks, each at its policy's position.
    nets: NetIndex,
    /// Lowercase client IDs, sorted, each with the first policy that names it.
    ids: Vec<(Box<str>, usize)>,
    affects_verdict: bool,
}

impl ClientPolicies {
    pub(super) fn new(list: Vec<ClientPolicy>) -> Self {
        let nets = NetIndex::with_positions(
            list.iter()
                .enumerate()
                .flat_map(|(at, policy)| policy.nets.iter().map(move |net| (net, at))),
        );
        let mut ids: Vec<(Box<str>, usize)> = list
            .iter()
            .enumerate()
            .flat_map(|(at, policy)| {
                let lowercase = |id: &String| id.to_ascii_lowercase().into_boxed_str();
                policy.ids.iter().map(move |id| (lowercase(id), at))
            })
            .collect();
        ids.sort_unstable();
        ids.dedup_by(|later, kept| later.0 == kept.0);
        let affects_verdict = list.iter().any(ClientPolicy::affects_verdict);
        Self {
            list,
            nets,
            ids,
            affects_verdict,
        }
    }

    pub(super) fn find(&self, client: &ClientInfo) -> Option<&ClientPolicy> {
        let by_address = self.nets.first(&client.source_ip);
        let by_id = client.client_id.as_deref().and_then(|id| {
            let lowercase = id.bytes().map(|byte| byte.to_ascii_lowercase());
            let at = self
                .ids
                .binary_search_by(|(key, _)| key.bytes().cmp(lowercase.clone()))
                .ok()?;
            Some(self.ids[at].1)
        });
        self.list.get(by_address.into_iter().chain(by_id).min()?)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Whether a policy can change a verdict, rather than only safe search or logging.
    pub(super) fn affects_verdict(&self) -> bool {
        self.affects_verdict
    }

    /// Every policy's block and allow rules.
    pub(super) fn rule_sets(&self) -> impl Iterator<Item = &DomainSet> {
        self.list
            .iter()
            .flat_map(|policy| [&policy.block, &policy.allow])
    }

    pub(super) fn enable_hits(&mut self) {
        for policy in &mut self.list {
            policy.enable_hits();
        }
    }
}

impl BlockEngine {
    pub fn client_safe_search(&self, client: &ClientInfo) -> Option<bool> {
        self.clients.find(client).and_then(|p| p.safe_search)
    }

    /// Whether to leave this client out of the query log and stats.
    pub fn client_log_stat(&self, client: &ClientInfo) -> (bool, bool) {
        self.clients
            .find(client)
            .map(|p| (!p.ignore_querylog, !p.ignore_stats))
            .unwrap_or((true, true))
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
mod tests;
