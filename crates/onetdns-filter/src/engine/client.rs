use onetdns_core::memory::queue_entry_bytes;
use onetdns_core::{ClientIndex, ClientInfo, ClientSource, IpNet, NetIndex};
use onetdns_proto::heap_block;

use super::client_rule::list_bytes;
use super::domain_set::DomainSet;
use super::report::RuleKind;
use super::BlockEngine;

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

    fn sets(&self) -> [&DomainSet; 2] {
        [&self.block, &self.allow]
    }

    pub fn held(&self) -> usize {
        let text = |text: &String| heap_block(text.capacity());
        let sets = self.sets().map(DomainSet::storage_bytes);
        queue_entry_bytes::<Self>()
            + text(&self.name)
            + list_bytes(&self.nets, |_| NetIndex::MOST_BYTES_A_NET)
            + list_bytes(&self.ids, |id| {
                queue_entry_bytes::<(Box<str>, usize)>() + 2 * text(id)
            })
            + list_bytes(&self.tags, text)
            + sets.iter().sum::<usize>()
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

    pub(super) fn held(&self) -> usize {
        self.list.iter().map(ClientPolicy::held).sum()
    }

    pub(super) fn names(&self) -> usize {
        let sets = self.list.iter().flat_map(ClientPolicy::sets);
        sets.map(DomainSet::len).sum()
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

#[cfg(test)]
#[path = "../../tests/unit/engine/client.rs"]
mod tests;
