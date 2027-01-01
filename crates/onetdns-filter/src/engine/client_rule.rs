use std::cell::RefCell;
use std::collections::HashMap;

use onetdns_core::memory::{map_entry_bytes, queue_entry_bytes};
use onetdns_core::{BlockResponse, ClientInfo, FilterVerdict, IpNet, NetIndex};
use onetdns_proto::{heap_block, RecordType};

use super::rewrite::RewriteValue;
use super::typed::TypeSet;
use crate::names::{covers, suffixes};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ClientCond {
    Net { negated: bool, net: IpNet },
    Id { negated: bool, id: String },
}

impl ClientCond {
    fn negated(&self) -> bool {
        match self {
            Self::Net { negated, .. } | Self::Id { negated, .. } => *negated,
        }
    }

    fn is(&self, client: &ClientInfo) -> bool {
        match self {
            Self::Net { net, .. } => net.contains(&client.source_ip),
            Self::Id { id, .. } => client.client_id.as_deref() == Some(id),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum ClientAction {
    Allow,
    Rewrite(RewriteValue),
    #[default]
    Block,
}

impl ClientAction {
    fn rank(&self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Rewrite(_) => 1,
            Self::Block => 2,
        }
    }

    pub(super) fn verdict(&self, default_block: BlockResponse) -> FilterVerdict {
        match self {
            Self::Allow => FilterVerdict::Allow,
            Self::Block | Self::Rewrite(RewriteValue::NxDomain) => {
                FilterVerdict::Block(default_block)
            }
            Self::Rewrite(RewriteValue::Refused) => FilterVerdict::Block(BlockResponse::Refused),
            Self::Rewrite(RewriteValue::NoData) => FilterVerdict::Block(BlockResponse::NoData),
            Self::Rewrite(RewriteValue::NoResponse) => FilterVerdict::Drop,
            Self::Rewrite(RewriteValue::Answer(target)) => FilterVerdict::Rewrite(target.clone()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ClientRule {
    pub domain: String,

    pub regex: Option<String>,

    pub action: ClientAction,

    pub types: Option<TypeSet>,

    pub clients: Vec<ClientCond>,

    pub ctags: Vec<(bool, String)>,

    pub denyallow: Vec<String>,
}

pub(super) fn list_bytes<T>(list: &Vec<T>, heap: impl Fn(&T) -> usize) -> usize {
    heap_block(list.capacity() * size_of::<T>()) + list.iter().map(heap).sum::<usize>()
}

/// One that is not negated has to hold, if there is any, and none that is negated.
fn all_hold(conditions: impl Iterator<Item = (bool, bool)>) -> bool {
    let (mut wanted, mut held) = (false, false);
    for (negated, holds) in conditions {
        if negated && holds {
            return false;
        }
        wanted |= !negated;
        held |= holds;
    }
    held || !wanted
}

impl ClientRule {
    /// The most that it takes, here and in the index.
    pub(crate) fn held(&self) -> usize {
        let text = |text: &String| heap_block(text.capacity());
        let place = map_entry_bytes::<(Box<str>, Vec<u32>)>()
            + heap_block(queue_entry_bytes::<u32>())
            + text(&self.domain);
        let group = queue_entry_bytes::<Group>()
            + map_entry_bytes::<(ClientCond, usize)>()
            + NetIndex::MOST_BYTES_A_NET;
        let groups = self.clients.iter().filter(|cond| !cond.negated()).count();
        let action = match &self.action {
            ClientAction::Rewrite(value) => value.heap_bytes(),
            ClientAction::Allow | ClientAction::Block => 0,
        };
        queue_entry_bytes::<Self>()
            + groups.max(1) * place
            + groups * group
            + text(&self.domain)
            + self.regex.as_ref().map_or(0, text)
            + self.types.as_ref().map_or(0, TypeSet::heap_bytes)
            + action
            + list_bytes(&self.denyallow, text)
            + list_bytes(&self.ctags, |(_, tag)| text(tag))
            + list_bytes(&self.clients, |client| match client {
                ClientCond::Net { .. } => 0,
                ClientCond::Id { id, .. } => 2 * text(id),
            })
    }

    pub(crate) fn rank(&self) -> u8 {
        self.action.rank()
    }

    pub(super) fn applies(
        &self,
        key: &str,
        qtype: RecordType,
        client: &ClientInfo,
        tags: &[String],
    ) -> bool {
        let clients = self.clients.iter();
        let clients = clients.map(|cond| (cond.negated(), cond.is(client)));
        let ctags = self.ctags.iter();
        let ctags = ctags.map(|(negated, tag)| {
            let has = tags.iter().any(|known| known.eq_ignore_ascii_case(tag));
            (*negated, has)
        });
        (self.domain.is_empty() || covers(&self.domain, key))
            && self
                .types
                .as_ref()
                .is_none_or(|types| types.contains(qtype))
            && all_hold(clients)
            && all_hold(ctags)
            && !self.denyallow.iter().any(|domain| covers(domain, key))
    }
}

pub(super) fn rule_key(rule: &ClientRule) -> Option<&str> {
    if !rule.domain.is_empty() {
        Some(&rule.domain)
    } else {
        rule.regex.as_deref()
    }
}

/// Regex rules are not here.
#[derive(Debug, Default)]
pub(super) struct ClientRuleIndex {
    nets: NetIndex,
    ids: HashMap<Box<str>, usize>,
    /// The first has the rules that name no client.
    groups: Vec<Group>,
}

#[derive(Debug, Default)]
struct Group {
    /// The next network around this one, or the first group.
    wider: usize,
    by_domain: HashMap<Box<str>, Vec<u32>>,
    any_domain: Vec<u32>,
}

impl Group {
    fn push(&mut self, rule: &ClientRule, position: u32) {
        let rules = if rule.domain.is_empty() {
            &mut self.any_domain
        } else {
            self.by_domain
                .entry(rule.domain.as_str().into())
                .or_default()
        };
        rules.push(position);
    }
}

impl ClientRuleIndex {
    pub(super) fn new(rules: &[ClientRule]) -> Self {
        if rules.is_empty() {
            return Self::default();
        }
        let mut groups = vec![Group::default()];
        let mut known: HashMap<&ClientCond, usize> = HashMap::new();
        for (rule, position) in rules.iter().zip(0..) {
            if rule.regex.is_some() {
                continue;
            }
            let mut anyone = true;
            for cond in rule.clients.iter().filter(|cond| !cond.negated()) {
                let group = *known.entry(cond).or_insert(groups.len());
                if group == groups.len() {
                    groups.push(Group::default());
                }
                groups[group].push(rule, position);
                anyone = false;
            }
            if anyone {
                groups[0].push(rule, position);
            }
        }
        let mut ids = HashMap::new();
        let mut nets = Vec::new();
        for (cond, group) in known {
            match cond {
                ClientCond::Net { net, .. } => nets.push((net, group)),
                ClientCond::Id { id, .. } => {
                    ids.insert(id.as_str().into(), group);
                }
            }
        }
        let groups = RefCell::new(groups);
        let nets = NetIndex::ranked(nets, |wider, narrower| {
            groups.borrow_mut()[narrower].wider = wider;
            true
        });
        Self {
            nets,
            ids,
            groups: groups.into_inner(),
        }
    }

    pub(super) fn candidates<'a>(
        &'a self,
        client: &ClientInfo,
        key: &'a str,
    ) -> impl Iterator<Item = &'a [u32]> {
        let by_id = client.client_id.and_then(|id| self.ids.get(&*id));
        let mut next = Some(self.nets.find(&client.source_ip).unwrap_or(0));
        let by_net = std::iter::from_fn(move || {
            let group = next?;
            next = (group != 0).then(|| self.groups[group].wider);
            Some(group)
        });
        let groups = by_id.copied().into_iter().chain(by_net);
        groups
            .filter_map(|group| self.groups.get(group))
            .flat_map(|group| {
                let by_domain = suffixes(key).filter_map(|name| group.by_domain.get(name));
                by_domain.chain([&group.any_domain]).map(Vec::as_slice)
            })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/client_rule.rs"]
mod tests;
