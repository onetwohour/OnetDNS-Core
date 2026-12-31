use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_core::memory::queue_entry_bytes;
use onetdns_proto::{heap_block, RecordType};

use super::client::ClientRule;
use super::domain_set::NO_SOURCE;
use super::report::RuleKind;
use super::rewrite::RewriteValue;
use crate::regex::RegexSet;

#[derive(Debug, Clone, PartialEq)]
pub struct RegexRule {
    pub pattern: String,
    pub action: RegexAction,
    pub source: u32,
}

impl RegexRule {
    pub fn new(pattern: &str, action: RegexAction) -> Self {
        Self {
            pattern: pattern.to_string(),
            action,
            source: NO_SOURCE,
        }
    }

    /// Its automaton has a share of memory of its own.
    pub(crate) fn rule_bytes(pattern: &str, action: &RegexAction) -> usize {
        queue_entry_bytes::<Self>() + heap_block(pattern.len()) + action.heap_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RegexAction {
    Block,
    BlockImportant,
    BlockTyped(TypeSet),
    Allow,
    AllowImportant,
    AllowTyped(TypeSet),
    Rewrite(RewriteValue),
    LiftRewrite(Option<RewriteValue>),
}

impl RegexAction {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::BlockTyped(TypeSet::Only(types) | TypeSet::Except(types))
            | Self::AllowTyped(TypeSet::Only(types) | TypeSet::Except(types)) => {
                heap_block(size_of_val(&**types))
            }
            Self::Rewrite(value) | Self::LiftRewrite(Some(value)) => value.heap_bytes(),
            _ => 0,
        }
    }

    fn kind(&self) -> Option<RuleKind> {
        match self {
            Self::Block | Self::BlockImportant | Self::BlockTyped(_) => Some(RuleKind::Block),
            Self::Allow | Self::AllowImportant | Self::AllowTyped(_) => Some(RuleKind::Allow),
            Self::Rewrite(RewriteValue::Answer(_)) => Some(RuleKind::Rewrite),
            Self::Rewrite(_) => Some(RuleKind::Block),
            Self::LiftRewrite(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TypeSet {
    Only(Vec<RecordType>),
    Except(Vec<RecordType>),
}

impl TypeSet {
    pub(super) fn contains(&self, qtype: RecordType) -> bool {
        match self {
            Self::Only(types) => types.contains(&qtype),
            Self::Except(types) => !types.contains(&qtype),
        }
    }
}

#[derive(Debug)]
pub(super) struct Regexes {
    set: RegexSet,
    refused: Vec<u32>,
    hits: Box<[AtomicU64]>,
}

impl Regexes {
    pub(super) fn new(rules: &[RegexRule], client_rules: &[ClientRule]) -> Self {
        let clients = client_rules.iter().map(|rule| rule.regex.as_deref());
        let patterns = rules.iter().map(|rule| Some(rule.pattern.as_str()));
        let patterns = patterns.chain(clients).zip(0..);
        let patterns = patterns.filter_map(|(pattern, number)| Some((pattern?, number)));
        let mut refused = Vec::new();
        let set = RegexSet::new(patterns.collect(), |pattern, number, error| {
            onetdns_core::debug!(event = "filter.regex_rule_invalid", pattern, %error, "Excluded a regex rule");
            refused.push(number);
        });
        if !refused.is_empty() {
            let count = refused.len();
            onetdns_core::warn!(
                event = "filter.regex_rules_skipped",
                count,
                "Excluded regex rules that are invalid or too large"
            );
        }
        refused.sort_unstable();
        Self {
            set,
            refused,
            hits: rules.iter().map(|_| AtomicU64::new(0)).collect(),
        }
    }

    pub(super) fn refused(&self) -> u64 {
        self.refused.len() as u64
    }

    pub(super) fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    pub(super) fn matches(&self, key: &str) -> Vec<u32> {
        self.set.matches(key)
    }

    pub(super) fn hits(&self, number: usize) -> &AtomicU64 {
        &self.hits[number]
    }

    pub(super) fn in_use<'a>(
        &'a self,
        rules: &'a [RegexRule],
    ) -> impl Iterator<Item = (RuleKind, &'a RegexRule, u64)> {
        rules
            .iter()
            .zip(&self.hits)
            .zip(0..)
            .filter(|(_, number)| self.refused.binary_search(number).is_err())
            .filter_map(|((rule, hits), _)| {
                Some((rule.action.kind()?, rule, hits.load(Ordering::Relaxed)))
            })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/pattern.rs"]
mod tests;
