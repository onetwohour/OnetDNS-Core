use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_core::{BlockResponse, FilterVerdict, MatchStage};

use super::RpzAction;
use crate::engine::domain_set::{DomainSet, Matched};
use crate::engine::name::suffixes;

const ROOT_WILDCARD: &str = "*";

/// RPZ gives a name one trigger, so they stay apart from list rules.
#[derive(Debug, Default)]
pub struct RpzNames {
    /// A wildcard is a domain here, looked up with the parent of the name asked for.
    names: DomainSet,
    /// A domain set has no entry for the root.
    root_wildcard: Option<u32>,
    root_wildcard_hits: AtomicU64,
    actions: Box<[RpzAction]>,
    blocks: usize,
    allows: usize,
}

pub(crate) struct RpzTrigger<'a> {
    pub(crate) owner: &'a str,
    pub(crate) verdict: &'a FilterVerdict,
    pub(crate) stage: MatchStage,
    pub(crate) hits: Option<&'a AtomicU64>,
}

fn stage_of(verdict: &FilterVerdict) -> MatchStage {
    match verdict {
        FilterVerdict::Allow => MatchStage::Allow,
        FilterVerdict::Drop => MatchStage::NoResponse,
        FilterVerdict::Rewrite(_) => MatchStage::Rewrite,
        FilterVerdict::Block(BlockResponse::Refused) => MatchStage::Refuse,
        FilterVerdict::Block(BlockResponse::NoData) => MatchStage::NoData,
        FilterVerdict::Block(_) => MatchStage::Block,
    }
}

impl RpzNames {
    pub(crate) fn new(
        names: DomainSet,
        root_wildcard: Option<u32>,
        actions: Box<[RpzAction]>,
    ) -> Result<Self, &'static str> {
        let (mut blocks, mut allows) = (0, 0);
        let numbers = names.source_entries().map(|(number, _)| number);
        for number in numbers.chain(root_wildcard) {
            let action = actions.get(number as usize);
            match action.ok_or("RPZ trigger without an action")?.verdict {
                FilterVerdict::Allow => allows += 1,
                FilterVerdict::Block(_) | FilterVerdict::Drop => blocks += 1,
                FilterVerdict::Rewrite(_) => {}
            }
        }
        Ok(Self {
            names,
            root_wildcard,
            root_wildcard_hits: AtomicU64::new(0),
            actions,
            blocks,
            allows,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.names.len() + usize::from(self.root_wildcard.is_some())
    }

    pub(crate) fn storage_bytes(&self) -> usize {
        let verdicts = self
            .actions
            .iter()
            .map(|action| action.verdict.heap_bytes());
        self.names.storage_bytes() + size_of_val(&*self.actions) + verdicts.sum::<usize>()
    }

    pub(crate) fn names(&self) -> &DomainSet {
        &self.names
    }

    pub(crate) fn root_wildcard(&self) -> Option<u32> {
        self.root_wildcard
    }

    pub(crate) fn actions(&self) -> &[RpzAction] {
        &self.actions
    }

    /// Inline, so an engine without triggers pays one branch.
    #[inline]
    pub(crate) fn lookup<'a>(&'a self, normalized: &'a str) -> Option<RpzTrigger<'a>> {
        if self.actions.is_empty() {
            return None;
        }
        self.trigger(normalized)
    }

    fn trigger<'a>(&'a self, normalized: &'a str) -> Option<RpzTrigger<'a>> {
        let found = self.find(normalized)?;
        let verdict = &self.actions.get(found.source as usize)?.verdict;
        Some(RpzTrigger {
            owner: found.rule,
            verdict,
            stage: stage_of(verdict),
            hits: found.hits,
        })
    }

    pub(crate) fn action(&self, normalized: &str) -> Option<&RpzAction> {
        self.actions.get(self.find(normalized)?.source as usize)
    }

    fn find<'a>(&'a self, normalized: &'a str) -> Option<Matched<'a>> {
        self.names
            .find_exact(normalized)
            .or_else(|| self.names.find_domain(suffixes(normalized).nth(1)?))
            .or_else(|| {
                Some(Matched {
                    rule: ROOT_WILDCARD,
                    source: self.root_wildcard.filter(|_| !normalized.is_empty())?,
                    hits: Some(&self.root_wildcard_hits),
                })
            })
    }

    pub(crate) fn enable_hits(&mut self) {
        self.names.enable_hits();
    }

    pub(crate) fn hit_entries(&self) -> impl Iterator<Item = (Cow<'_, str>, u64)> {
        let names = self.names.hit_entries();
        let root = self.root_wildcard_hit();
        names
            .map(|(name, hits)| (Cow::Owned(name), hits))
            .chain(root.map(|hits| (ROOT_WILDCARD.into(), hits)))
    }

    pub(crate) fn rule_hits(&self) -> impl Iterator<Item = u64> + '_ {
        let names = self.names.source_entries().map(|(_, hits)| hits);
        names.chain(self.root_wildcard_hit())
    }

    fn root_wildcard_hit(&self) -> Option<u64> {
        self.root_wildcard
            .map(|_| self.root_wildcard_hits.load(Ordering::Relaxed))
    }

    pub(crate) fn block_count(&self) -> usize {
        self.blocks
    }

    pub(crate) fn allow_count(&self) -> usize {
        self.allows
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/engine/rpz/names.rs"]
mod tests;
