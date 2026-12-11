//! RPZ triggers on the query name.

use std::collections::hash_map::Entry;
use std::collections::HashMap;

use onetdns_core::{BlockResponse, FilterVerdict, MatchStage, RewriteTarget};
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

use crate::engine::domain_set::DomainSet;
use crate::engine::name::normalize_str;

/// The most local data records one owner keeps: what one message can carry, at 16 bytes for an A
/// record with its owner compressed to a pointer, after the 12-byte header.
const MAX_OWNER_RECORDS: usize = (MAX_DNS_WIRE_LEN - 12) / 16;

/// RPZ QNAME triggers. They are kept apart from list rules because RPZ gives a name one trigger:
/// the owner equal to it, else the nearest `*.` owner above it. The engine takes that trigger's
/// action at the stage of a list rule with the same action, as it does for a local zone.
#[derive(Debug, Default)]
pub struct RpzQnames {
    /// While loading: each owner's action, keyed by the owner and whether it began with `*.`.
    pending: HashMap<(Box<str>, bool), FilterVerdict>,
    /// Owners; each keeps as its source the position of its action in `actions`.
    exact: DomainSet,
    /// `*.D` owners as the suffix D, looked up with the parent of the query name so that D itself
    /// does not match.
    wildcard: DomainSet,
    actions: Vec<FilterVerdict>,
    /// Triggers that block, and triggers that allow, for the dashboard counts.
    blocks: usize,
    allows: usize,
}

/// The trigger RPZ picks for a query name.
pub(crate) struct RpzTrigger<'a> {
    /// The owner, without `*.` for a wildcard one.
    pub(crate) owner: &'a str,
    pub(crate) verdict: &'a FilterVerdict,
    /// The stage of a list rule with the same action.
    pub(crate) stage: MatchStage,
    wildcard: bool,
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

impl RpzQnames {
    /// A later trigger on an owner replaces the earlier one, except that local data records on one
    /// owner add up to one answer.
    pub(crate) fn insert(&mut self, owner: &str, subdomains: bool, verdict: FilterVerdict) {
        self.thaw();
        match self
            .pending
            .entry((normalize_str(owner).into_boxed_str(), subdomains))
        {
            Entry::Vacant(slot) => {
                slot.insert(verdict);
            }
            Entry::Occupied(mut slot) => match (slot.get_mut(), verdict) {
                (
                    FilterVerdict::Rewrite(RewriteTarget::Records(kept)),
                    FilterVerdict::Rewrite(RewriteTarget::Records(more)),
                ) => {
                    let room = MAX_OWNER_RECORDS.saturating_sub(kept.len());
                    kept.extend(more.into_iter().take(room));
                }
                (kept, verdict) => *kept = verdict,
            },
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty() && self.exact.is_empty() && self.wildcard.is_empty()
    }

    pub fn len(&self) -> usize {
        self.pending.len() + self.exact.len() + self.wildcard.len()
    }

    /// Freezes the triggers loaded so far into the sets.
    pub(crate) fn finalize(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let mut triggers: Vec<_> = self.pending.drain().collect();
        triggers.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        // Triggers that block or allow alike share one position; each local data answer has its own.
        let mut shared: Vec<u32> = Vec::new();
        for ((owner, subdomains), verdict) in triggers {
            let same = |&at: &u32| match (&self.actions[at as usize], &verdict) {
                (FilterVerdict::Allow, FilterVerdict::Allow)
                | (FilterVerdict::Drop, FilterVerdict::Drop) => true,
                (FilterVerdict::Block(kept), FilterVerdict::Block(new)) => kept == new,
                _ => false,
            };
            let at = match shared.iter().copied().find(same) {
                Some(at) => at,
                None => {
                    let at = u32::try_from(self.actions.len())
                        .expect("RPZ actions stay under 2^32 entries");
                    if !matches!(verdict, FilterVerdict::Rewrite(_)) {
                        shared.push(at);
                    }
                    self.actions.push(verdict);
                    at
                }
            };
            if subdomains {
                self.wildcard.add_suffix_src(&owner, at);
            } else {
                self.exact.add_exact_src(&owner, at);
            }
        }
        self.exact.finalize();
        self.wildcard.finalize();
        self.count_actions()
            .expect("each trigger points at the action pushed for it");
    }

    /// Moves frozen triggers back into `pending`, so that a trigger inserted after freezing still
    /// replaces or joins one on the same owner.
    fn thaw(&mut self) {
        if self.actions.is_empty() {
            return;
        }
        let actions = std::mem::take(&mut self.actions);
        for (set, subdomains) in [(&mut self.exact, false), (&mut self.wildcard, true)] {
            let (exact, suffixes) = set.take_tables();
            for (owner, at) in exact.iter().chain(suffixes.iter()) {
                self.pending
                    .insert((owner.into(), subdomains), actions[at as usize].clone());
            }
        }
    }

    /// Counts the triggers that block and allow, after checking that each points at an action.
    fn count_actions(&mut self) -> Result<(), &'static str> {
        let (mut blocks, mut allows) = (0, 0);
        for set in [&self.exact, &self.wildcard] {
            for (at, _) in set.source_entries() {
                match self.actions.get(at as usize) {
                    Some(FilterVerdict::Allow) => allows += 1,
                    Some(FilterVerdict::Block(_) | FilterVerdict::Drop) => blocks += 1,
                    Some(FilterVerdict::Rewrite(_)) => {}
                    None => return Err("RPZ trigger without an action"),
                }
            }
        }
        (self.blocks, self.allows) = (blocks, allows);
        Ok(())
    }

    /// What each frozen trigger's source points at.
    pub(crate) fn actions(&self) -> &[FilterVerdict] {
        &self.actions
    }

    /// Triggers the compiled cache read back, checked so that each points at an action.
    pub(crate) fn frozen(
        exact: DomainSet,
        wildcard: DomainSet,
        actions: Vec<FilterVerdict>,
    ) -> Result<Self, &'static str> {
        let mut triggers = Self {
            exact,
            wildcard,
            actions,
            ..Self::default()
        };
        triggers.count_actions()?;
        Ok(triggers)
    }

    /// The trigger RPZ picks for the normalized query name. Inline so that an engine without
    /// triggers pays one branch.
    #[inline]
    pub(crate) fn lookup<'a>(&'a self, normalized: &'a str) -> Option<RpzTrigger<'a>> {
        if self.actions.is_empty() {
            return None;
        }
        self.pick(normalized)
    }

    fn pick<'a>(&'a self, normalized: &'a str) -> Option<RpzTrigger<'a>> {
        let ((owner, at), wildcard) = self
            .exact
            .matched_with_source(normalized)
            .map(|found| (found, false))
            .or_else(|| {
                let (_, parent) = normalized.split_once('.')?;
                Some((self.wildcard.matched_with_source(parent)?, true))
            })?;
        let verdict = self.actions.get(at as usize)?;
        Some(RpzTrigger {
            owner,
            verdict,
            stage: stage_of(verdict),
            wildcard,
        })
    }

    /// For a trigger whose action was taken.
    pub(crate) fn record_hit(&self, trigger: &RpzTrigger<'_>) {
        let set = if trigger.wildcard {
            &self.wildcard
        } else {
            &self.exact
        };
        set.hit(trigger.owner);
    }

    pub(crate) fn enable_hits(&mut self) {
        self.exact.enable_hits();
        self.wildcard.enable_hits();
    }

    /// Owners, then `*.` owners; frozen, these are what the compiled cache stores.
    pub(crate) fn sets(&self) -> [&DomainSet; 2] {
        [&self.exact, &self.wildcard]
    }

    /// The hits of each trigger.
    pub(crate) fn rule_hits(&self) -> impl Iterator<Item = u64> + '_ {
        self.sets()
            .into_iter()
            .flat_map(DomainSet::source_entries)
            .map(|(_, hits)| hits)
    }

    pub(crate) fn block_count(&self) -> usize {
        self.blocks
    }

    pub(crate) fn allow_count(&self) -> usize {
        self.allows
    }
}

#[cfg(test)]
mod tests;
