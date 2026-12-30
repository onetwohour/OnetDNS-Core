//! RPZ triggers on the query name.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_core::{BlockResponse, FilterVerdict, MatchStage, RewriteTarget};
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

use crate::engine::domain_set::DomainSet;
use crate::engine::name::{normalize_str, suffixes};

/// The most local data records one owner keeps: what one message can carry, at 16 bytes for an A
/// record with its owner compressed to a pointer, after the 12-byte header.
const MAX_OWNER_RECORDS: usize = (MAX_DNS_WIRE_LEN - 12) / 16;

/// How the `*` owner right below the apex is shown, as the zone writes it.
const ROOT_WILDCARD: &str = "*";

/// RPZ QNAME triggers. They are kept apart from list rules because RPZ gives a name one trigger:
/// in the first zone that has one, the owner equal to it, else the nearest `*.` owner above it.
/// The engine takes that trigger's action at the stage of a list rule with the same action, as it
/// does for a local zone.
#[derive(Debug, Default)]
pub struct RpzQnames {
    /// While loading: each owner's zone and action, keyed by the owner and whether it began with
    /// `*.`. The `*` owner right below the apex is `*.` over the root, so its owner is empty.
    pending: HashMap<(Box<str>, bool), (u32, FilterVerdict)>,
    /// Owners; each keeps as its source the position of its action in `actions`.
    exact: DomainSet,
    /// `*.D` owners as the suffix D, looked up with the parent of the query name so that D itself
    /// does not match.
    wildcard: DomainSet,
    /// The `*` owner right below the apex, which covers every name but the root. A domain set has
    /// no entry for the root.
    root_wildcard: Option<u32>,
    root_wildcard_hits: AtomicU64,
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
    /// The set the owner is in; None for the root wildcard.
    set: Option<&'a DomainSet>,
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
    /// Of the triggers on one owner, the first zone's stays. In one zone a later trigger replaces
    /// the earlier one, except that local data records on one owner add up to one answer.
    pub(crate) fn insert(
        &mut self,
        owner: &str,
        subdomains: bool,
        verdict: FilterVerdict,
        zone: u32,
    ) {
        self.thaw();
        match self
            .pending
            .entry((normalize_str(owner).into_boxed_str(), subdomains))
        {
            Entry::Vacant(slot) => {
                slot.insert((zone, verdict));
            }
            Entry::Occupied(mut slot) => {
                let (kept_zone, kept) = slot.get_mut();
                if zone < *kept_zone {
                    (*kept_zone, *kept) = (zone, verdict);
                } else if zone == *kept_zone {
                    match (kept, verdict) {
                        (
                            FilterVerdict::Rewrite(RewriteTarget::Records(kept)),
                            FilterVerdict::Rewrite(RewriteTarget::Records(more)),
                        ) => {
                            let room = MAX_OWNER_RECORDS.saturating_sub(kept.len());
                            kept.extend(more.into_iter().take(room));
                        }
                        (kept, verdict) => *kept = verdict,
                    }
                }
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.pending.len()
            + self.exact.len()
            + self.wildcard.len()
            + usize::from(self.root_wildcard.is_some())
    }

    /// Freezes the triggers loaded so far into the sets, which then give each name the trigger RPZ
    /// takes for it.
    pub(crate) fn finalize(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        self.drop_covered();
        let mut triggers: Vec<_> = self.pending.drain().collect();
        triggers.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        // Triggers that block or allow alike share one position; each local data answer has its own.
        let mut shared: Vec<u32> = Vec::new();
        for ((owner, subdomains), (_, verdict)) in triggers {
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
            match (subdomains, owner.is_empty()) {
                (false, _) => self.exact.add_exact_src(&owner, at),
                (true, false) => self.wildcard.add_suffix_src(&owner, at),
                (true, true) => self.root_wildcard = Some(at),
            }
        }
        self.exact.finalize();
        self.wildcard.finalize();
        self.count_actions()
            .expect("each trigger points at the action pushed for it");
    }

    /// Drops the triggers that a `*.` owner of an earlier zone covers entirely: the owners below it
    /// and the `*.` owners below it. RPZ never takes them, since it takes the first zone's trigger.
    fn drop_covered(&mut self) {
        let (first, last) = self
            .pending
            .values()
            .fold((u32::MAX, 0), |(first, last), &(zone, _)| {
                (first.min(zone), last.max(zone))
            });
        if first == last {
            return;
        }
        let covered: Vec<(Box<str>, bool)> = {
            let wildcards: HashMap<&str, u32> = self
                .pending
                .iter()
                .filter(|((_, subdomains), _)| *subdomains)
                .map(|((owner, _), &(zone, _))| (&**owner, zone))
                .collect();
            self.pending
                .iter()
                .filter(|((owner, _), &(zone, _))| {
                    above(owner).any(|name| wildcards.get(name).is_some_and(|&other| other < zone))
                })
                .map(|(key, _)| key.clone())
                .collect()
        };
        for key in &covered {
            self.pending.remove(key);
        }
    }

    /// Moves frozen triggers back into `pending`, so that a trigger inserted after freezing still
    /// meets those on its owner and above it. They came from zones read before it, so they take
    /// the first zone's number.
    fn thaw(&mut self) {
        if self.actions.is_empty() {
            return;
        }
        let actions = std::mem::take(&mut self.actions);
        for (set, subdomains) in [(&mut self.exact, false), (&mut self.wildcard, true)] {
            let (exact, suffixes) = set.take_tables();
            for (owner, at) in exact.iter().chain(suffixes.iter()) {
                self.pending.insert(
                    (owner.into(), subdomains),
                    (0, actions[at as usize].clone()),
                );
            }
        }
        if let Some(at) = self.root_wildcard.take() {
            self.pending
                .insert(("".into(), true), (0, actions[at as usize].clone()));
        }
    }

    /// Counts the triggers that block and allow, after checking that each points at an action.
    fn count_actions(&mut self) -> Result<(), &'static str> {
        let (mut blocks, mut allows) = (0, 0);
        let positions = [&self.exact, &self.wildcard]
            .into_iter()
            .flat_map(DomainSet::source_entries)
            .map(|(at, _)| at)
            .chain(self.root_wildcard);
        for at in positions {
            match self.actions.get(at as usize) {
                Some(FilterVerdict::Allow) => allows += 1,
                Some(FilterVerdict::Block(_) | FilterVerdict::Drop) => blocks += 1,
                Some(FilterVerdict::Rewrite(_)) => {}
                None => return Err("RPZ trigger without an action"),
            }
        }
        (self.blocks, self.allows) = (blocks, allows);
        Ok(())
    }

    /// What each frozen trigger's source points at.
    pub(crate) fn actions(&self) -> &[FilterVerdict] {
        &self.actions
    }

    /// The position of the root wildcard's action; frozen, the compiled cache stores it.
    pub(crate) fn root_wildcard(&self) -> Option<u32> {
        self.root_wildcard
    }

    /// Triggers the compiled cache read back, checked so that each points at an action.
    pub(crate) fn frozen(
        exact: DomainSet,
        wildcard: DomainSet,
        root_wildcard: Option<u32>,
        actions: Vec<FilterVerdict>,
    ) -> Result<Self, &'static str> {
        let mut triggers = Self {
            exact,
            wildcard,
            root_wildcard,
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

    /// The owner, else the nearest `*.` owner above it, of which the root wildcard is the farthest.
    fn pick<'a>(&'a self, normalized: &'a str) -> Option<RpzTrigger<'a>> {
        let in_set = |set: &'a DomainSet, name: &'a str| {
            let (owner, at) = set.find(name, false)?;
            Some((owner, at, Some(set)))
        };
        let (owner, at, set) = in_set(&self.exact, normalized)
            .or_else(|| in_set(&self.wildcard, normalized.split_once('.')?.1))
            .or_else(|| {
                let at = self.root_wildcard.filter(|_| !normalized.is_empty())?;
                Some((ROOT_WILDCARD, at, None))
            })?;
        let verdict = self.actions.get(at as usize)?;
        Some(RpzTrigger {
            owner,
            verdict,
            stage: stage_of(verdict),
            set,
        })
    }

    /// For a trigger whose action was taken.
    pub(crate) fn record_hit(&self, trigger: &RpzTrigger<'_>) {
        match trigger.set {
            Some(set) => {
                set.hit(trigger.owner);
            }
            None => {
                self.root_wildcard_hits.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn enable_hits(&mut self) {
        self.exact.enable_hits();
        self.wildcard.enable_hits();
    }

    /// Owners, then `*.` owners; frozen, these are what the compiled cache stores.
    pub(crate) fn sets(&self) -> [&DomainSet; 2] {
        [&self.exact, &self.wildcard]
    }

    /// Each trigger's owner and hits, as the dashboard lists them.
    pub(crate) fn hit_entries(&self) -> impl Iterator<Item = (&str, u64)> + '_ {
        self.sets()
            .into_iter()
            .flat_map(DomainSet::hit_entries)
            .chain(self.root_wildcard_hit().map(|hits| (ROOT_WILDCARD, hits)))
    }

    /// The hits of each trigger.
    pub(crate) fn rule_hits(&self) -> impl Iterator<Item = u64> + '_ {
        self.sets()
            .into_iter()
            .flat_map(DomainSet::source_entries)
            .map(|(_, hits)| hits)
            .chain(self.root_wildcard_hit())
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

/// The names above a normalized `name`, nearest first, ending with the root, which is empty.
fn above(name: &str) -> impl Iterator<Item = &str> {
    suffixes(name)
        .skip(1)
        .chain((!name.is_empty()).then_some(""))
}

#[cfg(test)]
#[path = "../../../tests/unit/engine/rpz/qname.rs"]
mod tests;
