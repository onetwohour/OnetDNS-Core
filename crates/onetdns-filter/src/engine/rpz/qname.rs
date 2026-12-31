use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_core::{BlockResponse, FilterVerdict, MatchStage, RewriteTarget};
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

use crate::engine::domain_set::DomainSet;
use crate::engine::name::{normalize_str, suffixes};

/// What one message carries: 16 bytes an A record with a compressed owner, and the header.
const MAX_OWNER_RECORDS: usize = (MAX_DNS_WIRE_LEN - 12) / 16;

const ROOT_WILDCARD: &str = "*";

/// RPZ gives a name one trigger, so they stay apart from list rules.
#[derive(Debug, Default)]
pub struct RpzQnames {
    /// The key is the owner and whether it began with `*.`.
    pending: HashMap<(Box<str>, bool), (u32, FilterVerdict)>,
    exact: DomainSet,
    /// Suffixes, looked up with the parent of the query name so the owner does not match.
    wildcard: DomainSet,
    /// A domain set has no entry for the root.
    root_wildcard: Option<u32>,
    root_wildcard_hits: AtomicU64,
    actions: Vec<FilterVerdict>,
    blocks: usize,
    allows: usize,
}

pub(crate) struct RpzTrigger<'a> {
    pub(crate) owner: &'a str,
    pub(crate) verdict: &'a FilterVerdict,
    pub(crate) stage: MatchStage,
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
    /// The first zone's trigger stays, but local data records on one owner add up.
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

    pub(crate) fn finalize(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        self.drop_covered();
        let mut triggers: Vec<_> = self.pending.drain().collect();
        triggers.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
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

    /// RPZ takes the first zone's trigger, so these can never apply.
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

    /// Frozen triggers came from zones read before, so they take the first zone's number.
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

    pub(crate) fn actions(&self) -> &[FilterVerdict] {
        &self.actions
    }

    pub(crate) fn root_wildcard(&self) -> Option<u32> {
        self.root_wildcard
    }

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

    /// Inline, so an engine without triggers pays one branch.
    #[inline]
    pub(crate) fn lookup<'a>(&'a self, normalized: &'a str) -> Option<RpzTrigger<'a>> {
        if self.actions.is_empty() {
            return None;
        }
        self.pick(normalized)
    }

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

    pub(crate) fn sets(&self) -> [&DomainSet; 2] {
        [&self.exact, &self.wildcard]
    }

    pub(crate) fn hit_entries(&self) -> impl Iterator<Item = (&str, u64)> + '_ {
        self.sets()
            .into_iter()
            .flat_map(DomainSet::hit_entries)
            .chain(self.root_wildcard_hit().map(|hits| (ROOT_WILDCARD, hits)))
    }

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

fn above(name: &str) -> impl Iterator<Item = &str> {
    suffixes(name)
        .skip(1)
        .chain((!name.is_empty()).then_some(""))
}

#[cfg(test)]
#[path = "../../../tests/unit/engine/rpz/qname.rs"]
mod tests;
