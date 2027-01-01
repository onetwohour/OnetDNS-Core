use std::collections::HashMap;
use std::hash::BuildHasher;

use onetdns_core::{FilterVerdict, RewriteTarget};
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_proto::RData;

use crate::engine::{DomainSet, RpzAction, RpzNames};
use crate::names::{reversed, shared, KeySort, MapBuilder, Run, KEY_MAX};

/// What one message carries: 16 bytes an A record with a compressed owner, and the header.
const MAX_OWNER_RECORDS: usize = (MAX_DNS_WIRE_LEN - 12) / 16;

const NUMBER: usize = size_of::<u32>();
const _: () = assert!(KEY_MAX + 1 + NUMBER <= Run::LONGEST_ENTRY);

#[derive(Default)]
pub(super) struct Triggers {
    owners: KeySort<(), NUMBER>,
    actions: Actions,
}

impl Triggers {
    pub(super) fn push(&mut self, owner: &str, subdomains: bool, action: RpzAction) {
        if owner.len() <= KEY_MAX {
            let key = reversed(owner).chain([u8::from(subdomains)]);
            let number = self.actions.number(action);
            self.owners.push((), key, number.to_be_bytes());
        }
    }

    pub(super) fn held(&self) -> usize {
        self.owners.held() + self.actions.held()
    }

    /// `None` when the triggers take more than `room`.
    pub(super) fn build(self, room: usize) -> Option<RpzNames> {
        let mut owners = self.owners.merge();
        let mut actions = self.actions;
        let (mut exact, mut wildcards) = (MapBuilder::default(), MapBuilder::default());
        let mut root_wildcard = None;
        let mut above = WildcardsAbove::default();
        let mut choice = Choice::default();
        loop {
            let key =
                owners.next(|(), number| choice.add(u32::from_be_bytes(number), &actions.all));
            let Some((&subdomains, owner)) = key.and_then(<[u8]>::split_last) else {
                break;
            };
            let number = choice.take(&mut actions);
            let zone = actions.all[number as usize].zone;
            if above.covers(owner, zone) {
                continue;
            }
            match (subdomains != 0, owner.is_empty()) {
                (false, _) => exact.push(owner, number),
                (true, false) => wildcards.push(owner, number),
                (true, true) => root_wildcard = Some(number),
            }
            if subdomains != 0 {
                above.push(owner, zone);
            }
            if owners.unread() + exact.held() + wildcards.held() + actions.held() > room {
                return None;
            }
        }
        let names = DomainSet::new(exact.finish(), wildcards.finish());
        let triggers = RpzNames::new(names, root_wildcard, actions.all.into_boxed_slice());
        Some(triggers.expect("each trigger has the number of its action"))
    }
}

/// The first zone's trigger stays, and of that zone the last, but its local data adds up.
#[derive(Default)]
struct Choice(Vec<u32>);

fn local_data(action: &RpzAction) -> Option<&[RData]> {
    match &action.verdict {
        FilterVerdict::Rewrite(RewriteTarget::Records(records)) => Some(records),
        _ => None,
    }
}

impl Choice {
    fn add(&mut self, number: u32, actions: &[RpzAction]) {
        if let Some(&first) = self.0.first() {
            let (kept, next) = (&actions[first as usize], &actions[number as usize]);
            if kept.zone != next.zone || self.0.contains(&number) {
                return;
            }
            if local_data(kept).and(local_data(next)).is_none() {
                self.0.clear();
            }
        }
        if self.0.len() < MAX_OWNER_RECORDS {
            self.0.push(number);
        }
    }

    fn take(&mut self, actions: &mut Actions) -> u32 {
        let first = self.0[0];
        if self.0.len() > 1 {
            let zone = actions.all[first as usize].zone;
            let records = self
                .0
                .iter()
                .filter_map(|&at| local_data(&actions.all[at as usize]));
            let verdict = FilterVerdict::Rewrite(RewriteTarget::Records(
                records.flatten().cloned().collect(),
            ));
            self.0.clear();
            return actions.number(RpzAction { zone, verdict });
        }
        self.0.clear();
        first
    }
}

#[derive(Default)]
struct WildcardsAbove {
    nearest: Vec<u8>,
    ends: Vec<(usize, u32)>,
}

impl WildcardsAbove {
    /// RPZ takes the first zone's trigger, so one that an earlier zone covers never applies.
    fn covers(&mut self, owner: &[u8], zone: u32) -> bool {
        let shared = shared(&self.nearest, owner);
        while self.ends.pop_if(|(end, _)| *end > shared).is_some() {}
        self.ends.iter().any(|&(end, first)| {
            let below = owner.get(end).is_some_and(|&next| end == 0 || next == b'.');
            below && first < zone
        })
    }

    fn push(&mut self, owner: &[u8], zone: u32) {
        self.nearest.clear();
        self.nearest.extend_from_slice(owner);
        self.ends.push((owner.len(), zone));
    }
}

#[derive(Default)]
struct Actions {
    all: Vec<RpzAction>,
    numbers: HashMap<u64, u32>,
    last: u32,
    heap: usize,
}

impl Actions {
    fn number(&mut self, action: RpzAction) -> u32 {
        if self.all.get(self.last as usize) != Some(&action) {
            self.last = self.find_or_add(action);
        }
        self.last
    }

    fn find_or_add(&mut self, action: RpzAction) -> u32 {
        let hash = self.numbers.hasher().hash_one(&action);
        if let Some(&known) = self.numbers.get(&hash) {
            if self.all[known as usize] == action {
                return known;
            }
        }
        let number = u32::try_from(self.all.len()).expect("RPZ actions stay under 2^32 entries");
        self.heap += action.verdict.heap_bytes();
        self.all.push(action);
        self.numbers.insert(hash, number);
        number
    }

    fn held(&self) -> usize {
        let numbers = match self.numbers.capacity() {
            0 => 0,
            entries => entries.next_power_of_two() * (size_of::<(u64, u32)>() + 1),
        };
        self.all.capacity() * size_of::<RpzAction>() + numbers + self.heap
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/loader/rpz/triggers.rs"]
mod tests;
