//! Which addresses of a pool's range are free, and how often the others are referred to.

use std::collections::{BTreeMap, HashMap};

use onetdns_core::memory::{map_entry_bytes, tree_bytes};
use onetdns_core::shrink_if_sparse;

/// The free addresses of a range, kept as runs so that finding one does not walk the used ones.
pub(crate) struct FreeAddresses {
    first: u128,
    last: u128,
    /// The last address of each run by its first. Runs do not touch.
    runs: BTreeMap<u128, u128>,
    /// Where the next search starts: past the last address found, so that one just given back goes
    /// out after the others.
    cursor: u128,
}

impl FreeAddresses {
    /// What one address in use adds at most: the run it splits off.
    pub(crate) const TAKEN_BYTES: usize = tree_bytes::<u128, u128>().1;

    /// All addresses from `first` to `last`; none when they are the other way round.
    pub(crate) fn new(first: u128, last: u128) -> Self {
        Self {
            first,
            last,
            runs: (first <= last)
                .then_some((first, last))
                .into_iter()
                .collect(),
            cursor: first,
        }
    }

    /// The run holding `address`.
    fn run(&self, address: u128) -> Option<(u128, u128)> {
        let (&first, &last) = self.runs.range(..=address).next_back()?;
        (address <= last).then_some((first, last))
    }

    /// A free address, which stays free.
    pub(crate) fn find(&mut self) -> Option<u128> {
        let address = match self.run(self.cursor) {
            Some(_) => self.cursor,
            None => {
                let ahead = self.runs.range(self.cursor..).next();
                *ahead.or_else(|| self.runs.first_key_value())?.0
            }
        };
        self.cursor = address.wrapping_add(1);
        Some(address)
    }

    /// Whether the address was free; it no longer is.
    pub(crate) fn take(&mut self, address: u128) -> bool {
        let Some((first, last)) = self.run(address) else {
            return false;
        };
        if first < address {
            self.runs.insert(first, address - 1);
        } else {
            self.runs.remove(&first);
        }
        if address < last {
            self.runs.insert(address + 1, last);
        }
        true
    }

    /// Frees the address. Outside the range it does nothing.
    pub(crate) fn give_back(&mut self, address: u128) {
        if !(self.first..=self.last).contains(&address) || self.run(address).is_some() {
            return;
        }
        let before = address.checked_sub(1).and_then(|last| self.run(last));
        let after = address
            .checked_add(1)
            .and_then(|first| self.runs.remove(&first));
        self.runs.insert(
            before.map_or(address, |(first, _)| first),
            after.unwrap_or(address),
        );
    }
}

/// References to each address from leases, offers, declines and static assignments. An address
/// without any is free.
pub(super) struct AddressUse {
    references: HashMap<u32, u32>,
    free: FreeAddresses,
}

impl AddressUse {
    /// What one address in use adds at most: its count of references and the run it splits off.
    pub(super) const ADDRESS_BYTES: usize =
        map_entry_bytes::<(u32, u32)>() + FreeAddresses::TAKEN_BYTES;

    pub(super) fn new(first: u32, last: u32, capacity: usize) -> Self {
        Self {
            references: HashMap::with_capacity(capacity),
            free: FreeAddresses::new(first.into(), last.into()),
        }
    }

    pub(super) fn references(&self, ip: u32) -> u32 {
        self.references.get(&ip).copied().unwrap_or(0)
    }

    /// Addresses in use.
    pub(super) fn len(&self) -> usize {
        self.references.len()
    }

    pub(super) fn occupy(&mut self, ip: u32) {
        let references = self.references.entry(ip).or_insert(0);
        if *references == 0 {
            self.free.take(ip.into());
        }
        *references = references.saturating_add(1);
    }

    pub(super) fn vacate(&mut self, ip: u32) {
        let Some(references) = self.references.get_mut(&ip) else {
            return;
        };
        if *references <= 1 {
            self.references.remove(&ip);
            self.free.give_back(ip.into());
        } else {
            *references -= 1;
        }
    }

    /// A free address, which stays free until it is occupied.
    pub(super) fn find_free(&mut self) -> Option<u32> {
        self.free
            .find()
            .and_then(|address| u32::try_from(address).ok())
    }

    pub(super) fn shrink_if_sparse(&mut self) {
        shrink_if_sparse(&mut self.references);
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.references.capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::fuzz::Rng;
    use std::collections::BTreeSet;

    /// At both ends of the address space, where the neighbor of an address does not exist.
    #[test]
    fn runs_hold_what_a_set_of_free_addresses_would() {
        for (first, last) in [(0, 40), (u128::MAX - 40, u128::MAX)] {
            let mut free = FreeAddresses::new(first, last);
            let mut model: BTreeSet<u128> = (first..=last).collect();
            let mut cursor = first;
            let mut rng = Rng::new(7);
            for _ in 0..20_000 {
                let address = first.wrapping_add(rng.below(48) as u128);
                match rng.below(3) {
                    0 => assert_eq!(free.take(address), model.remove(&address)),
                    1 => {
                        free.give_back(address);
                        if (first..=last).contains(&address) {
                            model.insert(address);
                        }
                    }
                    _ => {
                        let expected = model.range(cursor..).next().or_else(|| model.first());
                        assert_eq!(free.find(), expected.copied());
                        if let Some(&found) = expected {
                            cursor = found.wrapping_add(1);
                        }
                    }
                }
                let runs: Vec<_> = free.runs.iter().collect();
                assert!(runs.windows(2).all(|pair| pair[0].1 + 1 < *pair[1].0));
                assert!(runs
                    .iter()
                    .flat_map(|(&first, &last)| first..=last)
                    .eq(model.iter().copied()));
            }
        }
    }

    #[test]
    fn a_range_that_ends_before_it_starts_is_empty() {
        let mut free = FreeAddresses::new(2, 1);
        free.give_back(1);
        free.give_back(2);
        assert_eq!(free.find(), None);
    }
}
