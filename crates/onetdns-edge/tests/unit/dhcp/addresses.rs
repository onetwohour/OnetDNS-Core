use super::*;
use onetdns_core::fuzz::Rng;
use std::collections::BTreeSet;

impl AddressUse {
    pub(crate) fn capacity(&self) -> usize {
        self.references.capacity()
    }
}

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
