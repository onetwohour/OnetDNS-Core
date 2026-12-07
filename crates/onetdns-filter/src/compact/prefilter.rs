//! A blocked Bloom filter over a map's names, checked before the automaton is walked.

use std::mem::size_of;

use super::codec::filled_vec;

/// About 0.4% of names outside the set pass a [`Prefilter`] this size.
const PREFILTER_BITS_PER_NAME: usize = 12;
const PREFILTER_BLOCK_BITS: usize = 512;
/// In smaller sets a walk that finds nothing ends about as fast as hashing every suffix.
const PREFILTER_MIN_NAMES: usize = 256;
/// One odd multiplier per word, so a name's bits in the eight words are independent.
const PREFILTER_SALTS: [u32; 8] = [
    0x47b6_137b,
    0x4497_4d91,
    0x8824_ad5b,
    0xa2b7_289d,
    0x7054_95c7,
    0x2df1_424b,
    0x9efc_4947,
    0x5c6b_fb31,
];

#[derive(Debug, Default)]
/// A blocked Bloom filter over a map's names. A name sets one bit in each word of one 64-byte
/// block, so a check reads one cache line. A name it rejects is not in the map; one it passes is
/// still walked, so it never decides a match.
pub(super) struct Prefilter {
    /// Empty means every name may be in the map.
    pub(super) blocks: Box<[[u64; 8]]>,
}

impl Prefilter {
    /// Empty, sized for `names`. None for a set too small to gain from one, or when it cannot be
    /// allocated; every lookup then walks, which is still correct.
    pub(super) fn for_names(names: usize) -> Option<Self> {
        if names < PREFILTER_MIN_NAMES {
            return None;
        }
        let blocks = names
            .checked_mul(PREFILTER_BITS_PER_NAME)?
            .div_ceil(PREFILTER_BLOCK_BITS);
        let blocks = filled_vec(
            blocks,
            [0u64; 8],
            "Out of memory storing the compact filter prefilter",
        )
        .ok()?;
        Some(Self {
            blocks: blocks.into_boxed_slice(),
        })
    }

    pub(super) fn insert(&mut self, name: &[u8]) {
        let hash = name_hash(name);
        let index = self.block_index(hash);
        for (word, bits) in self.blocks[index].iter_mut().enumerate() {
            *bits |= prefilter_bit(hash, word);
        }
    }

    #[inline]
    fn block_index(&self, hash: u64) -> usize {
        (((hash >> 32) * self.blocks.len() as u64) >> 32) as usize
    }

    /// Checks all eight words without stopping early, so no branch waits on the block's load.
    #[inline]
    fn passes(&self, hash: u64) -> bool {
        let block = &self.blocks[self.block_index(hash)];
        block.iter().enumerate().fold(true, |all, (word, bits)| {
            all & (bits & prefilter_bit(hash, word) != 0)
        })
    }

    #[inline]
    pub(super) fn may_contain(&self, name: &[u8]) -> bool {
        self.blocks.is_empty() || self.passes(name_hash(name))
    }

    /// Whether any suffix starting at a label boundary may be in the map. The hash is built from
    /// the end, so each suffix's hash is on hand when its boundary is reached. Every boundary is
    /// checked before deciding, so the blocks load in parallel.
    #[inline]
    pub(super) fn may_contain_suffix(&self, name: &[u8]) -> bool {
        if self.blocks.is_empty() {
            return true;
        }
        let mut state = NAME_HASH_SEED;
        let mut any = false;
        for at in (0..name.len()).rev() {
            state = absorb(state, name[at]);
            if at == 0 || name[at - 1] == b'.' {
                any |= self.passes(finish(state));
            }
        }
        any
    }

    pub(super) fn storage_bytes(&self) -> usize {
        self.blocks.len() * size_of::<[u64; 8]>()
    }
}

const NAME_HASH_SEED: u64 = 0xcbf2_9ce4_8422_2325;

/// Hashes from the last byte to the first, as [`Prefilter::may_contain_suffix`] reads suffixes.
#[inline]
fn name_hash(name: &[u8]) -> u64 {
    finish(
        name.iter()
            .rev()
            .fold(NAME_HASH_SEED, |state, byte| absorb(state, *byte)),
    )
}

#[inline]
fn absorb(state: u64, byte: u8) -> u64 {
    (state ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
}

/// Spreads every input bit over the whole word; the byte step alone leaves the high bits weak.
#[inline]
pub(super) fn finish(mut hash: u64) -> u64 {
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    hash ^ hash >> 33
}

#[inline]
fn prefilter_bit(hash: u64, word: usize) -> u64 {
    1 << ((hash as u32).wrapping_mul(PREFILTER_SALTS[word]) >> 26)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compact::testing::compact;

    #[test]
    /// The prefilter may let an absent name through but must never stop a present one, at any
    /// label boundary.
    fn prefilter_passes_every_entry_and_its_subdomains() {
        let fillers: Vec<String> = (0..PREFILTER_MIN_NAMES)
            .map(|n| format!("filler{n}.test"))
            .collect();
        let mut entries = vec![
            ("ads.example.com", 1),
            ("tracker.test", 2),
            ("한글.example", 3),
            ("x", 4),
        ];
        entries.extend(fillers.iter().map(|name| (name.as_str(), 5)));
        let map = compact(&entries);
        assert!(
            !map.prefilter.blocks.is_empty(),
            "사전 필터가 붙지 않았습니다"
        );
        for (query, expected) in [
            ("ads.example.com", Some("ads.example.com")),
            ("deep.ads.example.com", Some("ads.example.com")),
            ("a.b.tracker.test", Some("tracker.test")),
            ("사이트.한글.example", Some("한글.example")),
            ("y.x", Some("x")),
            ("example.com", None),
            ("bads.example.com", None),
        ] {
            assert_eq!(
                map.lookup_suffix(query).map(|found| found.key),
                expected,
                "{query}"
            );
        }
        assert!(map.lookup_exact("tracker.test").is_some());
        assert!(map.lookup_exact("deep.tracker.test").is_none());

        let rejected = (0..1000)
            .filter(|n| {
                !map.prefilter
                    .may_contain(format!("absent{n}.test").as_bytes())
            })
            .count();
        assert!(
            rejected > 900,
            "rejected only {rejected} of 1000 absent names"
        );
    }
}
