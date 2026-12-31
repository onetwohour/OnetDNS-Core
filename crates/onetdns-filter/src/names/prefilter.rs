use super::Trie;

/// About 0.4% of names outside the set pass.
const PREFILTER_BITS_PER_NAME: usize = 12;
const PREFILTER_BLOCK_BITS: usize = 512;
/// In smaller sets a walk that finds nothing is about as fast as hashing every suffix.
const PREFILTER_MIN_NAMES: usize = 256;
/// Odd, so the eight bits of a name are independent.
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

/// Eight bits in one 64-byte block, so a check reads one cache line.
#[derive(Debug, Default)]
pub(super) struct Prefilter {
    blocks: Box<[[u64; 8]]>,
}

impl Prefilter {
    pub(super) fn bytes_for(names: usize) -> usize {
        if names < PREFILTER_MIN_NAMES {
            return 0;
        }
        let blocks = (names * PREFILTER_BITS_PER_NAME).div_ceil(PREFILTER_BLOCK_BITS);
        blocks * size_of::<[u64; 8]>()
    }

    pub(super) fn of(names: &Trie) -> Self {
        let blocks = Self::bytes_for(names.len()) / size_of::<[u64; 8]>();
        let mut filter = Self {
            blocks: vec![[0; 8]; blocks].into_boxed_slice(),
        };
        if filter.blocks.is_empty() {
            return filter;
        }
        let mut left = vec![(names.root(), NAME_HASH_SEED)];
        while let Some((block, state)) = left.pop() {
            let Some(block) = block else {
                filter.insert(finish(state));
                continue;
            };
            if block.terminal() {
                filter.insert(finish(state));
            }
            for (label, edge) in block.edges() {
                let state = edge
                    .text
                    .iter()
                    .rev()
                    .copied()
                    .fold(absorb(state, label), absorb);
                left.push((edge.child.and_then(|at| names.block(at)), state));
            }
        }
        filter
    }

    fn insert(&mut self, hash: u64) {
        let index = self.block_index(hash);
        for (word, bits) in self.blocks[index].iter_mut().enumerate() {
            *bits |= prefilter_bit(hash, word);
        }
    }

    #[inline]
    fn block_index(&self, hash: u64) -> usize {
        (((hash >> 32) * self.blocks.len() as u64) >> 32) as usize
    }

    /// No early exit, so no branch waits on the block's load.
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

    /// Hashed from the end, so every suffix's hash is at hand and the blocks load in parallel.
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

/// The byte step alone leaves the high bits weak.
#[inline]
fn finish(mut hash: u64) -> u64 {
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
#[path = "../../tests/unit/names/prefilter.rs"]
mod tests;
