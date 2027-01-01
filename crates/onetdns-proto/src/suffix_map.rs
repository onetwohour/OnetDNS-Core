//! Every suffix of a configured name is in the table, so a walk ends at the first that is not.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

use crate::labels::eq_ignore_case;

/// Odd, and spreads the low bits of a product into its high bits, where slot indexes come from.
pub const SPREAD: u64 = 0x9e37_79b9_7f4a_7c15;

/// Value index of a suffix that is not itself configured.
const PATH: u32 = u32::MAX;

/// Keys live in one arena addressed by 24 bits, next to an 8-bit length.
const MAX_KEY_BYTES: usize = 1 << 24;

#[derive(Debug, PartialEq, Eq)]
pub enum SuffixMapError {
    Duplicate(usize),
    TooLarge,
}

#[derive(Clone)]
pub struct SuffixMap<V> {
    /// Open addressing; a power of two long and at most half full. No two slots share a hash.
    slots: Box<[Slot]>,
    shift: u32,
    keys: Box<[u8]>,
    values: Box<[V]>,
    seed: u64,
    root: u32,
}

#[derive(Clone, Copy, Default)]
struct Slot {
    /// Zero only in an empty slot.
    hash: u64,
    /// Start in `keys` in the high 24 bits, length in the low 8.
    key: u32,
    value: u32,
}

impl<V> SuffixMap<V> {
    pub fn new(entries: Vec<(Vec<u8>, V)>) -> Result<Self, SuffixMapError> {
        let (names, values): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        let keys = names.concat().into_boxed_slice();
        // Every key takes a byte, so value indexes stay below PATH too.
        if keys.len() > MAX_KEY_BYTES {
            return Err(SuffixMapError::TooLarge);
        }
        let mut root = PATH;
        for (index, name) in names.iter().enumerate() {
            if name.as_slice() == [0] {
                if root != PATH {
                    return Err(SuffixMapError::Duplicate(index));
                }
                root = index as u32;
            }
        }
        let hasher = RandomState::new();
        // A new seed for the rare set where two suffixes share a hash.
        for attempt in 0u64.. {
            let seed = hasher.hash_one(attempt);
            if let Some(slots) = Self::table(&names, &keys, seed)? {
                return Ok(Self {
                    shift: 64 - slots.len().trailing_zeros(),
                    slots,
                    keys,
                    values: values.into_boxed_slice(),
                    seed,
                    root,
                });
            }
        }
        unreachable!("the seed loop returns")
    }

    fn table(
        names: &[Vec<u8>],
        keys: &[u8],
        seed: u64,
    ) -> Result<Option<Box<[Slot]>>, SuffixMapError> {
        let mut entries = Vec::new();
        let mut offset = 0;
        for (value, name) in names.iter().enumerate() {
            walk_suffixes(name, seed, |hash, start, suffix| {
                entries.push((
                    value,
                    Slot {
                        hash,
                        key: ((offset + start) as u32) << 8 | suffix.len() as u32,
                        value: if start == 0 { value as u32 } else { PATH },
                    },
                ));
                true
            });
            offset += name.len();
        }
        let len = (entries.len() * 2).next_power_of_two().max(8);
        let shift = 64 - len.trailing_zeros();
        let mut slots = vec![Slot::default(); len].into_boxed_slice();
        for (index, entry) in entries {
            let mut at = (entry.hash >> shift) as usize;
            loop {
                let slot = &mut slots[at];
                if slot.hash == 0 {
                    *slot = entry;
                    break;
                }
                if slot.hash == entry.hash {
                    if key_of(keys, *slot) != key_of(keys, entry) {
                        return Ok(None);
                    }
                    if entry.value != PATH {
                        if slot.value != PATH {
                            return Err(SuffixMapError::Duplicate(index));
                        }
                        slot.value = entry.value;
                    }
                    break;
                }
                at = (at + 1) & (len - 1);
            }
        }
        Ok(Some(slots))
    }

    pub fn longest(&self, qname: &[u8]) -> Option<&V> {
        let mut found = self.root;
        let named = walk_suffixes(qname, self.seed, |hash, _, suffix| {
            match self.find(hash, suffix) {
                Some(PATH) => true,
                Some(value) => {
                    found = value;
                    true
                }
                None => false,
            }
        });
        self.values.get(found as usize).filter(|_| named)
    }

    pub fn any(&self, qname: &[u8]) -> bool {
        if self.root != PATH {
            return true;
        }
        let mut covered = false;
        walk_suffixes(qname, self.seed, |hash, _, suffix| {
            match self.find(hash, suffix) {
                Some(PATH) => true,
                Some(_) => {
                    covered = true;
                    false
                }
                None => false,
            }
        });
        covered
    }

    fn find(&self, hash: u64, suffix: &[u8]) -> Option<u32> {
        let mut at = (hash >> self.shift) as usize;
        loop {
            let slot = self.slots[at];
            if slot.hash == hash {
                return if slot.value == PATH {
                    Some(PATH)
                } else {
                    eq_ignore_case(key_of(&self.keys, slot), suffix).then_some(slot.value)
                };
            }
            if slot.hash == 0 {
                return None;
            }
            at = (at + 1) & (self.slots.len() - 1);
        }
    }
}

/// Each key covers its name and every name under it.
#[derive(Clone, Default)]
pub struct SuffixSet(Option<SuffixMap<()>>);

impl SuffixSet {
    pub fn new(keys: impl IntoIterator<Item = Vec<u8>>) -> Result<Self, SuffixMapError> {
        let mut keys: Vec<_> = keys.into_iter().map(|key| (key, ())).collect();
        if keys.is_empty() {
            return Ok(Self(None));
        }
        keys.sort_unstable();
        keys.dedup();
        SuffixMap::new(keys).map(|names| Self(Some(names)))
    }

    /// `qname` is an uncompressed name on the wire, in any case.
    #[inline]
    pub fn covers(&self, qname: &[u8]) -> bool {
        self.0.as_ref().is_some_and(|names| names.any(qname))
    }
}

fn key_of(keys: &[u8], slot: Slot) -> &[u8] {
    &keys[(slot.key >> 8) as usize..][..(slot.key & 0xff) as usize]
}

fn walk_suffixes(name: &[u8], seed: u64, mut step: impl FnMut(u64, usize, &[u8]) -> bool) -> bool {
    // A name has at most 127 labels, each starting within its 255 bytes.
    let mut starts = [0u8; 127];
    let mut labels = 0;
    let mut at = 0;
    loop {
        let Some(&len) = name.get(at) else {
            return false;
        };
        if len == 0 {
            break;
        }
        let (Some(slot), Ok(start)) = (starts.get_mut(labels), u8::try_from(at)) else {
            return false;
        };
        *slot = start;
        labels += 1;
        at += 1 + usize::from(len);
    }
    let name = &name[..=at];
    let mut hash = seed;
    let mut end = at;
    for &start in starts[..labels].iter().rev() {
        let start = usize::from(start);
        hash = mix(hash, name, start, end);
        end = start;
        if !step(hash | 1, start, &name[start..]) {
            break;
        }
    }
    true
}

fn mix(mut hash: u64, name: &[u8], mut start: usize, end: usize) -> u64 {
    while end - start > 8 {
        hash = mix_word(hash, word_at(name, start));
        start += 8;
    }
    let len = end - start;
    // The last word is one load ending at `end`; the bytes before `start` shift out.
    let word = if end >= 8 {
        word_at(name, end - 8) >> (64 - 8 * len)
    } else {
        let mut word = [0u8; 8];
        word[..len].copy_from_slice(&name[start..end]);
        u64::from_le_bytes(word)
    };
    mix_word(hash, word)
}

fn word_at(name: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(name[at..at + 8].try_into().expect("eight bytes"))
}

fn mix_word(hash: u64, word: u64) -> u64 {
    (hash ^ lower_word(word)).wrapping_mul(SPREAD)
}

fn lower_word(word: u64) -> u64 {
    const ONES: u64 = 0x0101_0101_0101_0101;
    let low = word & (0x7f * ONES);
    // No byte carries into the next: each sum stays below 0x100.
    let from_a = low + (0x80 - u64::from(b'A')) * ONES;
    let past_z = low + (0x80 - u64::from(b'Z') - 1) * ONES;
    let upper = from_a & !past_z & !word & (0x80 * ONES);
    word | (upper >> 2)
}

#[cfg(test)]
#[path = "../tests/unit/suffix_map.rs"]
mod tests;
