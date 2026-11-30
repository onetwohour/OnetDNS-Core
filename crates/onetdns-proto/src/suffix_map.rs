//! Configured names mapped to values, looked up by the suffixes of a query name.
//!
//! A query is walked from its last label inward, hashing one more label per step. Every suffix of a
//! configured name is in the table, so the walk ends at the first suffix that is not: most names
//! leave after one or two probes, however many names are configured.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

/// Odd, and spreads the low bits of a product into its high bits, where slot indexes come from.
pub(super) const SPREAD: u64 = 0x9e37_79b9_7f4a_7c15;

/// Value index of a suffix that is not itself configured.
const PATH: u32 = u32::MAX;

/// Keys live in one arena addressed by 24 bits, next to an 8-bit length.
const MAX_KEY_BYTES: usize = 1 << 24;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum SuffixMapError {
    /// Index of a key given twice.
    Duplicate(usize),
    TooLarge,
}

pub(super) struct SuffixMap<V> {
    /// Open addressing; a power of two long and at most half full. No two slots share a hash.
    slots: Box<[Slot]>,
    /// Shifts a hash down to a slot index.
    shift: u32,
    /// The configured names in canonical wire form, back to back.
    keys: Box<[u8]>,
    values: Box<[V]>,
    seed: u64,
    /// Value index of the root, which every name ends with.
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
    /// Keys are canonical wire names.
    pub(super) fn new(entries: Vec<(Vec<u8>, V)>) -> Result<Self, SuffixMapError> {
        let (names, values): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        let keys = names.concat().into_boxed_slice();
        // Every key is at least one byte, so this also keeps value indexes below PATH.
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

    /// None when two different suffixes share a hash under `seed`.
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

    /// The value of the longest configured suffix of `qname`, which is uncompressed wire in any
    /// case.
    pub(super) fn longest(&self, qname: &[u8]) -> Option<&V> {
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

    /// Whether any suffix of `qname` is configured. Stops at the shortest.
    pub(super) fn any(&self, qname: &[u8]) -> bool {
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

    /// The slot's value index when `suffix` is a configured name or a suffix of one. Hashes are
    /// unique in the table, so only a configured name needs its bytes compared: a suffix that
    /// merely shares the hash of another suffix only walks one label further.
    fn find(&self, hash: u64, suffix: &[u8]) -> Option<u32> {
        let mut at = (hash >> self.shift) as usize;
        loop {
            let slot = self.slots[at];
            if slot.hash == hash {
                return if slot.value == PATH {
                    Some(PATH)
                } else {
                    key_of(&self.keys, slot)
                        .eq_ignore_ascii_case(suffix)
                        .then_some(slot.value)
                };
            }
            if slot.hash == 0 {
                return None;
            }
            at = (at + 1) & (self.slots.len() - 1);
        }
    }
}

fn key_of(keys: &[u8], slot: Slot) -> &[u8] {
    &keys[(slot.key >> 8) as usize..][..(slot.key & 0xff) as usize]
}

/// Calls `step` with the hash, start, and bytes of each suffix of `name`, from the last label
/// inward, until it returns false. Case does not change the hash. False when `name` is not
/// uncompressed wire.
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

/// Mixes `name[start..end]` into `hash`, one multiply per eight bytes.
fn mix(mut hash: u64, name: &[u8], mut start: usize, end: usize) -> u64 {
    while end - start > 8 {
        hash = mix_word(hash, word_at(name, start));
        start += 8;
    }
    let len = end - start;
    // Labels are short, so the last word is one load ending at `end` when the name has room
    // before it; the bytes before `start` shift out.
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

/// ASCII lowercase of eight bytes at once. Length bytes are at most 63, below every uppercase
/// letter.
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
mod tests {
    use super::*;
    use onetdns_proto::Name;

    fn key(name: &str) -> Vec<u8> {
        Name::from_str(name).unwrap().canonical_key()
    }

    fn wire(name: &str) -> Vec<u8> {
        Name::from_str(name)
            .unwrap()
            .as_uncompressed_wire()
            .to_vec()
    }

    fn map(names: &[&str]) -> SuffixMap<usize> {
        SuffixMap::new(names.iter().map(|name| key(name)).zip(0..).collect()).unwrap()
    }

    #[test]
    fn the_longest_configured_suffix_wins_on_label_boundaries_in_any_case() {
        let map = map(&["example", "a.Example", "deep.b.example"]);
        let longest = |name: &str| map.longest(&wire(name)).copied();
        assert_eq!(longest("x.A.example"), Some(1));
        assert_eq!(longest("a.example"), Some(1));
        assert_eq!(
            longest("b.example"),
            Some(0),
            "설정한 이름의 접미사일 뿐이면 더 짧은 이름이 맞습니다"
        );
        assert_eq!(longest("x.deep.B.example"), Some(2));
        assert_eq!(longest("ba.example"), Some(0));
        assert_eq!(longest("example.org"), None);
        assert_eq!(longest("org"), None);
        let dotted = Name::from_labels(vec![b"x.a".to_vec(), b"example".to_vec()]).unwrap();
        assert_eq!(
            map.longest(dotted.as_uncompressed_wire()).copied(),
            Some(0),
            "레이블 안의 점은 레이블 경계가 아닙니다"
        );
        assert_eq!(
            map.longest(b"\x01a\x07example"),
            None,
            "루트로 끝나지 않으면 이름이 아닙니다"
        );

        assert!(map.any(&wire("x.a.example")));
        assert!(!map.any(&wire("example.org")));
    }

    #[test]
    fn the_root_backs_every_name() {
        let map = map(&["a.example", "."]);
        assert_eq!(map.longest(&wire("other.test")).copied(), Some(1));
        assert_eq!(map.longest(&wire("x.a.example")).copied(), Some(0));
        assert!(map.any(&wire("other.test")));
        assert_eq!(
            map.longest(b"a").copied(),
            None,
            "이름이 아니면 루트도 맞지 않습니다"
        );
    }

    #[test]
    fn a_name_given_twice_is_reported() {
        let entries = |names: &[&str]| names.iter().map(|name| (key(name), ())).collect();
        assert_eq!(
            SuffixMap::new(entries(&["a.example", "b.example", "A.example."])).err(),
            Some(SuffixMapError::Duplicate(2))
        );
        assert_eq!(
            SuffixMap::new(entries(&[".", "x", "."])).err(),
            Some(SuffixMapError::Duplicate(2))
        );
        assert!(
            SuffixMap::new(entries(&["x.a.example", "a.example"])).is_ok(),
            "다른 이름의 접미사를 따로 설정하는 것은 중복이 아닙니다"
        );
    }

    #[test]
    fn raw_octets_and_their_replacement_stay_apart() {
        let map = map(&["\u{fffd}"]);
        assert!(map.any(&wire("\u{fffd}")));
        let raw = Name::from_labels(vec![vec![0xff]]).unwrap();
        assert!(!map.any(raw.as_uncompressed_wire()));
    }

    #[test]
    fn labels_hash_the_same_whichever_way_they_are_read() {
        let map = map(&["a.b", "long-label-name.example"]);
        assert!(
            map.any(&wire("0123456789.A.b")),
            "짧은 키와 긴 질의는 레이블을 다른 방법으로 읽어도 같은 해시를 내야 합니다"
        );
        assert!(map.any(&wire("x.LONG-label-name.example")));
        assert!(!map.any(&wire("x.long-label-nam.example")));
    }

    #[test]
    fn many_names_sharing_suffixes_all_stay_findable() {
        let names: Vec<String> = (0..2000)
            .map(|i| format!("n{i}.zone{}.example", i % 7))
            .collect();
        let map = SuffixMap::new(names.iter().map(|name| key(name)).zip(0..).collect()).unwrap();
        for i in 0..2000 {
            assert_eq!(
                map.longest(&wire(&format!("www.n{i}.zone{}.example", i % 7))),
                Some(&i)
            );
            assert!(!map.any(&wire(&format!("n{i}.zone{}.example", (i + 1) % 7))));
        }
        assert!(
            !map.any(&wire("zone1.example")),
            "설정한 이름의 접미사일 뿐인 이름은 대상이 아닙니다"
        );
    }

    #[test]
    fn eight_bytes_lowercase_like_one() {
        for byte in 0..=u8::MAX {
            let lane = |b: u8| u64::from_le_bytes([b, b'Q', 0x80 | b, b'a', b, 63, b'Z', b]);
            assert_eq!(
                lower_word(lane(byte)),
                u64::from_le_bytes(lane(byte).to_le_bytes().map(|b| b.to_ascii_lowercase())),
                "{byte:#04x}"
            );
        }
    }
}
