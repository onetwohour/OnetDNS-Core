//! The map as bytes: writing it, and reading it back with the whole structure checked.

use super::layout::{Block, HEADER_COUNT_MASK, HEADER_TERMINAL};
use super::prefilter::Prefilter;
use super::source::{decode_source_table, source_wire_len, SOURCE_EMPTY};
use super::{CompactDomainMap, NONE};

pub(super) const MAP_HEADER_BYTES: usize = 13;

const MAX_ENCODED_MAP_BYTES: usize = 512 * 1024 * 1024;

impl CompactDomainMap {
    #[cfg(test)]
    pub(crate) fn encode_into(&self, output: &mut Vec<u8>) -> Result<(), &'static str> {
        let encoded_len = self
            .encoded_len()
            .ok_or("Compact map size computation overflowed")?;
        if encoded_len > MAX_ENCODED_MAP_BYTES {
            return Err("Compact filter map is too large");
        }
        output
            .try_reserve(encoded_len)
            .map_err(|_| "Out of memory storing the compact filter map")?;
        self.encode_chunks(&mut |bytes| output.extend_from_slice(bytes))
    }

    pub(crate) fn encode_chunks(&self, output: &mut impl FnMut(&[u8])) -> Result<(), &'static str> {
        let encoded_len = self
            .encoded_len()
            .ok_or("Compact map size computation overflowed")?;
        if encoded_len > MAX_ENCODED_MAP_BYTES {
            return Err("Compact filter map is too large");
        }
        for value in [self.states.len(), self.sources.len(), self.tail_bytes.len()] {
            let value =
                u32::try_from(value).map_err(|_| "Compact filter map length exceeds 32 bits")?;
            output(&value.to_le_bytes());
        }
        output(&[self.sources.wire_kind()]);
        output(&self.states);
        output(&self.tail_bytes);
        self.sources.encode_payload_chunks(output);
        Ok(())
    }

    /// Validates the whole structure after reading: block bounds, edge targets, cycles,
    /// reachability, and partial ranks. Using it with any of these wrong would send the verdict
    /// path into an infinite loop or a wrong read.
    pub(crate) fn decode_from(input: &mut impl DecodeInput) -> Result<Self, &'static str> {
        let states_len = read_u32(input)? as usize;
        let entries_len = read_u32(input)? as usize;
        let tail_len = read_u32(input)? as usize;
        let source_kind = read_u8(input)?;
        if states_len == 0 && entries_len == 0 && tail_len == 0 {
            return if source_kind == SOURCE_EMPTY {
                Ok(Self::default())
            } else {
                Err("Invalid source format for an empty compact map")
            };
        }
        if states_len == 0 || entries_len == 0 {
            return Err("Compact domain map state is incomplete");
        }
        let source_bytes = source_wire_len(source_kind, entries_len)?;
        let body_len = states_len
            .checked_add(tail_len)
            .and_then(|bytes| bytes.checked_add(source_bytes))
            .ok_or("Could not compute compact domain map size")?;
        let encoded_len = MAP_HEADER_BYTES
            .checked_add(body_len)
            .ok_or("Could not compute compact domain map size")?;
        if encoded_len > MAX_ENCODED_MAP_BYTES || body_len > input.remaining() {
            return Err("Invalid compact map serialized length");
        }

        let states = input.take_vec(states_len, "Out of memory storing compact filter states")?;
        let tail_bytes =
            input.take_vec(tail_len, "Out of memory storing compact filter tail bytes")?;
        let sources = decode_source_table(
            input,
            entries_len,
            source_kind,
            "Out of memory storing compact filter sources",
        )?;
        let mut map = Self {
            states: states.into_boxed_slice(),
            tail_bytes: tail_bytes.into_boxed_slice(),
            prefilter: Prefilter::default(),
            sources,
        };
        // Validation visits every name anyway, so the prefilter is filled on the way.
        let mut prefilter = Prefilter::for_names(map.len());
        map.validate_decoded(|name| {
            if let Some(prefilter) = prefilter.as_mut() {
                prefilter.insert(name.as_bytes());
            }
        })?;
        map.prefilter = prefilter.unwrap_or_default();
        Ok(map)
    }

    fn encoded_len(&self) -> Option<usize> {
        MAP_HEADER_BYTES
            .checked_add(self.states.len())?
            .checked_add(self.tail_bytes.len())?
            .checked_add(self.sources.wire_len()?)
    }

    #[expect(clippy::too_many_lines)]
    fn validate_decoded(&self, mut each_name: impl FnMut(&str)) -> Result<(), &'static str> {
        // The blocks must parse one after another up to the end, and an edge may point only where
        // one starts; any other position would read labels out of record bytes.
        let len = self.states.len();
        let mut starts = filled_vec(
            len.div_ceil(64),
            0u64,
            "Out of memory storing compact filter state positions",
        )?;
        let mut state_count = 0usize;
        let mut end = 0usize;
        for (at, block) in self.blocks() {
            let header = self.header(at).unwrap_or(u16::MAX);
            if header & !(HEADER_COUNT_MASK | HEADER_TERMINAL) != 0 {
                return Err("Compact filter state header has unused bits set");
            }
            if block.labels.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err("Compact filter edge labels are not sorted");
            }
            starts[at / 64] |= 1 << (at % 64);
            state_count += 1;
            end = at + block.len();
        }
        if end != len {
            return Err("Compact filter state blocks do not fill the state data");
        }
        let mut before = reserved_vec(
            starts.len(),
            "Out of memory storing compact filter state positions",
        )?;
        let mut seen = 0usize;
        for word in &starts {
            before.push(seen);
            seen += word.count_ones() as usize;
        }
        let index_of = |at: u32| -> Option<usize> {
            let at = at as usize;
            let word = *starts.get(at / 64)?;
            let bit = at % 64;
            (word >> bit & 1 == 1)
                .then(|| before[at / 64] + (word & ((1u64 << bit) - 1)).count_ones() as usize)
        };

        for (_, block) in self.blocks() {
            for position in 0..block.labels.len() {
                let (target, _, tail) = block
                    .edge(position)
                    .ok_or("Compact filter edge record is missing")?;
                if index_of(target).is_none() {
                    return Err("Invalid compact filter edge target");
                }
                // Position 0 is the none marker and must not be read as bytes.
                if tail != 0 {
                    let tail = tail as usize;
                    let Some(length) = self.tail_bytes.get(tail).map(|value| *value as usize)
                    else {
                        return Err("Compact filter edge points to a missing tail");
                    };
                    if length == 0 || tail + 1 + length > self.tail_bytes.len() {
                        return Err("Invalid compact filter tail length");
                    }
                }
            }
        }

        const VISITING: u32 = NONE - 1;
        let mut calculated = filled_vec(
            state_count,
            NONE,
            "Out of memory storing compact filter graph counts",
        )?;
        let mut stack = reserved_vec(
            state_count.min(256),
            "Out of memory storing the compact filter traversal stack",
        )?;
        let target_index = |block: Block<'_>, position: usize| -> Result<usize, &'static str> {
            let (target, _, _) = block
                .edge(position)
                .ok_or("Compact filter edge record is missing")?;
            index_of(target).ok_or("Invalid compact filter edge target")
        };
        calculated[0] = VISITING;
        stack.push((0usize, 0usize));
        while let Some((at, next_edge)) = stack.last_mut() {
            let at = *at;
            let block = self
                .block(at)
                .ok_or("Compact filter state is out of range")?;
            if *next_edge < block.labels.len() {
                let (target_at, _, _) = block
                    .edge(*next_edge)
                    .ok_or("Compact filter edge record is missing")?;
                *next_edge += 1;
                let target = index_of(target_at).ok_or("Invalid compact filter edge target")?;
                match calculated[target] {
                    NONE => {
                        calculated[target] = VISITING;
                        if stack.len() == stack.capacity() {
                            stack.try_reserve(1).map_err(|_| {
                                "Out of memory storing the compact filter traversal stack"
                            })?;
                        }
                        stack.push((target_at as usize, 0));
                    }
                    VISITING => return Err("Compact automaton has a cycle"),
                    _ => {}
                }
                continue;
            }
            let mut terms = u64::from(block.terminal);
            for position in 0..block.labels.len() {
                terms = terms
                    .checked_add(u64::from(calculated[target_index(block, position)?]))
                    .ok_or("Compact subtree term count overflowed")?;
            }
            let terms = u32::try_from(terms)
                .map_err(|_| "Compact filter subtree has too many terminal entries")?;
            let index = index_of(at as u32).ok_or("Compact filter state is out of range")?;
            calculated[index] = terms;
            stack.pop();
        }
        if calculated.iter().any(|count| *count >= VISITING)
            || calculated.first().map(|count| *count as usize) != Some(self.sources.len())
        {
            return Err("Compact automaton reachable and final state counts do not match");
        }

        for (_, block) in self.blocks() {
            let mut expected = u32::from(block.terminal);
            for position in 0..block.labels.len() {
                let (_, output, _) = block
                    .edge(position)
                    .ok_or("Compact filter edge record is missing")?;
                if output != expected {
                    return Err("Compact edge output rank does not match");
                }
                expected = expected
                    .checked_add(calculated[target_index(block, position)?])
                    .ok_or("Compact edge output computation overflowed")?;
            }
        }
        let mut expected_index = 0usize;
        let mut ranks_match = true;
        self.for_each_entry(|index, key, _| {
            each_name(key);
            if index != expected_index
                || self.lookup_exact(key).map(|found| found.index) != Some(index)
            {
                ranks_match = false;
            }
            expected_index += 1;
        })?;
        if !ranks_match || expected_index != self.len() {
            return Err("Compact domain and automaton ranks do not match");
        }
        Ok(())
    }
}

/// What the cache decoders read from: bytes in memory, or a cache file read as it goes.
pub(crate) trait DecodeInput {
    /// The next `len` bytes, valid until the next read.
    fn take(&mut self, len: usize) -> Result<&[u8], &'static str>;

    /// The next `len` bytes in a buffer of their own; a file reads them straight into it.
    fn take_vec(&mut self, len: usize, error: &'static str) -> Result<Vec<u8>, &'static str>;

    fn remaining(&self) -> usize;
}

impl<'a> DecodeInput for &'a [u8] {
    fn take(&mut self, len: usize) -> Result<&[u8], &'static str> {
        let input: &'a [u8] = self;
        let (head, tail) = input
            .split_at_checked(len)
            .ok_or("Compact map data is truncated")?;
        *self = tail;
        Ok(head)
    }

    fn take_vec(&mut self, len: usize, error: &'static str) -> Result<Vec<u8>, &'static str> {
        let source = self.take(len)?;
        let mut bytes = reserved_vec(len, error)?;
        bytes.extend_from_slice(source);
        Ok(bytes)
    }

    fn remaining(&self) -> usize {
        self.len()
    }
}

pub(super) fn read_u32(input: &mut impl DecodeInput) -> Result<u32, &'static str> {
    let bytes = input.take(4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u8(input: &mut impl DecodeInput) -> Result<u8, &'static str> {
    Ok(input.take(1)?[0])
}

/// Fails past the limit.
pub(super) fn reserved_vec<T>(len: usize, error: &'static str) -> Result<Vec<T>, &'static str> {
    let mut values = Vec::new();
    values.try_reserve_exact(len).map_err(|_| error)?;
    Ok(values)
}

pub(super) fn filled_vec<T: Clone>(
    len: usize,
    value: T,
    error: &'static str,
) -> Result<Vec<T>, &'static str> {
    let mut values = reserved_vec(len, error)?;
    values.resize(len, value);
    Ok(values)
}

pub(super) fn read_u32_vec(
    input: &mut impl DecodeInput,
    len: usize,
    error: &'static str,
) -> Result<Vec<u32>, &'static str> {
    let mut values = reserved_vec(len, error)?;
    for _ in 0..len {
        values.push(read_u32(input)?);
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compact::layout::STATE_HEADER_BYTES;
    use crate::compact::testing::compact;

    fn owned_entries(map: &CompactDomainMap) -> Vec<(String, u32)> {
        let mut entries = Vec::with_capacity(map.len());
        map.for_each_entry(|_, key, source| entries.push((key.to_string(), source)))
            .expect("정상 오토마톤 순회");
        entries
    }

    #[test]
    fn binary_roundtrip_preserves_rank_sources_and_suffixes() {
        let map = compact(&[
            ("example.com", 11),
            ("ads.example.com", 12),
            ("한글.example", 13),
            ("", 14),
        ]);
        let mut encoded = Vec::new();
        map.encode_into(&mut encoded).expect("encode");
        encoded.extend_from_slice(b"next-section");

        let mut input = encoded.as_slice();
        let decoded = CompactDomainMap::decode_from(&mut input).expect("decode");
        assert_eq!(input, b"next-section");
        assert_eq!(owned_entries(&decoded), owned_entries(&map));
        assert_eq!(
            decoded
                .lookup_suffix("deep.ads.example.com")
                .map(|found| (found.key, decoded.source(found.index).unwrap())),
            Some(("ads.example.com", 12))
        );

        let mut empty = Vec::new();
        CompactDomainMap::default()
            .encode_into(&mut empty)
            .expect("empty encode");
        assert!(CompactDomainMap::decode_from(&mut empty.as_slice())
            .expect("empty decode")
            .is_empty());
    }

    #[test]
    /// A cycle left in would send verdicts into an infinite loop.
    fn binary_decoder_rejects_cycles_and_never_panics_on_corruption() {
        let map = compact(&[("a.example", 1), ("b.example", 2), ("deep.a.example", 3)]);
        let mut encoded = Vec::new();
        map.encode_into(&mut encoded).expect("encode");

        let root_edges = usize::from(encoded[MAP_HEADER_BYTES]);
        let first_target = MAP_HEADER_BYTES + STATE_HEADER_BYTES + root_edges;
        let mut cyclic = encoded.clone();
        cyclic[first_target..first_target + 4].copy_from_slice(&0u32.to_le_bytes());
        assert!(CompactDomainMap::decode_from(&mut cyclic.as_slice()).is_err());

        for index in 0..encoded.len() {
            let mut corrupted = encoded.clone();
            corrupted[index] ^= 0x5a;
            let result = std::panic::catch_unwind(|| {
                let _ = CompactDomainMap::decode_from(&mut corrupted.as_slice());
            });
            assert!(result.is_ok(), "손상 위치 {index}에서 panic");
        }
        for len in 0..encoded.len() {
            let result = std::panic::catch_unwind(|| {
                let _ = CompactDomainMap::decode_from(&mut &encoded[..len]);
            });
            assert!(result.is_ok(), "절단 길이 {len}에서 panic");
        }
    }
}
