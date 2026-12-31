use super::dawg::Packed;
use super::{CompactDomainMap, NONE};

/// A little-endian `u16`: the edge count, and the terminal flag in the top bit.
pub(super) const STATE_HEADER_BYTES: usize = 2;
pub(super) const HEADER_COUNT_MASK: u16 = 0x1ff;
pub(super) const HEADER_TERMINAL: u16 = 1 << 15;
/// Three little-endian `u32`s: target block, output added to the rank, tail position.
const EDGE_RECORD_BYTES: usize = 12;

/// The length is one byte.
const MAX_EDGE_TAIL: usize = 255;

#[derive(Clone, Copy)]
pub(super) struct Block<'a> {
    /// The labels, then the edge of each.
    bytes: &'a [u8],
    count: usize,
    pub(super) terminal: bool,
}

const LOW_BITS: u64 = u64::from_ne_bytes([0x01; 8]);
const HIGH_BITS: u64 = u64::from_ne_bytes([0x80; 8]);

impl<'a> Block<'a> {
    pub(super) fn labels(self) -> &'a [u8] {
        &self.bytes[..self.count]
    }

    #[inline]
    pub(super) fn follow(self, label: u8) -> Option<(u32, u32, u32)> {
        if self.count > size_of::<u64>() {
            return self.edge(self.labels().binary_search(&label).ok()?);
        }
        const { assert!(1 + EDGE_RECORD_BYTES >= size_of::<u64>()) };
        let labels = u64::from_le_bytes(*self.bytes.first_chunk()?);
        let differs = labels ^ (LOW_BITS * u64::from(label));
        let same = differs.wrapping_sub(LOW_BITS) & !differs & HIGH_BITS;
        // Past the labels there is no edge.
        self.edge(same.trailing_zeros() as usize / 8)
    }

    #[inline]
    pub(super) fn edge(self, position: usize) -> Option<(u32, u32, u32)> {
        let at = self.count + position * EDGE_RECORD_BYTES;
        let record: &[u8; EDGE_RECORD_BYTES] = self.bytes.get(at..)?.first_chunk()?;
        let word = |offset: usize| {
            u32::from_le_bytes([
                record[offset],
                record[offset + 1],
                record[offset + 2],
                record[offset + 3],
            ])
        };
        Some((word(0), word(4), word(8)))
    }

    pub(super) fn len(self) -> usize {
        STATE_HEADER_BYTES + self.bytes.len()
    }
}

impl CompactDomainMap {
    #[inline]
    pub(super) fn header(&self, at: usize) -> Option<u16> {
        let bytes = self.states.get(at..at.checked_add(STATE_HEADER_BYTES)?)?;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    #[inline]
    pub(super) fn block(&self, at: usize) -> Option<Block<'_>> {
        let header = self.header(at)?;
        let count = usize::from(header & HEADER_COUNT_MASK);
        let rest = self.states.get(at + STATE_HEADER_BYTES..)?;
        Some(Block {
            bytes: rest.get(..count * (1 + EDGE_RECORD_BYTES))?,
            count,
            terminal: header & HEADER_TERMINAL != 0,
        })
    }

    pub(super) fn blocks(&self) -> impl Iterator<Item = (usize, Block<'_>)> + '_ {
        let mut at = 0usize;
        std::iter::from_fn(move || {
            let block = self.block(at)?;
            let here = at;
            at += block.len();
            Some((here, block))
        })
    }

    #[inline]
    pub(super) fn edge_tail(&self, at: u32) -> Option<&[u8]> {
        let at = at as usize;
        if at == 0 {
            return Some(&[]);
        }
        let length = *self.tail_bytes.get(at)? as usize;
        self.tail_bytes.get(at + 1..at + 1 + length)
    }

    /// A state with one edge only passes on; a run of them becomes the tail of one edge.
    pub(super) fn lay_out(packed: Packed) -> (Box<[u8]>, Box<[u8]>) {
        let Packed {
            states,
            labels,
            targets,
            counts,
        } = packed;
        // The root is where a walk starts, so it is never folded.
        let passthrough = |index: usize| -> bool {
            index != 0 && states[index].edge_count() == 1 && !states[index].terminal()
        };

        // A state where folding stopped at the length limit is an edge's target and stays.
        let mut keep: Vec<bool> = (0..states.len()).map(|index| !passthrough(index)).collect();
        let mut stops = Vec::new();
        for start in (0..states.len()).rev().filter(|index| !passthrough(*index)) {
            stops.push(start);
            while let Some(index) = stops.pop() {
                let state = states[index];
                let first = state.first_edge as usize;
                for edge in first..first + state.edge_count() {
                    let mut walk = targets[edge] as usize;
                    let mut length = 0usize;
                    while !keep[walk] && length < MAX_EDGE_TAIL {
                        length += 1;
                        walk = targets[states[walk].first_edge as usize] as usize;
                    }
                    if !keep[walk] {
                        keep[walk] = true;
                        stops.push(walk);
                    }
                }
            }
        }

        // A kept state's slot is where its block starts, a folded one's where its tail starts.
        let mut slot = vec![NONE; states.len()];
        let mut size = 0usize;
        for index in 0..states.len() {
            if keep[index] {
                slot[index] = size as u32;
                size += STATE_HEADER_BYTES + states[index].edge_count() * (1 + EDGE_RECORD_BYTES);
            }
        }
        debug_assert!(size <= u32::MAX as usize, "callers check blocks_fit");

        let mut blocks = Vec::with_capacity(size);
        // Position 0 means none.
        let mut tail_bytes = vec![0u8];
        for index in 0..states.len() {
            if !keep[index] {
                continue;
            }
            let state = states[index];
            let first = state.first_edge as usize;
            let end = first + state.edge_count();
            let terminal = if state.terminal() { HEADER_TERMINAL } else { 0 };
            blocks.extend_from_slice(&(state.edge_count() as u16 | terminal).to_le_bytes());
            blocks.extend_from_slice(&labels[first..end]);
            let mut output = u32::from(state.terminal());
            for edge in first..end {
                let entry = targets[edge] as usize;
                let mut walk = entry;
                let mut length = 0usize;
                while !keep[walk] && length < MAX_EDGE_TAIL {
                    length += 1;
                    walk = targets[states[walk].first_edge as usize] as usize;
                }
                let tail = if length == 0 {
                    0
                } else if slot[entry] != NONE {
                    slot[entry]
                } else {
                    let at = tail_bytes.len() as u32;
                    slot[entry] = at;
                    tail_bytes.push(length as u8);
                    let mut cursor = entry;
                    for _ in 0..length {
                        let only = states[cursor].first_edge as usize;
                        tail_bytes.push(labels[only]);
                        cursor = targets[only] as usize;
                    }
                    tail_bytes[at as usize + 1..].reverse();
                    at
                };
                blocks.extend_from_slice(&slot[walk].to_le_bytes());
                blocks.extend_from_slice(&output.to_le_bytes());
                blocks.extend_from_slice(&tail.to_le_bytes());
                output += counts[entry];
            }
        }
        debug_assert_eq!(blocks.len(), size);
        (blocks.into_boxed_slice(), tail_bytes.into_boxed_slice())
    }
}

/// An edge takes at least one name byte, and every state but the root has one leading in.
pub(super) fn blocks_fit(name_bytes: usize) -> bool {
    name_bytes
        .checked_mul(STATE_HEADER_BYTES + 1 + EDGE_RECORD_BYTES)
        .and_then(|bytes| bytes.checked_add(STATE_HEADER_BYTES))
        .is_some_and(|bytes| bytes <= u32::MAX as usize)
}

#[cfg(test)]
#[path = "../../tests/unit/compact/layout.rs"]
mod tests;
