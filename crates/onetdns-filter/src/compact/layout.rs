//! How the automaton's states lie in memory, one block each, and how a block is read.

use super::dawg::Packed;
use super::{CompactDomainMap, NONE};

/// A little-endian `u16`: the edge count in the low bits, the terminal flag in the top bit.
pub(super) const STATE_HEADER_BYTES: usize = 2;
pub(super) const HEADER_COUNT_MASK: u16 = 0x1ff;
pub(super) const HEADER_TERMINAL: u16 = 1 << 15;
/// Little-endian `u32`s: the target block, the output added to the rank, and the tail position.
const EDGE_RECORD_BYTES: usize = 12;

/// The length fits in one byte.
const MAX_EDGE_TAIL: usize = 255;

/// One state's block.
#[derive(Clone, Copy)]
pub(super) struct Block<'a> {
    pub(super) labels: &'a [u8],
    edges: &'a [u8],
    pub(super) terminal: bool,
}

impl Block<'_> {
    /// Target block, rank output, and tail position.
    #[inline]
    pub(super) fn edge(self, position: usize) -> Option<(u32, u32, u32)> {
        let at = position * EDGE_RECORD_BYTES;
        let record: &[u8; EDGE_RECORD_BYTES] = self
            .edges
            .get(at..at + EDGE_RECORD_BYTES)?
            .try_into()
            .ok()?;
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
        STATE_HEADER_BYTES + self.labels.len() + self.edges.len()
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
        let labels_at = at + STATE_HEADER_BYTES;
        let count = usize::from(header & HEADER_COUNT_MASK);
        let edges_at = labels_at + count;
        Some(Block {
            labels: self.states.get(labels_at..edges_at)?,
            edges: self
                .states
                .get(edges_at..edges_at + count * EDGE_RECORD_BYTES)?,
            terminal: header & HEADER_TERMINAL != 0,
        })
    }

    /// Every block with its position, in layout order, up to the first one that does not fit.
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
    /// Empty when there are none.
    pub(super) fn edge_tail(&self, at: u32) -> Option<&[u8]> {
        let at = at as usize;
        if at == 0 {
            return Some(&[]);
        }
        let length = *self.tail_bytes.get(at)? as usize;
        self.tail_bytes.get(at + 1..at + 1 + length)
    }

    #[inline]
    pub(super) fn terminal(&self, at: usize) -> bool {
        self.header(at)
            .is_some_and(|header| header & HEADER_TERMINAL != 0)
    }

    /// Folds branchless intermediate states so one edge consumes several bytes, then writes every
    /// remaining state as one block. A state with one outgoing edge, not terminal, and no rank to
    /// add is only a pass-through, yet it would cost a header and an edge record for one byte of
    /// information. Each such run is stored once after the leading edge's label, and several edges
    /// can point at the same run.
    pub(super) fn lay_out(packed: Packed) -> (Box<[u8]>, Box<[u8]>) {
        let Packed {
            states,
            labels,
            targets,
            counts,
        } = packed;
        // The root is never folded; folding it would lose the start. A first edge adds only its
        // state's terminal flag to the rank, so a non-terminal state with one edge adds nothing.
        let passthrough = |index: usize| -> bool {
            index != 0 && states[index].edge_count() == 1 && !states[index].terminal()
        };

        // A state where folding stopped at the length limit must stay: removing it as a
        // pass-through would leave that edge with no target. So where folding stops is settled
        // first, and positions come after. Where it stops depends on the order states are walked
        // in, so the order stays fixed: highest first, each new stop right after the state that
        // made it.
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

        // A kept state's slot is where its block starts; a folded state's is where the tail
        // entering it starts, once written. No index needs both. Blocks follow in state order, so
        // every block position is known before any block is written.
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
        // Position 0 is left empty so it cannot collide with the none marker.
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

    #[cfg(test)]
    fn state_count(&self) -> usize {
        self.blocks().count()
    }
}

/// Block positions are `u32`. Every edge consumes at least one name byte and every state but the
/// root is entered by an edge, so the blocks take at most one header and one labelled edge record
/// per name byte, plus the root header.
pub(super) fn blocks_fit(name_bytes: usize) -> bool {
    name_bytes
        .checked_mul(STATE_HEADER_BYTES + 1 + EDGE_RECORD_BYTES)
        .and_then(|bytes| bytes.checked_add(STATE_HEADER_BYTES))
        .is_some_and(|bytes| bytes <= u32::MAX as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compact::testing::compact;

    #[test]
    /// The core of minimization. Read from the end, ab and ac are ba and ca. The slots that read
    /// the remaining a are the same for both branches, so they merge, and having no branch that
    /// slot folds into the edge before it. Only the root and the end remain, and both edges point
    /// at the same end and the same byte run.
    fn equivalent_suffix_languages_share_states() {
        let map = compact(&[("ab", 1), ("ac", 2)]);
        assert_eq!(map.state_count(), 2);
        let root = map.block(0).expect("root");
        assert_eq!(root.labels.len(), 2);
        let (first_target, _, first_tail) = root.edge(0).expect("first edge");
        let (second_target, _, second_tail) = root.edge(1).expect("second edge");
        assert_eq!(first_target, second_target);
        assert_eq!(first_tail, second_tail);
        assert_eq!(map.edge_tail(first_tail), Some(b"a".as_slice()));
    }

    #[test]
    /// The bytes one edge can carry are limited because the length fits in one byte. Removing the
    /// state where folding stopped as a pass-through would leave that edge with no target; a length
    /// several times the limit exercises that.
    fn keys_longer_than_one_edge_can_carry_are_still_found() {
        let key = "z".repeat(MAX_EDGE_TAIL * 3 + 7);
        let map = compact(&[(key.as_str(), 4), ("other.example", 5)]);
        assert_eq!(
            map.lookup_exact(&key)
                .and_then(|found| map.source(found.index)),
            Some(4),
            "상한을 넘겨 접은 이름을 찾지 못했습니다"
        );
        assert_eq!(
            map.lookup_exact("other.example")
                .and_then(|found| map.source(found.index)),
            Some(5)
        );
        assert!(map.tail_bytes.len() > 1, "접힌 엣지가 없습니다");
        let mut encoded = Vec::new();
        map.encode_into(&mut encoded).expect("encode");
        let decoded = CompactDomainMap::decode_from(&mut encoded.as_slice()).expect("decode");
        assert_eq!(decoded.lookup_exact(&key).map(|found| found.index), Some(1));
    }
}
