//! Compact form of a domain set: domains are reversed, sorted, and frozen into a minimal acyclic
//! automaton. Domains sharing a suffix share states, so millions of entries shrink to a fraction.
//!
//! The rank summed during a walk is the entry's position in sorted order and indexes the source
//! array directly. The matched text is a slice of the query itself, so it is not stored.
//!
//! Decoding validates the whole structure: a cycle or out-of-range index left in would send the
//! verdict path into an infinite loop or a wrong read.

mod build;
mod codec;
mod dawg;
mod layout;
mod prefilter;
mod source;
#[cfg(test)]
#[path = "../tests/unit/compact/testing.rs"]
mod testing;

pub(crate) use codec::DecodeInput;
pub(crate) use source::{SourceTable, SourceTableBuilder};

use std::cmp::Ordering;

use prefilter::Prefilter;

const NONE: u32 = u32::MAX;

#[derive(Debug, Default)]
/// Immutable once built.
pub(crate) struct CompactDomainMap {
    /// Every state as one block, the root at 0: a header with the edge count and the terminal
    /// flag, the edge labels in order, then one record per edge. A step reads one block, so a walk
    /// waits on one load per state instead of one per array.
    states: Box<[u8]>,
    /// An edge's tail position points at a length byte followed by the bytes the edge consumes
    /// after its label. Position 0 means none, so the first byte is left empty.
    tail_bytes: Box<[u8]>,
    prefilter: Prefilter,
    sources: SourceTable,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CompactMatch<'a> {
    pub(crate) key: &'a str,
    pub(crate) index: usize,
    pub(crate) source: u32,
}

impl CompactDomainMap {
    pub(crate) fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.sources.len()
    }

    pub(crate) fn storage_bytes(&self) -> usize {
        self.states.len()
            + self.tail_bytes.len()
            + self.prefilter.storage_bytes()
            + self.sources.storage_bytes()
    }

    pub(crate) fn source(&self, index: usize) -> Option<u32> {
        self.sources.get(index)
    }

    /// For statistics without keeping the strings.
    pub(crate) fn indexed_sources(&self) -> impl Iterator<Item = (usize, u32)> + '_ {
        (0..self.len()).filter_map(|index| self.source(index).map(|source| (index, source)))
    }

    /// Rebuilds every name the automaton accepts, in rank order. Thawing for edits, naming hits,
    /// filling the prefilter, and checking a decoded map walk it; the query path never does.
    ///
    /// Not recursive: a corrupt cache or a long test key must not exhaust the call stack.
    pub(crate) fn for_each_entry(
        &self,
        mut visitor: impl FnMut(usize, &str, u32),
    ) -> Result<(), &'static str> {
        if self.states.is_empty() {
            return if self.sources.is_empty() {
                Ok(())
            } else {
                Err("Empty automaton still has source entries")
            };
        }

        let mut reversed = Vec::new();
        let mut forward = Vec::new();
        // The fifth value is how many bytes were pushed on entering this slot. One edge carries
        // several bytes, so popping a single byte on the way out would corrupt the name.
        let mut stack = vec![(0usize, 0usize, 0u32, false, 0usize)];
        while !stack.is_empty() {
            let frame_index = stack.len() - 1;
            let (at, next_edge, rank, terminal_emitted, _) = stack[frame_index];
            let block = self
                .block(at)
                .ok_or("Automaton traversal state is out of range")?;
            if !terminal_emitted {
                stack[frame_index].3 = true;
                if block.terminal {
                    let index = rank as usize;
                    let source = self.source(index).ok_or("Automaton rank has no source")?;
                    forward.clear();
                    forward.extend(reversed.iter().rev().copied());
                    let key = std::str::from_utf8(&forward)
                        .map_err(|_| "Domain rebuilt from the automaton is not UTF-8")?;
                    visitor(index, key, source);
                }
                continue;
            }

            if next_edge < block.labels.len() {
                stack[frame_index].1 += 1;
                let (target, output, tail) = block
                    .edge(next_edge)
                    .ok_or("Automaton edge has no record")?;
                let child_rank = rank
                    .checked_add(output)
                    .ok_or("Automaton traversal rank overflowed")?;
                reversed.push(block.labels[next_edge]);
                let tail = self
                    .edge_tail(tail)
                    .ok_or("Could not read automaton edge tail bytes")?;
                reversed.extend_from_slice(tail);
                stack.push((target as usize, 0, child_rank, false, 1 + tail.len()));
                continue;
            }

            let (_, _, _, _, pushed) = stack.pop().unwrap_or((0, 0, 0, false, 0));
            if !stack.is_empty() {
                reversed.truncate(reversed.len().saturating_sub(pushed));
            }
        }
        Ok(())
    }

    pub(crate) fn lookup_exact<'a>(&self, domain: &'a str) -> Option<CompactMatch<'a>> {
        if self.states.is_empty() || !self.prefilter.may_contain(domain.as_bytes()) {
            return None;
        }
        let bytes = domain.as_bytes();
        let mut state = 0usize;
        let mut rank = 0u32;
        let mut eaten = 0usize;
        while eaten < bytes.len() {
            (state, rank, eaten) = self.step(state, rank, bytes, eaten)?;
        }
        if !self.terminal(state) {
            return None;
        }
        self.matched_entry(rank, domain)
    }

    /// Matches only at label boundaries; otherwise evil-example.com would match an example.com
    /// rule.
    pub(crate) fn lookup_suffix<'a>(&self, domain: &'a str) -> Option<CompactMatch<'a>> {
        if self.states.is_empty() || !self.prefilter.may_contain_suffix(domain.as_bytes()) {
            return None;
        }
        let bytes = domain.as_bytes();
        let mut state = 0usize;
        let mut rank = 0u32;
        let mut matched = None;

        let mut consumed = 0usize;
        while consumed < bytes.len() {
            let Some(next) = self.step(state, rank, bytes, consumed) else {
                break;
            };
            (state, rank, consumed) = next;

            let remaining = bytes.len() - consumed;
            let label_boundary = remaining == 0 || crate::engine::separates(bytes, remaining - 1);
            if label_boundary && self.terminal(state) {
                matched = Some((rank, remaining));
            }
        }

        let (rank, start) = matched?;
        self.matched_entry(rank, domain.get(start..)?)
    }

    fn matched_entry<'a>(&self, rank: u32, key: &'a str) -> Option<CompactMatch<'a>> {
        let index = rank as usize;
        let source = self.sources.get(index)?;
        Some(CompactMatch { key, index, source })
    }

    /// Reads the name from the end and advances one edge. Returns the next state, the summed rank,
    /// and the new consumed count; one edge can consume several bytes.
    #[inline]
    fn step(
        &self,
        at: usize,
        rank: u32,
        bytes: &[u8],
        eaten: usize,
    ) -> Option<(usize, u32, usize)> {
        let block = self.block(at)?;
        let labels = block.labels;
        let label = *bytes.get(bytes.len().checked_sub(eaten + 1)?)?;
        let position = match labels.len() {
            0 => return None,
            1 if labels[0] == label => 0,
            1 => return None,
            2..=8 => labels.iter().position(|candidate| *candidate == label)?,
            _ => labels.binary_search(&label).ok()?,
        };

        let (target, output, tail) = block.edge(position)?;
        let mut eaten = eaten + 1;
        for expected in self.edge_tail(tail)? {
            if *bytes.get(bytes.len().checked_sub(eaten + 1)?)? != *expected {
                return None;
            }
            eaten += 1;
        }
        Some((target as usize, rank + output, eaten))
    }
}

/// Compares strings by their reversed bytes. Read from the end, domains under the same parent sit
/// together, which is what lets states sharing a suffix merge.
pub(crate) fn reverse_cmp(left: &str, right: &str) -> Ordering {
    left.as_bytes()
        .iter()
        .rev()
        .cmp(right.as_bytes().iter().rev())
}

#[cfg(test)]
#[path = "../tests/unit/compact.rs"]
mod tests;
