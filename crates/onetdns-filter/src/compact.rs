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

use crate::table::Found;
use layout::Block;
use prefilter::Prefilter;

const NONE: u32 = u32::MAX;

#[derive(Debug, Default)]
pub(crate) struct CompactDomainMap {
    /// A state is one block, so a step waits on one load instead of one per array.
    states: Box<[u8]>,
    /// A tail is a length byte and the bytes before the edge's label; 0 means none.
    tail_bytes: Box<[u8]>,
    prefilter: Prefilter,
    sources: SourceTable,
}

struct Walk<'a> {
    map: &'a CompactDomainMap,
    state: Block<'a>,
    rank: u32,
    rest: &'a [u8],
}

impl CompactDomainMap {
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

    pub(crate) fn indexed_sources(&self) -> impl Iterator<Item = (usize, u32)> + '_ {
        (0..self.len()).filter_map(|index| self.source(index).map(|source| (index, source)))
    }

    /// Not recursive: a corrupt cache must not exhaust the call stack.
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
        // The fifth value is how many bytes the slot's edge pushed.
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

            if next_edge < block.labels().len() {
                stack[frame_index].1 += 1;
                let (target, output, tail) = block
                    .edge(next_edge)
                    .ok_or("Automaton edge has no record")?;
                let child_rank = rank
                    .checked_add(output)
                    .ok_or("Automaton traversal rank overflowed")?;
                reversed.push(block.labels()[next_edge]);
                let tail = self
                    .edge_tail(tail)
                    .ok_or("Could not read automaton edge tail bytes")?;
                reversed.extend(tail.iter().rev());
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

    pub(crate) fn name(&self, index: usize) -> Option<String> {
        let mut left = u32::try_from(index).ok()?;
        let mut state = self.block(0)?;
        let mut reversed = Vec::new();
        while !(state.terminal && left == 0) {
            let edges = (0..state.labels().len()).rev();
            let mut edges = edges.filter_map(|at| Some((state.labels()[at], state.edge(at)?)));
            let (label, (target, output, tail)) = edges.find(|(_, edge)| edge.1 <= left)?;
            reversed.push(label);
            reversed.extend(self.edge_tail(tail)?.iter().rev());
            left -= output;
            state = self.block(target as usize)?;
        }
        reversed.reverse();
        String::from_utf8(reversed).ok()
    }

    pub(crate) fn lookup_exact<'a>(&self, domain: &'a str) -> Option<Found<'a>> {
        if !self.prefilter.may_contain(domain.as_bytes()) {
            return None;
        }
        let mut walk = self.walk(domain)?;
        while !walk.rest.is_empty() {
            walk.step()?;
        }
        walk.state.terminal.then(|| self.found(walk.rank, domain))?
    }

    /// At label boundaries, or evil-example.com would match a rule for example.com.
    pub(crate) fn lookup_suffix<'a>(&self, domain: &'a str) -> Option<Found<'a>> {
        let bytes = domain.as_bytes();
        if !self.prefilter.may_contain_suffix(bytes) {
            return None;
        }
        let mut walk = self.walk(domain)?;
        let mut found = None;
        while walk.step().is_some() {
            let start = walk.rest.len();
            let whole = |start| start == 0 || crate::engine::separates(bytes, start - 1);
            if walk.state.terminal && whole(start) {
                found = Some((walk.rank, start));
            }
        }
        let (rank, start) = found?;
        self.found(rank, domain.get(start..)?)
    }

    fn walk<'a>(&'a self, domain: &'a str) -> Option<Walk<'a>> {
        Some(Walk {
            map: self,
            state: self.block(0)?,
            rank: 0,
            rest: domain.as_bytes(),
        })
    }

    fn found<'a>(&self, rank: u32, key: &'a str) -> Option<Found<'a>> {
        let index = rank as usize;
        let source = self.sources.get(index)?;
        Some(Found { key, index, source })
    }
}

impl Walk<'_> {
    #[inline]
    fn step(&mut self) -> Option<()> {
        let (&label, rest) = self.rest.split_last()?;
        let (target, output, tail) = self.state.follow(label)?;
        self.rest = rest.strip_suffix(self.map.edge_tail(tail)?)?;
        self.state = self.map.block(target as usize)?;
        self.rank += output;
        Some(())
    }
}

/// Read from the end, names under one parent sit together and share states.
pub(crate) fn reverse_cmp(left: &str, right: &str) -> Ordering {
    left.as_bytes()
        .iter()
        .rev()
        .cmp(right.as_bytes().iter().rev())
}

#[cfg(test)]
#[path = "../tests/unit/compact.rs"]
mod tests;
