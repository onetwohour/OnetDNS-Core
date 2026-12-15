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

    /// Rebuilds every name the automaton accepts, in rank order. This is a cold path, used only to
    /// turn the set back into a table for edits or to name hits in reports; the query path uses
    /// slices of its input and never walks this.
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
            let label_boundary = remaining == 0 || bytes[remaining - 1] == b'.';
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
mod tests {
    use super::*;
    use crate::compact::testing::{compact, rebuild_table};
    use crate::table::DomainTable;

    type DomainMap = std::collections::HashMap<Box<str>, u32>;

    fn table_from_reference(reference: &DomainMap) -> DomainTable {
        let mut table = DomainTable::default();
        for (domain, source) in reference {
            table.insert_if_absent(domain, *source);
        }
        table
    }

    #[test]
    fn exact_and_longest_suffix_return_the_original_value() {
        let map = compact(&[
            ("example.com", 1),
            ("ads.example.com", 2),
            ("ample.com", 3),
            ("한글.example", 4),
        ]);

        let exact = map.lookup_exact("ads.example.com").expect("exact");
        assert_eq!(
            (exact.key, map.source(exact.index)),
            ("ads.example.com", Some(2))
        );
        assert!(map.lookup_exact("deep.ads.example.com").is_none());

        let suffix = map
            .lookup_suffix("deep.ads.example.com")
            .expect("longest suffix");
        assert_eq!(
            (suffix.key, map.source(suffix.index)),
            ("ads.example.com", Some(2))
        );
        assert_eq!(
            map.lookup_suffix("한글.example")
                .and_then(|item| map.source(item.index)),
            Some(4)
        );
    }

    #[test]
    fn matches_borrow_the_query_instead_of_retaining_domain_text() {
        let map = compact(&[("ads.example.com", 2)]);
        let query = String::from("deep.ads.example.com");
        let found = map.lookup_suffix(&query).expect("suffix");
        assert_eq!(found.key, "ads.example.com");
        let query_start = query.as_ptr() as usize;
        let query_end = query_start + query.len();
        let found_start = found.key.as_ptr() as usize;
        assert!(found_start >= query_start && found_start < query_end);
        assert_eq!(
            map.storage_bytes(),
            map.states.len()
                + map.tail_bytes.len()
                + map.prefilter.storage_bytes()
                + map.sources.storage_bytes(),
            "compact map에는 도메인 문자열이나 offset 배열을 상주시키지 않는다"
        );
    }

    #[test]
    /// Otherwise another party's domain would match this server's rule.
    fn suffix_match_requires_a_dns_label_boundary() {
        let map = compact(&[("example.com", 1), ("ample.net", 2)]);
        assert!(map.lookup_suffix("notexample.com").is_none());
        assert!(map.lookup_suffix("sample.net").is_none());
        assert!(map.lookup_suffix("x.example.com").is_some());
    }

    #[test]
    fn output_rank_indexes_every_sorted_entry() {
        let entries: Vec<(String, u32)> = (0..10_000)
            .map(|index| (format!("ad{index}.tenant{}.example", index % 97), index))
            .collect();
        let map = compact(
            &entries
                .iter()
                .map(|(domain, source)| (domain.as_str(), *source))
                .collect::<Vec<_>>(),
        );
        for (domain, source) in &entries {
            let found = map.lookup_exact(domain).expect("모든 key 검색");
            assert_eq!(map.source(found.index), Some(*source));
            assert_eq!(found.key, domain);
        }
    }

    #[test]
    #[expect(clippy::too_many_lines)]
    fn randomized_suffix_queries_match_naive_longest_suffix() {
        let mut seed = 0x4f4e_4554_444e_5355u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let tlds = ["com", "net", "test", "example", "한국", "co.kr"];
        let label = |next: &mut dyn FnMut() -> u64| {
            let value = next();
            match value % 8 {
                0 => "한글".to_string(),
                1 => format!("x{}-{}", value % 97, (value >> 8) % 13),
                2 => format!("{}", value % 3),
                _ => {
                    let len = 1 + (value % 9) as usize;
                    let mut bits = next();
                    let mut out = String::with_capacity(len);
                    for _ in 0..len {
                        out.push((b'a' + (bits % 26) as u8) as char);
                        bits /= 26;
                        if bits == 0 {
                            bits = next();
                        }
                    }
                    out
                }
            }
        };

        let mut reference = DomainMap::new();
        let mut domains = Vec::new();
        let mut source = 0u32;
        while source < 1200 {
            let depth = 1 + (next() % 5) as usize;
            let mut parts = Vec::with_capacity(depth + 1);
            for _ in 0..depth {
                parts.push(label(&mut next));
            }
            parts.push(tlds[(next() % tlds.len() as u64) as usize].to_string());

            let cuts = if next() % 3 == 0 { 3 } else { 1 };
            for cut in 0..cuts.min(parts.len()) {
                let domain = parts[cut..].join(".");
                if reference.contains_key(domain.as_str()) {
                    continue;
                }
                reference.insert(domain.clone().into(), source);
                domains.push(domain);
                source += 1;
            }
        }
        let built =
            CompactDomainMap::try_from_table(table_from_reference(&reference)).expect("compact");
        assert!(
            !built.prefilter.blocks.is_empty(),
            "이 크기에는 사전 필터가 붙어야 합니다"
        );
        let mut encoded = Vec::new();
        built.encode_into(&mut encoded).expect("encode");
        let compact = CompactDomainMap::decode_from(&mut encoded.as_slice()).expect("decode");
        assert!(
            !compact.prefilter.blocks.is_empty(),
            "디코딩한 맵에도 사전 필터가 붙어야 합니다"
        );

        for (domain, expected) in &reference {
            let found = compact
                .lookup_exact(domain)
                .expect("등록한 이름은 정확 일치");
            assert_eq!(found.key, domain.as_ref());
            assert_eq!(compact.source(found.index), Some(*expected));
        }

        for index in 0..8000usize {
            let selected = domains[next() as usize % domains.len()].clone();
            let query = match index % 8 {
                0 => selected,
                1 => format!("deep.sub.{selected}"),
                2 => format!("not{selected}"),
                3 => format!("random{}.unrelated.example", next()),
                4 => format!("{}.{selected}", label(&mut next)),

                5 => selected
                    .split_once('.')
                    .map(|(_, rest)| rest.to_string())
                    .unwrap_or(selected),
                6 => format!("{selected}.{}", label(&mut next)),
                _ => format!(".{selected}"),
            };
            let expected = reference
                .iter()
                .filter(|(domain, _)| {
                    let domain: &str = domain;
                    query == domain
                        || query
                            .strip_suffix(domain)
                            .is_some_and(|prefix| prefix.ends_with('.'))
                })
                .max_by_key(|(domain, _)| domain.len())
                .map(|(domain, source)| (&**domain, *source));
            let actual = compact
                .lookup_suffix(&query)
                .map(|found| (found.key, compact.source(found.index).unwrap()));
            assert_eq!(actual, expected, "suffix query={query}");

            let expected_exact = reference
                .get_key_value(query.as_str())
                .map(|(domain, source)| (&**domain, *source));
            let actual_exact = compact
                .lookup_exact(&query)
                .map(|found| (found.key, compact.source(found.index).unwrap()));
            assert_eq!(actual_exact, expected_exact, "exact query={query}");
        }
    }

    #[test]
    fn empty_map_is_queryable_without_special_allocation() {
        let map = CompactDomainMap::try_from_table(DomainTable::default()).expect("empty");
        assert!(map.is_empty());
        assert_eq!(map.storage_bytes(), 0);
        assert!(map.lookup_exact("example.com").is_none());
        assert!(map.lookup_suffix("example.com").is_none());
    }

    #[test]
    /// A recursive walk would overflow the stack.
    fn pathological_key_length_does_not_use_the_call_stack() {
        let key = "a".repeat(100_000);
        let map = compact(&[(&key, 7)]);
        assert_eq!(
            map.lookup_exact(&key)
                .and_then(|found| map.source(found.index)),
            Some(7)
        );
        let rebuilt = rebuild_table(&map).expect("긴 키도 힙 순회로 복원");
        assert_eq!(rebuilt.get_key_value(&key), Some((key.as_str(), 7)));
    }
}
