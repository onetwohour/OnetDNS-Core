//! One domain set: exact names and suffixes, each with the list it came from.

use super::hits::HitCounters;
use super::name::normalize_str;
use crate::compact::{CompactDomainMap, CompactMatch};
use crate::table::DomainTable;

/// The source of a rule that came from no list.
pub const NO_SOURCE: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct DomainMatch<'a> {
    key: &'a str,
    source: u32,
    is_exact: bool,
    /// Position in the compact data, for hit counting.
    compact_index: Option<usize>,
}

#[derive(Debug, Default)]
/// One domain set: a table while loading, the minimal automaton once frozen. An edit thaws it back
/// into a table until the next freeze.
pub struct DomainSet {
    exact: DomainTable,
    suffixes: DomainTable,
    exact_compact: CompactDomainMap,
    suffix_compact: CompactDomainMap,

    exact_hits: Option<HitCounters>,
    suffix_hits: Option<HitCounters>,
    entry_count: usize,
}

impl DomainSet {
    pub fn encode_compact(&self, output: &mut Vec<u8>) -> Result<(), &'static str> {
        self.encode_compact_chunks(&mut |bytes| output.extend_from_slice(bytes))
    }

    pub(crate) fn encode_compact_chunks(
        &self,
        output: &mut impl FnMut(&[u8]),
    ) -> Result<(), &'static str> {
        if !self.exact.is_empty() || !self.suffixes.is_empty() {
            return Err("Domain set is not compacted yet and cannot be cached");
        }
        self.exact_compact.encode_chunks(output)?;
        self.suffix_compact.encode_chunks(output)
    }

    pub(crate) fn decode_compact(
        input: &mut impl crate::compact::DecodeInput,
    ) -> Result<Self, &'static str> {
        let exact_compact = CompactDomainMap::decode_from(input)?;
        let suffix_compact = CompactDomainMap::decode_from(input)?;
        let entry_count = exact_compact
            .len()
            .checked_add(suffix_compact.len())
            .ok_or("DomainSet entry count overflowed")?;
        Ok(Self {
            exact_compact,
            suffix_compact,
            entry_count,
            ..Self::default()
        })
    }

    pub fn add_exact(&mut self, domain: &str) {
        self.add_exact_src(domain, NO_SOURCE);
    }

    /// Also matches subdomains.
    pub fn add_suffix(&mut self, domain: &str) {
        self.add_suffix_src(domain, NO_SOURCE);
    }

    pub fn add_exact_src(&mut self, domain: &str, source: u32) {
        Self::thaw(
            &mut self.exact,
            &mut self.exact_compact,
            &mut self.exact_hits,
        );
        if self.exact.insert_if_absent(&normalize_str(domain), source) {
            self.entry_count += 1;
        }
    }

    pub fn add_suffix_src(&mut self, domain: &str, source: u32) {
        let normalized = normalize_str(domain);

        if normalized.is_empty() {
            return;
        }
        Self::thaw(
            &mut self.suffixes,
            &mut self.suffix_compact,
            &mut self.suffix_hits,
        );
        if self.suffixes.insert_if_absent(&normalized, source) {
            self.entry_count += 1;
        }
    }

    /// Thaws first if frozen.
    pub fn remove_exact(&mut self, domain: &str) {
        Self::thaw(
            &mut self.exact,
            &mut self.exact_compact,
            &mut self.exact_hits,
        );
        self.entry_count -= usize::from(self.exact.remove(normalize_str(domain).as_str()));
        self.exact_hits = None;
    }

    /// Thaws first if frozen.
    pub fn remove_suffix(&mut self, domain: &str) {
        Self::thaw(
            &mut self.suffixes,
            &mut self.suffix_compact,
            &mut self.suffix_hits,
        );
        self.entry_count -= usize::from(self.suffixes.remove(normalize_str(domain).as_str()));
        self.suffix_hits = None;
    }

    /// Each half is the built automaton, or the table kept when building was abandoned.
    pub(crate) fn from_built(
        exact: Result<CompactDomainMap, DomainTable>,
        suffix: Result<CompactDomainMap, DomainTable>,
    ) -> Self {
        let mut set = Self::default();
        match exact {
            Ok(built) => set.exact_compact = built,
            Err(table) => set.exact = table,
        }
        match suffix {
            Ok(built) => set.suffix_compact = built,
            Err(table) => set.suffixes = table,
        }
        set.entry_count = set.exact.len()
            + set.exact_compact.len()
            + set.suffixes.len()
            + set.suffix_compact.len();
        set
    }

    /// Exact and suffix entries as tables, leaving the set empty.
    pub(crate) fn take_tables(&mut self) -> (DomainTable, DomainTable) {
        Self::thaw(
            &mut self.exact,
            &mut self.exact_compact,
            &mut self.exact_hits,
        );
        Self::thaw(
            &mut self.suffixes,
            &mut self.suffix_compact,
            &mut self.suffix_hits,
        );
        let tables = (
            std::mem::take(&mut self.exact),
            std::mem::take(&mut self.suffixes),
        );
        *self = Self::default();
        tables
    }

    /// `(exact, name, source)`, sorted.
    #[cfg(test)]
    pub(crate) fn entries(&self) -> Vec<(bool, String, u32)> {
        let mut entries = Vec::new();
        for (exact, table, compact) in [
            (true, &self.exact, &self.exact_compact),
            (false, &self.suffixes, &self.suffix_compact),
        ] {
            entries.extend(
                table
                    .iter()
                    .map(|(key, source)| (exact, key.to_string(), source)),
            );
            compact
                .for_each_entry(|_, key, source| entries.push((exact, key.to_string(), source)))
                .expect("a built set lists its entries");
        }
        entries.sort();
        entries
    }

    /// Once, after loading.
    pub(super) fn finalize(&mut self) {
        Self::compact(&mut self.exact, &mut self.exact_compact);
        Self::compact(&mut self.suffixes, &mut self.suffix_compact);
    }

    pub(super) fn enable_hits(&mut self) {
        self.finalize();
        self.exact_hits = Some(HitCounters::new(&self.exact_compact, &self.exact));
        self.suffix_hits = Some(HitCounters::new(&self.suffix_compact, &self.suffixes));
    }

    /// On failure the table stays.
    fn compact(map: &mut DomainTable, compact: &mut CompactDomainMap) {
        if map.is_empty() {
            return;
        }
        let owned = std::mem::take(map);
        match CompactDomainMap::try_from_table(owned) {
            Ok(built) => *compact = built,
            Err(fallback) => *map = fallback,
        }
    }

    /// Needed before edits.
    fn thaw(map: &mut DomainTable, compact: &mut CompactDomainMap, hits: &mut Option<HitCounters>) {
        if compact.is_empty() {
            return;
        }
        let frozen = std::mem::take(compact);
        let mut rebuilt = DomainTable::default();
        rebuilt.reserve(frozen.len());
        if frozen
            .for_each_entry(|_, key, source| {
                rebuilt.insert_if_absent(key, source);
            })
            .is_err()
        {
            *compact = frozen;
            return;
        }
        *map = rebuilt;
        *hits = None;
    }

    pub fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    pub fn len(&self) -> usize {
        self.entry_count
    }

    pub fn storage_bytes(&self) -> usize {
        self.exact_compact.storage_bytes()
            + self.suffix_compact.storage_bytes()
            + self.exact.storage_bytes()
            + self.suffixes.storage_bytes()
            + self
                .exact_hits
                .as_ref()
                .map(HitCounters::storage_bytes)
                .unwrap_or(0)
            + self
                .suffix_hits
                .as_ref()
                .map(HitCounters::storage_bytes)
                .unwrap_or(0)
    }

    pub fn matches(&self, normalized: &str) -> bool {
        self.matched(normalized).is_some()
    }

    pub fn matched<'a>(&self, normalized: &'a str) -> Option<&'a str> {
        self.matched_kv(normalized).map(|found| found.key)
    }

    pub fn source_of(&self, normalized: &str) -> Option<u32> {
        self.find(normalized, false).map(|(_, source)| source)
    }

    /// The matching rule's name and source from one lookup, counting the hit when `count` is set.
    /// Inline, so that a miss costs the rule ladder one call per set.
    #[inline(always)]
    pub(super) fn find<'a>(&self, normalized: &'a str, count: bool) -> Option<(&'a str, u32)> {
        let found = self.matched_kv(normalized)?;
        if count {
            self.count_hit(&found);
        }
        Some((found.key, found.source))
    }

    /// Also counts the hit.
    pub fn hit<'a>(&self, normalized: &'a str) -> Option<&'a str> {
        self.find(normalized, true).map(|(key, _)| key)
    }

    /// Out of line, so that a lookup that counts nothing does not save the registers counting uses.
    #[inline(never)]
    fn count_hit(&self, found: &DomainMatch<'_>) {
        let counters = if found.is_exact {
            self.exact_hits.as_ref()
        } else {
            self.suffix_hits.as_ref()
        };
        if let Some(counters) = counters {
            counters.increment(found.compact_index, found.key);
        }
    }

    /// Exact match first, then the longest suffix. Suffixes match only at label boundaries;
    /// otherwise evil-example.com would match an example.com rule.
    fn matched_kv<'a>(&self, normalized: &'a str) -> Option<DomainMatch<'a>> {
        if self.is_empty() {
            return None;
        }
        if !self.exact.is_empty() {
            if let Some((_, source)) = self.exact.get_key_value(normalized) {
                return Some(DomainMatch {
                    key: normalized,
                    source,
                    is_exact: true,
                    compact_index: None,
                });
            }
        }
        if !self.exact_compact.is_empty() {
            if let Some(found) = self.exact_compact.lookup_exact(normalized) {
                return Some(Self::compact_match(found, true));
            }
        }

        if !self.suffixes.is_empty() {
            let mut rest = normalized;
            loop {
                if let Some((_, source)) = self.suffixes.get_key_value(rest) {
                    return Some(DomainMatch {
                        key: rest,
                        source,
                        is_exact: false,
                        compact_index: None,
                    });
                }
                match rest.find('.') {
                    Some(idx) => rest = &rest[idx + 1..],
                    None => break,
                }
            }
        }
        self.suffix_compact
            .lookup_suffix(normalized)
            .map(|found| Self::compact_match(found, false))
    }

    fn compact_match<'a>(found: CompactMatch<'a>, is_exact: bool) -> DomainMatch<'a> {
        DomainMatch {
            key: found.key,
            source: found.source,
            is_exact,
            compact_index: Some(found.index),
        }
    }

    pub(super) fn hit_entries(&self) -> impl Iterator<Item = (&str, u64)> + '_ {
        self.exact_hits
            .iter()
            .flat_map(HitCounters::entries)
            .chain(self.suffix_hits.iter().flat_map(HitCounters::entries))
    }

    pub(super) fn source_entries(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        let exact = self.exact.iter().map(move |(k, src)| {
            let hits = self
                .exact_hits
                .as_ref()
                .map(|counters| counters.value(None, k))
                .unwrap_or(0);
            (src, hits)
        });
        let exact_compact = self
            .exact_compact
            .indexed_sources()
            .map(move |(index, source)| {
                let hits = self
                    .exact_hits
                    .as_ref()
                    .map(|counters| counters.dense_value(index))
                    .unwrap_or(0);
                (source, hits)
            });
        let suffix = self.suffixes.iter().map(move |(k, src)| {
            let hits = self
                .suffix_hits
                .as_ref()
                .map(|counters| counters.value(None, k))
                .unwrap_or(0);
            (src, hits)
        });
        let suffix_compact = self
            .suffix_compact
            .indexed_sources()
            .map(move |(index, source)| {
                let hits = self
                    .suffix_hits
                    .as_ref()
                    .map(|counters| counters.dense_value(index))
                    .unwrap_or(0);
                (source, hits)
            });
        exact
            .chain(exact_compact)
            .chain(suffix)
            .chain(suffix_compact)
    }
}

#[cfg(test)]
mod tests;
