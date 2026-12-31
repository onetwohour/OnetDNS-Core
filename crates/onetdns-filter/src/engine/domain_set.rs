use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};

use super::name::{normalize_str, suffixes};
use crate::compact::{CompactDomainMap, DecodeInput};
use crate::table::{DomainTable, Found};

pub const NO_SOURCE: u32 = u32::MAX;

#[derive(Clone, Copy)]
pub(crate) struct Matched<'a> {
    pub(crate) rule: &'a str,
    pub(crate) source: u32,
    pub(crate) hits: Option<&'a AtomicU64>,
}

#[derive(Debug, Default)]
pub struct DomainSet {
    exact: Option<Box<Names>>,
    suffixes: Option<Box<Names>>,
}

#[derive(Debug, Default)]
struct Names {
    map: Map,
    hits: Box<[AtomicU64]>,
}

#[derive(Debug)]
enum Map {
    Open(DomainTable),
    Packed(CompactDomainMap),
}

impl Default for Map {
    fn default() -> Self {
        Self::Open(DomainTable::default())
    }
}

impl Names {
    fn built(map: Result<CompactDomainMap, DomainTable>) -> Option<Box<Self>> {
        let names = Self {
            map: map.map_or_else(Map::Open, Map::Packed),
            hits: Box::default(),
        };
        (names.len() != 0).then(|| Box::new(names))
    }

    fn open(half: &mut Option<Box<Self>>) -> &mut DomainTable {
        let names = half.get_or_insert_with(Box::default);
        if let Map::Packed(map) = &names.map {
            let mut table = DomainTable::default();
            table.reserve(map.len());
            map.for_each_entry(|_, name, source| {
                table.insert_if_absent(name, source);
            })
            .expect("a packed map lists its names");
            **names = Self {
                map: Map::Open(table),
                hits: Box::default(),
            };
        }
        match &mut names.map {
            Map::Open(table) => table,
            Map::Packed(_) => unreachable!("opened above"),
        }
    }

    fn pack(half: &mut Option<Box<Self>>) {
        if half.as_ref().is_some_and(|names| names.is_open()) {
            let table = Self::take(half);
            *half = Self::built(CompactDomainMap::try_from_table(table));
        }
    }

    fn take(half: &mut Option<Box<Self>>) -> DomainTable {
        match half {
            Some(_) => std::mem::take(Self::open(half)),
            None => DomainTable::default(),
        }
    }

    fn is_open(&self) -> bool {
        matches!(self.map, Map::Open(_))
    }

    fn len(&self) -> usize {
        match &self.map {
            Map::Open(table) => table.len(),
            Map::Packed(map) => map.len(),
        }
    }

    fn storage_bytes(&self) -> usize {
        let map = match &self.map {
            Map::Open(table) => table.storage_bytes(),
            Map::Packed(map) => map.storage_bytes(),
        };
        size_of::<Self>() + map + size_of_val(&*self.hits)
    }

    fn exact<'a>(&'a self, key: &'a str) -> Option<Matched<'a>> {
        let found = match &self.map {
            Map::Open(table) => table.find(key),
            Map::Packed(map) => map.lookup_exact(key),
        };
        Some(self.matched(found?))
    }

    /// At label boundaries, or evil-example.com would match a rule for example.com.
    fn covering<'a>(&'a self, key: &'a str) -> Option<Matched<'a>> {
        let found = match &self.map {
            Map::Open(table) => suffixes(key).find_map(|name| table.find(name)),
            Map::Packed(map) => map.lookup_suffix(key),
        };
        Some(self.matched(found?))
    }

    fn matched<'a>(&'a self, found: Found<'a>) -> Matched<'a> {
        Matched {
            rule: found.key,
            source: found.source,
            hits: self.hits.get(found.index),
        }
    }

    fn sources(&self) -> impl Iterator<Item = (usize, u32)> + '_ {
        let (table, map) = match &self.map {
            Map::Open(table) => (Some(table), None),
            Map::Packed(map) => (None, Some(map)),
        };
        let table = table.into_iter().flat_map(DomainTable::indexed_sources);
        table.chain(map.into_iter().flat_map(CompactDomainMap::indexed_sources))
    }

    fn name(&self, index: usize) -> Option<Cow<'_, str>> {
        match &self.map {
            Map::Open(table) => Some(Cow::Borrowed(table.name(index))),
            Map::Packed(map) => map.name(index).map(Cow::Owned),
        }
    }

    fn counted(&self) -> impl Iterator<Item = (Cow<'_, str>, u64)> {
        let counts = self.hits.iter().map(|hits| hits.load(Ordering::Relaxed));
        let counted = counts.enumerate().filter(|&(_, hits)| hits != 0);
        counted.filter_map(move |(index, hits)| Some((self.name(index)?, hits)))
    }
}

impl DomainSet {
    pub fn encode_compact(&self, output: &mut Vec<u8>) -> Result<(), &'static str> {
        self.encode_compact_chunks(&mut |bytes| output.extend_from_slice(bytes))
    }

    pub(crate) fn encode_compact_chunks(
        &self,
        output: &mut impl FnMut(&[u8]),
    ) -> Result<(), &'static str> {
        if self.halves().any(Names::is_open) {
            return Err("Domain set is not compacted yet and cannot be cached");
        }
        let none = CompactDomainMap::default();
        for half in [&self.exact, &self.suffixes] {
            let map = match half.as_deref() {
                Some(Names {
                    map: Map::Packed(map),
                    ..
                }) => map,
                _ => &none,
            };
            map.encode_chunks(output)?;
        }
        Ok(())
    }

    pub(crate) fn decode_compact(input: &mut impl DecodeInput) -> Result<Self, &'static str> {
        let exact = CompactDomainMap::decode_from(input)?;
        let suffixes = CompactDomainMap::decode_from(input)?;
        Ok(Self::from_built(Ok(exact), Ok(suffixes)))
    }

    pub fn add_exact(&mut self, domain: &str) {
        self.add_exact_src(domain, NO_SOURCE);
    }

    pub fn add_suffix(&mut self, domain: &str) {
        self.add_suffix_src(domain, NO_SOURCE);
    }

    pub fn add_exact_src(&mut self, domain: &str, source: u32) {
        Names::open(&mut self.exact).insert_if_absent(&normalize_str(domain), source);
    }

    pub fn add_suffix_src(&mut self, domain: &str, source: u32) {
        let normalized = normalize_str(domain);
        if !normalized.is_empty() {
            Names::open(&mut self.suffixes).insert_if_absent(&normalized, source);
        }
    }

    pub fn remove_exact(&mut self, domain: &str) {
        Names::open(&mut self.exact).remove(&normalize_str(domain));
    }

    pub fn remove_suffix(&mut self, domain: &str) {
        Names::open(&mut self.suffixes).remove(&normalize_str(domain));
    }

    pub(crate) fn from_built(
        exact: Result<CompactDomainMap, DomainTable>,
        suffixes: Result<CompactDomainMap, DomainTable>,
    ) -> Self {
        Self {
            exact: Names::built(exact),
            suffixes: Names::built(suffixes),
        }
    }

    pub(crate) fn take_tables(&mut self) -> (DomainTable, DomainTable) {
        let Self {
            mut exact,
            mut suffixes,
        } = std::mem::take(self);
        (Names::take(&mut exact), Names::take(&mut suffixes))
    }

    pub(super) fn finalize(&mut self) {
        Names::pack(&mut self.exact);
        Names::pack(&mut self.suffixes);
    }

    pub(super) fn enable_hits(&mut self) {
        self.finalize();
        for names in [&mut self.exact, &mut self.suffixes].into_iter().flatten() {
            let entries = names.sources().map(|(index, _)| index + 1).max();
            let entries = 0..entries.unwrap_or(0);
            names.hits = entries.map(|_| AtomicU64::new(0)).collect();
        }
    }

    fn halves(&self) -> impl Iterator<Item = &Names> {
        self.exact
            .iter()
            .chain(&self.suffixes)
            .map(|names| &**names)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.halves().map(Names::len).sum()
    }

    pub(crate) fn held(&self) -> usize {
        size_of::<Self>() + self.storage_bytes()
    }

    pub fn storage_bytes(&self) -> usize {
        self.halves().map(Names::storage_bytes).sum()
    }

    #[inline]
    pub(crate) fn find<'a>(&'a self, key: &'a str) -> Option<Matched<'a>> {
        let exact = self.exact.as_deref().and_then(|names| names.exact(key));
        exact.or_else(|| self.suffixes.as_deref()?.covering(key))
    }

    pub(super) fn hit_entries(&self) -> impl Iterator<Item = (Cow<'_, str>, u64)> {
        self.halves().flat_map(Names::counted)
    }

    pub(super) fn source_entries(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        self.halves().flat_map(|names| {
            names.sources().map(|(index, source)| {
                let hits = names.hits.get(index);
                (source, hits.map_or(0, |hits| hits.load(Ordering::Relaxed)))
            })
        })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/domain_set.rs"]
mod tests;
