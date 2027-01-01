mod edits;
mod key;
mod key_sort;
mod prefilter;
mod run;
mod source;
mod trie;

pub(crate) use edits::{Edit, NameEdits};
pub(crate) use key::{covers, separates, suffixes, KEY_MAX};
pub use key::{normalize_str, NameKey};
pub(crate) use key_sort::KeySort;
pub(crate) use run::{shared, Run};
pub(crate) use source::SourceTable;

use prefilter::Prefilter;
use trie::{Trie, TrieBuilder};

#[derive(Debug, Default)]
pub(crate) struct NameMap {
    trie: Trie,
    prefilter: Prefilter,
    sources: SourceTable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Found<'a> {
    pub(crate) name: &'a str,
    pub(crate) index: usize,
    pub(crate) source: u32,
}

pub(crate) fn reversed(name: &str) -> impl Iterator<Item = u8> + '_ {
    name.bytes().rev()
}

impl NameMap {
    pub(crate) fn of<N: AsRef<str>>(names: impl IntoIterator<Item = (N, u32)>) -> Self {
        let names = names.into_iter();
        let names = names.map(|(name, source)| (reversed(name.as_ref()).collect(), source));
        let mut names: Vec<(Vec<u8>, u32)> = names.collect();
        names.sort_by(|(left, _), (right, _)| left.cmp(right));
        names.dedup_by(|(later, _), (first, _)| later == first);
        let mut map = MapBuilder::default();
        for (name, source) in &names {
            map.push(name, *source);
        }
        map.finish()
    }

    fn built(trie: Trie, sources: SourceTable) -> Self {
        Self {
            prefilter: Prefilter::of(&trie),
            trie,
            sources,
        }
    }

    pub(crate) fn from_blocks(blocks: Vec<u8>, sources: SourceTable) -> Result<Self, &'static str> {
        let trie = Trie::checked(blocks, sources.len())?;
        Ok(Self::built(trie, sources))
    }

    pub(crate) fn blocks(&self) -> &[u8] {
        self.trie.bytes()
    }

    pub(crate) fn sources(&self) -> &SourceTable {
        &self.sources
    }

    pub(crate) fn len(&self) -> usize {
        self.trie.len()
    }

    pub(crate) fn storage_bytes(&self) -> usize {
        self.trie.bytes().len() + self.prefilter.storage_bytes() + self.sources.bytes().len()
    }

    pub(crate) fn name(&self, index: usize) -> Option<String> {
        String::from_utf8(self.trie.name(index)?).ok()
    }

    #[inline]
    pub(crate) fn find<'a>(&self, name: &'a str) -> Option<Found<'a>> {
        if !self.prefilter.may_contain(name.as_bytes()) {
            return None;
        }
        self.found(name, self.trie.find(name.as_bytes())?)
    }

    #[inline]
    pub(crate) fn find_domain<'a>(&self, name: &'a str) -> Option<Found<'a>> {
        self.find_domain_if(name, |_| true)
    }

    /// At label boundaries, or evil-example.com would match a rule for example.com.
    #[inline]
    pub(crate) fn find_domain_if<'a>(
        &self,
        name: &'a str,
        takes: impl Fn(usize) -> bool,
    ) -> Option<Found<'a>> {
        let bytes = name.as_bytes();
        if !self.prefilter.may_contain_suffix(bytes) {
            return None;
        }
        let whole = |start| start == 0 || separates(bytes, start - 1);
        let takes = |index, start| whole(start) && takes(index);
        let (index, start) = self.trie.find_end(bytes, takes)?;
        self.found(name.get(start..)?, index)
    }

    fn found<'a>(&self, name: &'a str, index: usize) -> Option<Found<'a>> {
        let source = self.sources.get(index)?;
        Some(Found {
            name,
            index,
            source,
        })
    }
}

#[derive(Default)]
pub(crate) struct MapBuilder {
    trie: TrieBuilder,
    sources: SourceTable,
}

impl MapBuilder {
    /// Names come reversed and in order.
    pub(crate) fn push(&mut self, name: &[u8], source: u32) {
        self.trie.push(name);
        self.sources.push(source);
    }

    pub(crate) fn held(&self) -> usize {
        let prefilter = Prefilter::bytes_for(self.trie.len());
        self.trie.held() + self.sources.bytes().len() + prefilter
    }

    pub(crate) fn finish(mut self) -> NameMap {
        self.sources.shrink();
        NameMap::built(self.trie.finish(), self.sources)
    }
}

#[cfg(test)]
#[path = "../tests/unit/names.rs"]
mod tests;
