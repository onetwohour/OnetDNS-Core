use std::sync::atomic::{AtomicU64, Ordering};

use super::name::normalize_str;
use crate::names::{Edit, Found, NameEdits, NameMap};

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
    domains: Option<Box<Names>>,
}

#[derive(Debug)]
struct Names {
    map: NameMap,
    hits: Box<[AtomicU64]>,
}

impl Names {
    fn of(map: NameMap) -> Option<Box<Self>> {
        let hits = Box::default();
        (map.len() != 0).then(|| Box::new(Self { map, hits }))
    }

    fn exact<'a>(&'a self, key: &'a str) -> Option<Matched<'a>> {
        Some(self.matched(self.map.find(key)?))
    }

    fn domain<'a>(&'a self, key: &'a str) -> Option<Matched<'a>> {
        Some(self.matched(self.map.find_domain(key)?))
    }

    fn matched<'a>(&'a self, found: Found<'a>) -> Matched<'a> {
        Matched {
            rule: found.name,
            source: found.source,
            hits: self.hits.get(found.index),
        }
    }

    fn hits(&self, index: usize) -> u64 {
        let hits = self.hits.get(index);
        hits.map_or(0, |hits| hits.load(Ordering::Relaxed))
    }
}

impl DomainSet {
    pub fn of_domains(names: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        let names = names.into_iter().map(|name| normalize_str(name.as_ref()));
        let names = names.filter(|name| !name.is_empty());
        Self::new(
            NameMap::default(),
            NameMap::of(names.map(|name| (name, NO_SOURCE))),
        )
    }

    pub(crate) fn new(exact: NameMap, domains: NameMap) -> Self {
        Self {
            exact: Names::of(exact),
            domains: Names::of(domains),
        }
    }

    fn halves(&self) -> impl Iterator<Item = &Names> {
        let halves = self.exact.iter().chain(&self.domains);
        halves.map(|names| &**names)
    }

    pub(crate) fn maps(&self) -> [Option<&NameMap>; 2] {
        [&self.exact, &self.domains].map(|half| Some(&half.as_deref()?.map))
    }

    pub(super) fn enable_hits(&mut self) {
        for names in [&mut self.exact, &mut self.domains].into_iter().flatten() {
            let zeros = (0..names.map.len()).map(|_| AtomicU64::new(0));
            names.hits = zeros.collect();
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.halves().map(|names| names.map.len()).sum()
    }

    pub fn storage_bytes(&self) -> usize {
        let halves = self.halves();
        halves
            .map(|names| size_of::<Names>() + names.map.storage_bytes() + size_of_val(&*names.hits))
            .sum()
    }

    #[inline]
    pub(crate) fn find<'a>(&'a self, key: &'a str) -> Option<Matched<'a>> {
        self.find_exact(key).or_else(|| self.find_domain(key))
    }

    #[inline]
    pub(super) fn find_exact<'a>(&'a self, key: &'a str) -> Option<Matched<'a>> {
        self.exact.as_deref()?.exact(key)
    }

    #[inline]
    pub(super) fn find_domain<'a>(&'a self, key: &'a str) -> Option<Matched<'a>> {
        self.domains.as_deref()?.domain(key)
    }

    pub(super) fn find_domain_if<'a>(
        &'a self,
        key: &'a str,
        takes: impl Fn(u32) -> bool,
    ) -> Option<Matched<'a>> {
        let domains = self.domains.as_deref()?;
        let sources = domains.map.sources();
        let takes = |index| sources.get(index).is_some_and(&takes);
        Some(domains.matched(domains.map.find_domain_if(key, takes)?))
    }

    pub(super) fn hit_entries(&self) -> impl Iterator<Item = (String, u64)> + '_ {
        self.halves().flat_map(|names| {
            let hits = (0..names.hits.len()).map(|index| (index, names.hits(index)));
            let hit = hits.filter(|&(_, hits)| hits != 0);
            hit.filter_map(|(index, hits)| Some((names.map.name(index)?, hits)))
        })
    }

    pub(super) fn source_entries(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        self.halves().flat_map(|names| {
            let sources = (0..names.map.len()).filter_map(|index| {
                let source = names.map.sources().get(index)?;
                Some((source, names.hits(index)))
            });
            sources
        })
    }
}

#[derive(Default)]
pub(crate) struct SetEdits {
    pub(crate) exact: NameEdits,
    pub(crate) domains: NameEdits,
}

impl SetEdits {
    pub(crate) fn push(&mut self, edit: Edit, name: &str, exact: bool) {
        let name = normalize_str(name);
        if exact {
            self.exact.push(edit, &name);
        } else if !name.is_empty() {
            self.domains.push(edit, &name);
        }
    }

    pub(crate) fn append(&mut self, later: Self) {
        self.exact.append(later.exact);
        self.domains.append(later.domains);
    }

    pub(crate) fn held(&self) -> usize {
        self.exact.held() + self.domains.held()
    }

    pub(crate) fn build(self, room: usize) -> Option<DomainSet> {
        let exact = self.exact.build(room.checked_sub(self.domains.held())?)?;
        let domains = self
            .domains
            .build(room.checked_sub(exact.storage_bytes())?)?;
        Some(DomainSet::new(exact, domains))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/domain_set.rs"]
mod tests;
