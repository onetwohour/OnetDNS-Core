use std::collections::{BTreeMap, HashMap};

use onetdns_core::memory::{map_entry_bytes, queue_entry_bytes};
use onetdns_proto::{heap_block, RecordType};

use super::domain_set::{DomainSet, Matched};
use crate::names::{Edit, KeySort, MapBuilder, NameEdits, NameMap};

/// Each list is sorted and names a type once.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypeSet {
    Only(Box<[RecordType]>),
    Except(Box<[RecordType]>),
}

impl TypeSet {
    pub fn only(types: Vec<RecordType>) -> Self {
        Self::Only(sorted(types))
    }

    pub fn except(types: Vec<RecordType>) -> Self {
        Self::Except(sorted(types))
    }

    pub(crate) fn listed(&self) -> &[RecordType] {
        match self {
            Self::Only(types) | Self::Except(types) => types,
        }
    }

    pub(super) fn contains(&self, qtype: RecordType) -> bool {
        let listed = self.listed().binary_search(&qtype).is_ok();
        listed == matches!(self, Self::Only(_))
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        heap_block(size_of_val(self.listed()))
    }
}

fn sorted(mut types: Vec<RecordType>) -> Box<[RecordType]> {
    types.sort_unstable();
    types.dedup();
    types.into_boxed_slice()
}

/// The list whose rule for a name decides each record type, or none where no rule does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TypeSources {
    pub(crate) listed: Box<[(RecordType, Option<u32>)]>,
    pub(crate) others: Option<u32>,
}

impl TypeSources {
    fn of<'a>(rules: impl IntoIterator<Item = (&'a TypeSet, u32)>) -> Self {
        let mut listed: BTreeMap<RecordType, Option<u32>> = BTreeMap::new();
        let mut open: Vec<RecordType> = Vec::new();
        let mut others = None;
        for (types, source) in rules {
            match types {
                TypeSet::Only(types) => {
                    for &rtype in types {
                        listed.entry(rtype).or_insert(others).get_or_insert(source);
                    }
                }
                TypeSet::Except(types) if others.is_none() => {
                    others = Some(source);
                    open.extend(types.iter().filter(|rtype| !listed.contains_key(rtype)));
                    listed.extend(open.iter().map(|&rtype| (rtype, None)));
                }
                TypeSet::Except(_) => open.retain(|rtype| {
                    let decided = listed.get_mut(rtype).expect("an open type is listed");
                    if decided.is_none() && types.contains(*rtype) {
                        *decided = Some(source);
                    }
                    decided.is_none()
                }),
            }
        }
        Self {
            listed: listed.into_iter().collect(),
            others,
        }
    }

    fn get(&self, qtype: RecordType) -> Option<u32> {
        match self
            .listed
            .binary_search_by_key(&qtype, |(rtype, _)| *rtype)
        {
            Ok(at) => self.listed[at].1,
            Err(_) => self.others,
        }
    }

    fn first(&self) -> Option<u32> {
        let listed = self.listed.iter().filter_map(|(_, source)| *source);
        listed.chain(self.others).min()
    }

    fn heap_bytes(&self) -> usize {
        heap_block(size_of_val(&*self.listed))
    }
}

#[derive(Debug, Default)]
pub struct TypedNames {
    /// Its sources are places in `types`.
    names: DomainSet,
    types: Box<[TypeSources]>,
}

impl TypedNames {
    pub(crate) fn new(names: NameMap, types: Box<[TypeSources]>) -> Result<Self, &'static str> {
        let names = DomainSet::new(NameMap::default(), names);
        let known = |place: u32| types.get(place as usize)?.first();
        if names
            .source_entries()
            .any(|(place, _)| known(place).is_none())
        {
            return Err("A name has no record types");
        }
        Ok(Self { names, types })
    }

    pub(crate) fn build(
        rules: impl IntoIterator<Item = (TypeSet, NameEdits)>,
        room: usize,
    ) -> Option<Self> {
        let mut edits = KeySort::default();
        let mut sets = Vec::new();
        for (number, (types, names)) in (0..).zip(rules) {
            sets.push(types);
            edits.append(names.numbered(number));
        }
        let mut edits = edits.merge();
        let mut map = MapBuilder::default();
        let mut types = Combinations::new(&sets);
        let mut rules: Vec<(u32, u32)> = Vec::new();
        loop {
            rules.clear();
            let name = edits.next(|(set, edit), []| {
                let known = rules.last().is_some_and(|(_, last)| *last == set);
                match edit {
                    Edit::Add(source) if !known => rules.push((source, set)),
                    Edit::Remove if known => drop(rules.pop()),
                    Edit::Add(_) | Edit::Remove => {}
                }
            });
            let Some(name) = name else {
                break;
            };
            if !rules.is_empty() {
                rules.sort_unstable();
                map.push(name, types.place(&rules));
            }
            if edits.unread() + map.held() + types.held > room {
                return None;
            }
        }
        let names = Self::new(map.finish(), types.all.into_boxed_slice());
        let names = names.expect("each name has the place of its types");
        (names.storage_bytes() <= room).then_some(names)
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub(crate) fn storage_bytes(&self) -> usize {
        let types = self.types.iter().map(TypeSources::heap_bytes);
        self.names.storage_bytes() + size_of_val(&*self.types) + types.sum::<usize>()
    }

    pub(crate) fn names(&self) -> &DomainSet {
        &self.names
    }

    pub(crate) fn map(&self) -> Option<&NameMap> {
        self.names.maps()[1]
    }

    pub(crate) fn types(&self) -> &[TypeSources] {
        &self.types
    }

    fn source(&self, place: u32, qtype: RecordType) -> Option<u32> {
        self.types.get(place as usize)?.get(qtype)
    }

    #[inline]
    pub(super) fn find<'a>(&'a self, key: &'a str, qtype: RecordType) -> Option<Matched<'a>> {
        if self.is_empty() {
            return None;
        }
        let takes = |place| self.source(place, qtype).is_some();
        let found = self.names.find_domain_if(key, takes)?;
        let source = self.source(found.source, qtype)?;
        Some(Matched { source, ..found })
    }

    pub(super) fn enable_hits(&mut self) {
        self.names.enable_hits();
    }

    pub(super) fn source_entries(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        let names = self.names.source_entries();
        names.filter_map(|(place, hits)| Some((self.types.get(place as usize)?.first()?, hits)))
    }
}

struct Combinations<'a> {
    sets: &'a [TypeSet],
    places: HashMap<Box<[(u32, u32)]>, u32>,
    all: Vec<TypeSources>,
    held: usize,
}

impl<'a> Combinations<'a> {
    fn new(sets: &'a [TypeSet]) -> Self {
        Self {
            sets,
            places: HashMap::new(),
            all: Vec::new(),
            held: 0,
        }
    }

    fn place(&mut self, rules: &[(u32, u32)]) -> u32 {
        if let Some(&known) = self.places.get(rules) {
            return known;
        }
        let place = u32::try_from(self.all.len()).expect("typed names stay under 2^32");
        let sets = rules.iter();
        let types = TypeSources::of(sets.map(|&(source, set)| (&self.sets[set as usize], source)));
        self.held += queue_entry_bytes::<TypeSources>()
            + types.heap_bytes()
            + map_entry_bytes::<(Box<[(u32, u32)]>, u32)>()
            + heap_block(size_of_val(rules));
        self.all.push(types);
        self.places.insert(rules.into(), place);
        place
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/typed.rs"]
mod tests;
