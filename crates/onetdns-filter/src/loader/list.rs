//! Each list parsed on its own, so the store can keep it, and the parsed lists combined into one
//! set of engine parts.

use std::collections::{BinaryHeap, HashSet};
use std::io::{self, BufReader};
use std::path::Path;

use onetdns_core::memory;

use super::file::{open_validated_list_file, read_list, RulesDigest};
use super::place::{apply_badfilter, plain_set, Accum, Kind, Placement, Slot};
use super::rule::parse_line;
use super::{checkpoint, ParsedListStore};
use crate::compact::{reverse_cmp, CompactDomainMap, SourceTable, SourceTableBuilder};
use crate::engine::{DomainSet, EngineParts};
use crate::table::{DomainTable, KeyRun};

/// One list parsed on its own. Domain entries are kept sorted for the automaton. Every other rule
/// is kept as its line and parsed again when lists are combined, because `$badfilter` and rewrites
/// act across lists.
pub struct ParsedList {
    /// In first-use order, which decides the order of typed sets.
    pub(crate) sets: Vec<(Slot, ListSet)>,
    pub(crate) other_lines: Vec<String>,
    pub(crate) report: crate::engine::FilterLoadReport,
}

pub(crate) struct ListSet {
    pub(crate) exact: KeyRun,
    pub(crate) suffix: KeyRun,
}

impl ListSet {
    fn take(set: &mut DomainSet) -> Self {
        let (exact, suffix) = set.take_tables();
        Self {
            exact: KeyRun::Parsed(exact.into_sorted(reverse_cmp)),
            suffix: KeyRun::Parsed(suffix.into_sorted(reverse_cmp)),
        }
    }
}

impl ParsedList {
    pub(crate) fn parse(
        allow: bool,
        room: usize,
        read: impl FnOnce(&mut dyn FnMut(&str)) -> io::Result<()>,
    ) -> io::Result<Option<Self>> {
        let mut acc = Accum {
            defer_others: true,
            ..Accum::new()
        };
        let mut other_lines = Vec::new();
        let mut lines_held = 0;
        read(&mut |line| {
            if acc.domains_held + lines_held > room {
                return;
            }
            parse_line(line, &mut acc, allow);
            if std::mem::take(&mut acc.deferred_line) {
                let line = line.trim().to_string();
                lines_held += memory::queue_entry_bytes::<String>() + line.len();
                other_lines.push(line);
            }
        })?;
        if acc.domains_held + lines_held > room {
            return Ok(None);
        }
        let mut parts = acc.parts;
        let mut sets = Vec::new();
        for kind in Kind::ALL {
            let set = plain_set(&mut parts, kind);
            if !set.is_empty() {
                sets.push((Slot::Plain(kind), ListSet::take(set)));
            }
        }
        for (rtype, mut set) in parts.typed_block {
            sets.push((Slot::Typed(rtype), ListSet::take(&mut set)));
        }
        for (types, mut set) in parts.typed_block_except {
            sets.push((Slot::TypedExcept(types), ListSet::take(&mut set)));
        }
        for (rtype, mut set) in parts.typed_allow {
            sets.push((Slot::TypedAllow(rtype), ListSet::take(&mut set)));
        }
        for (types, mut set) in parts.typed_allow_except {
            sets.push((Slot::TypedAllowExcept(types), ListSet::take(&mut set)));
        }
        Ok(Some(Self {
            sets,
            other_lines,
            report: parts.report,
        }))
    }

    pub(super) fn held(&self) -> usize {
        let sets = self.sets.iter();
        let names: usize = sets
            .map(|(_, set)| set.exact.held() + set.suffix.held())
            .sum();
        let lines: usize = self.other_lines.iter().map(String::capacity).sum();
        names
            + lines
            + self.sets.capacity() * size_of::<(Slot, ListSet)>()
            + self.other_lines.capacity() * size_of::<String>()
    }
}

pub(super) fn load_list(
    path: &Path,
    allow: bool,
    label: &str,
    room: usize,
    store: &mut Option<&mut dyn ParsedListStore>,
) -> io::Result<Option<ParsedList>> {
    let mut digest = store.is_some().then(|| RulesDigest::new(allow));
    let failed = |error: io::Error| {
        let path = path.display();
        io::Error::new(
            error.kind(),
            format!("Could not read {label} '{path}': {error}"),
        )
    };
    let file = open_validated_list_file(path, digest.as_mut()).map_err(failed)?;
    let digest = digest.map(RulesDigest::finish);
    if let (Some(store), Some(digest)) = (store.as_deref_mut(), &digest) {
        if let Some(list) = store.load(digest) {
            return Ok((list.held() <= room).then_some(list));
        }
    }
    let list = ParsedList::parse(allow, room, |on_line| {
        read_list(BufReader::new(file), on_line)
    })
    .map_err(failed)?;
    if let (Some(store), Some(digest), Some(list)) = (store.as_deref_mut(), &digest, &list) {
        store.save(digest, list);
    }
    Ok(list)
}

/// Puts parsed lists together in order. A name in several lists keeps the earliest as its source,
/// user rules come after every list, and `$badfilter` rules act across all of them, as if
/// everything had been parsed in one pass.
pub(super) fn combine(
    lists: Vec<(String, bool, ParsedList)>,
    extra_block: &[&str],
    extra_allow: &[&str],
    stop: &dyn Fn() -> bool,
    tail: impl FnOnce(&mut EngineParts) -> io::Result<()>,
) -> io::Result<EngineParts> {
    let mut acc = Accum::new();
    let mut slots: Vec<(Slot, Vec<(u32, ListSet)>)> = Vec::new();
    for (name, allow, list) in lists {
        acc.register_source(name);
        let ParsedList {
            sets,
            other_lines,
            report,
        } = list;
        // The list's report already counts these lines.
        let counted = std::mem::take(&mut acc.parts.report);
        for line in &other_lines {
            parse_line(line, &mut acc, allow);
        }
        acc.parts.report = counted;
        acc.parts.report.absorb(report);
        for (slot, set) in sets {
            let source = acc.cur_source;
            match slots.iter_mut().find(|(known, _)| *known == slot) {
                Some((_, runs)) => runs.push((source, set)),
                None => slots.push((slot, vec![(source, set)])),
            }
        }
    }
    acc.cur_source = crate::engine::NO_SOURCE;
    for rule in extra_block {
        parse_line(rule, &mut acc, false);
    }
    for rule in extra_allow {
        parse_line(rule, &mut acc, true);
    }
    let cancelled: Vec<(Slot, bool, String)> = acc
        .cancels
        .iter()
        .filter_map(|placement| match placement {
            Placement::Domain {
                slot,
                domain,
                exact,
            } => Some((slot.clone(), *exact, crate::engine::normalize_str(domain))),
            _ => None,
        })
        .collect();
    apply_badfilter(&mut acc);
    let mut parts = acc.parts;
    tail(&mut parts)?;

    // The sets still in `parts` hold the user rules and the tail, which rank after every list.
    for kind in Kind::ALL {
        checkpoint(stop)?;
        let slot = Slot::Plain(kind);
        let runs = match slots.iter().position(|(known, _)| *known == slot) {
            Some(index) => slots.remove(index).1,
            None => Vec::new(),
        };
        build_set(plain_set(&mut parts, kind), runs, &slot, &cancelled);
    }
    checkpoint(stop)?;
    let (mut typed, mut typed_except) = (Vec::new(), Vec::new());
    let (mut typed_allow, mut typed_allow_except) = (Vec::new(), Vec::new());
    for (slot, runs) in slots {
        match slot {
            Slot::Typed(rtype) => typed.push((rtype, runs)),
            Slot::TypedExcept(types) => typed_except.push((types, runs)),
            Slot::TypedAllow(rtype) => typed_allow.push((rtype, runs)),
            Slot::TypedAllowExcept(types) => typed_allow_except.push((types, runs)),
            Slot::Plain(_) => {}
        }
    }
    build_typed(&mut parts.typed_block, typed, Slot::Typed, &cancelled);
    build_typed(
        &mut parts.typed_block_except,
        typed_except,
        Slot::TypedExcept,
        &cancelled,
    );
    build_typed(
        &mut parts.typed_allow,
        typed_allow,
        Slot::TypedAllow,
        &cancelled,
    );
    build_typed(
        &mut parts.typed_allow_except,
        typed_allow_except,
        Slot::TypedAllowExcept,
        &cancelled,
    );
    // The tail's own sets, which no list fills.
    parts.finalize_domain_sets();
    Ok(parts)
}

/// Builds one family of per-type sets: those the lists use, in first-use order, then those only
/// user rules and the tail use.
fn build_typed<K: Clone + PartialEq>(
    family: &mut Vec<(K, DomainSet)>,
    runs: Vec<(K, Vec<(u32, ListSet)>)>,
    slot_of: impl Fn(K) -> Slot,
    cancelled: &[(Slot, bool, String)],
) {
    let mut own = std::mem::take(family);
    for (key, runs) in runs {
        let mut set = match own.iter().position(|(known, _)| *known == key) {
            Some(index) => own.remove(index).1,
            None => DomainSet::default(),
        };
        build_set(&mut set, runs, &slot_of(key.clone()), cancelled);
        family.push((key, set));
    }
    for (key, mut set) in own {
        build_set(&mut set, Vec::new(), &slot_of(key.clone()), cancelled);
        family.push((key, set));
    }
}

/// Replaces `set`, which holds the rules ranked after every list, with the frozen merge of the
/// lists' entries and its own. `cancelled` removes entries from the lists only.
fn build_set(
    set: &mut DomainSet,
    lists: Vec<(u32, ListSet)>,
    slot: &Slot,
    cancelled: &[(Slot, bool, String)],
) {
    let (own_exact, own_suffix) = set.take_tables();
    let mut exact_runs = Vec::with_capacity(lists.len());
    let mut suffix_runs = Vec::with_capacity(lists.len());
    for (source, ListSet { exact, suffix }) in lists {
        exact_runs.push((source, exact));
        suffix_runs.push((source, suffix));
    }
    let cancelled_in = |exact: bool| -> HashSet<&str> {
        cancelled
            .iter()
            .filter(|(known, known_exact, _)| known == slot && *known_exact == exact)
            .map(|(_, _, name)| name.as_str())
            .collect()
    };
    *set = DomainSet::from_built(
        merge_runs(exact_runs, own_exact, &cancelled_in(true)),
        merge_runs(suffix_runs, own_suffix, &cancelled_in(false)),
    );
}

fn merge_runs(
    lists: Vec<(u32, KeyRun)>,
    own: DomainTable,
    cancelled: &HashSet<&str>,
) -> Result<CompactDomainMap, DomainTable> {
    let mut lists: Vec<(u32, KeyRun)> = lists
        .into_iter()
        .filter(|(_, run)| !run.is_empty())
        .collect();
    let own = (!own.is_empty()).then(|| own.into_sorted(reverse_cmp));
    if lists.is_empty() {
        return match own {
            Some(own) => CompactDomainMap::try_from_sorted(own),
            None => Ok(CompactDomainMap::default()),
        };
    }
    if lists.len() == 1 && own.is_none() && cancelled.is_empty() {
        if let Some((source, run)) = lists.pop() {
            return match run {
                KeyRun::Parsed(mut sorted) => {
                    sorted.set_source(source);
                    CompactDomainMap::try_from_sorted(sorted)
                }
                KeyRun::Stored { names, offsets } => {
                    let sources = SourceTable::uniform(source, offsets.len() - 1);
                    CompactDomainMap::try_from_staged(names, offsets, sources)
                }
            };
        }
    }

    let mut inputs: Vec<Box<dyn Iterator<Item = (&str, u32)> + '_>> = lists
        .iter()
        .map(|(source, run)| {
            let source = *source;
            Box::new(run.names().map(move |name| (name, source))) as Box<dyn Iterator<Item = _>>
        })
        .collect();
    // `$badfilter` was already applied to the user rules and the tail, the last input.
    let own_input = inputs.len();
    if let Some(own) = &own {
        inputs.push(Box::new(own.iter()));
    }
    let mut heap = BinaryHeap::with_capacity(inputs.len());
    for (input, entries) in inputs.iter_mut().enumerate() {
        if let Some((name, source)) = entries.next() {
            heap.push(MergeHead {
                name,
                input,
                source,
            });
        }
    }
    let most_names = lists.iter().map(|(_, run)| run.len()).sum::<usize>()
        + own.as_ref().map_or(0, |own| own.len());
    let most_bytes = lists.iter().map(|(_, run)| run.text_len()).sum::<usize>()
        + own.as_ref().map_or(0, |own| own.text_len());
    let mut names = String::with_capacity(most_bytes.min(u32::MAX as usize));
    let mut offsets = Vec::with_capacity(most_names + 1);
    offsets.push(0u32);
    let mut sources = SourceTableBuilder::with_capacity(most_names);
    let mut overflowed = false;
    while let Some(first) = heap.pop() {
        let name = first.name;
        let dropped = cancelled.contains(name);
        let mut winner = None;
        let mut current = Some(first);
        while let Some(head) = current {
            if winner.is_none() && (!dropped || head.input >= own_input) {
                winner = Some(head.source);
            }
            if let Some((next, source)) = inputs[head.input].next() {
                heap.push(MergeHead {
                    name: next,
                    input: head.input,
                    source,
                });
            }
            current = if heap.peek().is_some_and(|next| next.name == name) {
                heap.pop()
            } else {
                None
            };
        }
        let Some(source) = winner else {
            continue;
        };
        if names.len() + name.len() >= u32::MAX as usize {
            if !overflowed {
                overflowed = true;
                onetdns_core::warn!(
                    event = "filter.rule_table_overflow",
                    "Blocklist exceeds the 32-bit index limit; later rules were not added"
                );
            }
            continue;
        }
        names.push_str(name);
        offsets.push(names.len() as u32);
        sources.push(source);
    }
    // Free the inputs before the automaton is built.
    drop(inputs);
    drop(lists);
    drop(own);
    CompactDomainMap::try_from_staged(names, offsets, sources.finish())
}

/// Orders the heap so the smallest name pops first, and among equal names the earliest input.
struct MergeHead<'a> {
    name: &'a str,
    input: usize,
    source: u32,
}

impl Ord for MergeHead<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        reverse_cmp(other.name, self.name).then_with(|| other.input.cmp(&self.input))
    }
}

impl PartialOrd for MergeHead<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for MergeHead<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for MergeHead<'_> {}

#[cfg(test)]
#[path = "../../tests/unit/loader/list.rs"]
mod tests;
