use std::io::{self, BufReader};
use std::path::Path;

use onetdns_core::memory;
use onetdns_proto::heap_block;

use super::file::{open_validated_list_file, read_list, unreadable, RulesDigest};
use super::place::{put, Accum, Slot, SlotEdits};
use super::rule::parse_line;
use super::{checkpoint, ParsedListStore};
use crate::engine::{EngineParts, FilterLoadReport, SetEdits, NO_SOURCE};
use crate::names::{Edit, NameEdits, Run};

/// Other rules stay text, since `$badfilter` and rewrites act across lists.
pub struct ParsedList {
    pub(crate) sets: Vec<(Slot, ListSet)>,
    pub(crate) other_lines: Vec<String>,
    pub(crate) report: FilterLoadReport,
}

pub(crate) struct ListSet {
    pub(crate) exact: Vec<Run>,
    pub(crate) domains: Vec<Run>,
}

/// `a|` in a modifier becomes a string in a list.
const PARSED_PER_BYTE: usize = (memory::queue_entry_bytes::<(bool, String)>() + 32) / 2;

fn may_parse(line: &str, room: usize, held: usize) -> bool {
    line.len() <= room.saturating_sub(held) / PARSED_PER_BYTE
}

impl ListSet {
    fn held(&self) -> usize {
        let runs = self.exact.iter().chain(&self.domains);
        let text: usize = runs.map(Run::held).sum();
        text + (self.exact.capacity() + self.domains.capacity()) * size_of::<Run>()
    }

    fn added_by(self, source: u32) -> SetEdits {
        let [exact, domains] =
            [self.exact, self.domains].map(|runs| NameEdits::of_runs(runs, Edit::Add(source)));
        SetEdits { exact, domains }
    }
}

impl ParsedList {
    pub(crate) fn parse(
        allow: bool,
        room: usize,
        read: impl FnOnce(&mut dyn FnMut(&str)) -> io::Result<()>,
    ) -> io::Result<Option<Self>> {
        let mut acc = Accum::new();
        acc.defer_others = true;
        let mut other_lines = Vec::new();
        let mut lines_held = 0;
        let mut fits = true;
        read(&mut |line| {
            fits = fits && may_parse(line, room, acc.held() + lines_held);
            if !fits {
                return;
            }
            parse_line(line, &mut acc, allow);
            if std::mem::take(&mut acc.deferred_line) {
                let line = line.trim().to_string();
                lines_held += memory::queue_entry_bytes::<String>() + line.len();
                other_lines.push(line);
            }
        })?;
        if !fits || acc.held() + lines_held > room {
            return Ok(None);
        }
        let sets = acc.sets.into_filled().map(|(slot, edits)| {
            let exact = edits.exact.into_runs();
            let domains = edits.domains.into_runs();
            (slot, ListSet { exact, domains })
        });
        Ok(Some(Self {
            sets: sets.collect(),
            other_lines,
            report: acc.parts.report,
        }))
    }

    pub(super) fn held(&self) -> usize {
        let sets = self.sets.iter();
        let names: usize = sets.map(|(slot, set)| slot.heap_bytes() + set.held()).sum();
        let lines = self.other_lines.iter();
        let lines: usize = lines.map(|line| heap_block(line.capacity())).sum();
        names
            + lines
            + self.report.held()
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
    let failed = unreadable(label, path);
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

/// `None` when the sets take more than `room`.
pub(super) fn combine(
    lists: Vec<(String, bool, ParsedList)>,
    extra_block: &[&str],
    extra_allow: &[&str],
    room: usize,
    stop: &dyn Fn() -> bool,
) -> io::Result<Option<(EngineParts, usize)>> {
    let mut acc = Accum::new();
    let mut sets = SlotEdits::default();
    let mut unread: usize = lists.iter().map(|(_, _, list)| list.held()).sum();
    for (name, allow, list) in lists {
        acc.register_source(name);
        // The list's report already counts these lines.
        let counted = std::mem::take(&mut acc.parts.report);
        let held = unread + sets.held();
        unread -= list.held();
        acc.rules_held += list.report.held();
        for line in &list.other_lines {
            if !may_parse(line, room, held + acc.held()) {
                return Ok(None);
            }
            parse_line(line, &mut acc, allow);
        }
        acc.parts.report = counted;
        acc.parts.report.absorb(list.report);
        for (slot, set) in list.sets {
            sets.of(slot).append(set.added_by(acc.cur_source));
        }
    }
    acc.cur_source = NO_SOURCE;
    for rule in extra_block {
        parse_line(rule, &mut acc, false);
    }
    for rule in extra_allow {
        parse_line(rule, &mut acc, true);
    }
    acc.apply_badfilter();
    for (slot, own) in acc.sets.into_filled() {
        sets.of(slot).append(own);
    }

    let mut parts = acc.parts;
    let mut held = acc.rules_held + sets.held();
    for (slot, edits) in sets.into_filled() {
        checkpoint(stop)?;
        held -= edits.held();
        let Some(set) = edits.build(room.saturating_sub(held)) else {
            return Ok(None);
        };
        held += set.storage_bytes();
        put(&mut parts, slot, set);
    }
    Ok((held <= room).then_some((parts, held)))
}

#[cfg(test)]
#[path = "../../tests/unit/loader/list.rs"]
mod tests;
