use std::borrow::Cow;
use std::ops::Deref;

use super::{Kind, LogEntry};

pub(super) fn held(entries: &[LogEntry]) -> usize {
    size_of_val(entries) + entries.iter().map(|entry| entry.data.len()).sum::<usize>()
}

pub struct Change<'a> {
    pub index: u64,
    pub data: Cow<'a, [u8]>,
}

/// The parts a lost leader left of a change are passed over.
pub(super) fn changes(entries: &[LogEntry]) -> impl Iterator<Item = Change<'_>> {
    let mut rest = entries;
    std::iter::from_fn(move || loop {
        let term = rest.first()?.term;
        let goes_on = |entry: &&LogEntry| entry.kind == Kind::Part && entry.term == term;
        let end = rest.iter().take_while(goes_on).count();
        let last = rest.get(end)?;
        if last.term != term {
            rest = &rest[end..];
            continue;
        }
        let (parts, after) = rest.split_at(end + 1);
        rest = after;
        let data = match parts {
            _ if last.kind == Kind::Voters => Cow::default(),
            [whole] => Cow::Borrowed(whole.data.as_slice()),
            parts => {
                let parts: Vec<_> = parts.iter().map(|part| part.data.as_slice()).collect();
                Cow::Owned(parts.concat())
            }
        };
        return Some(Change {
            index: last.index,
            data,
        });
    })
}

pub(super) fn latest_voters(entries: &[LogEntry]) -> Option<usize> {
    entries.iter().rposition(|entry| entry.kind == Kind::Voters)
}

#[derive(Default)]
pub(super) struct Log {
    entries: Vec<LogEntry>,
    bytes: usize,
    durable: usize,
    voters: Option<usize>,
}

impl Log {
    pub(super) fn stored(entries: Vec<LogEntry>) -> Self {
        Self {
            bytes: held(&entries),
            durable: entries.len(),
            voters: latest_voters(&entries),
            entries,
        }
    }

    pub(super) fn voters(&self) -> Option<&LogEntry> {
        self.voters.map(|at| &self.entries[at])
    }

    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(super) fn durable(&self) -> usize {
        self.durable
    }

    pub(super) fn set_durable(&mut self) {
        self.durable = self.entries.len();
    }

    pub(super) fn push(&mut self, entry: LogEntry) {
        self.bytes += held(std::slice::from_ref(&entry));
        if entry.kind == Kind::Voters {
            self.voters = Some(self.entries.len());
        }
        self.entries.push(entry);
    }

    pub(super) fn truncate(&mut self, len: usize) {
        self.bytes -= held(&self.entries[len..]);
        self.entries.truncate(len);
        self.durable = self.durable.min(len);
        if self.voters >= Some(len) {
            self.voters = latest_voters(&self.entries);
        }
    }

    pub(super) fn drop_covered(&mut self, count: usize) {
        self.bytes -= held(&self.entries[..count]);
        self.entries.drain(..count);
        self.durable = 0;
        self.voters = self.voters.and_then(|at| at.checked_sub(count));
    }
}

impl Deref for Log {
    type Target = [LogEntry];

    fn deref(&self) -> &[LogEntry] {
        &self.entries
    }
}

#[cfg(test)]
#[path = "../../tests/unit/raft/log.rs"]
mod tests;
