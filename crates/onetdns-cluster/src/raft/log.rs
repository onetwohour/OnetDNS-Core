use std::ops::Deref;

use super::bytes::encoded_len;
use super::storage::{MAX_STATE_BYTES, STATE_OVERHEAD};
use super::{LogEntry, MAX_SNAPSHOT_BYTES};

const MAX_LOG_BYTES: usize = MAX_STATE_BYTES - STATE_OVERHEAD - MAX_SNAPSHOT_BYTES;

#[derive(Default)]
pub(super) struct Log {
    entries: Vec<LogEntry>,
    bytes: usize,
    durable: usize,
}

impl Log {
    pub(super) fn stored(entries: Vec<LogEntry>) -> Self {
        Self {
            bytes: encoded_len(&entries),
            durable: entries.len(),
            entries,
        }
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

    /// Room stays for a new leader's empty entry: nothing commits without it.
    pub(super) fn has_room(&self, entry: &LogEntry, max_entry_bytes: usize, beside: usize) -> bool {
        let reserved = if entry.data.is_empty() {
            0
        } else {
            max_entry_bytes
        };
        self.bytes + entry.encoded_len() + reserved + beside <= MAX_LOG_BYTES
    }

    pub(super) fn push(&mut self, entry: LogEntry) {
        self.bytes += entry.encoded_len();
        self.entries.push(entry);
    }

    pub(super) fn truncate(&mut self, len: usize) {
        self.bytes -= encoded_len(&self.entries[len..]);
        self.entries.truncate(len);
        self.durable = self.durable.min(len);
    }

    pub(super) fn drop_covered(&mut self, count: usize) {
        self.bytes -= encoded_len(&self.entries[..count]);
        self.entries.drain(..count);
        self.durable = 0;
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
