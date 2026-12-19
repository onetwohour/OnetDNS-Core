//! The entries after the snapshot.

use std::ops::Deref;

use super::bytes::encoded_len;
use super::storage::{MAX_STATE_BYTES, STATE_OVERHEAD};
use super::{LogEntry, MAX_SNAPSHOT_BYTES};

/// What a state file has room for beside the largest snapshot.
const MAX_LOG_BYTES: usize = MAX_STATE_BYTES - STATE_OVERHEAD - MAX_SNAPSHOT_BYTES;

#[derive(Default)]
pub(super) struct Log {
    entries: Vec<LogEntry>,
    /// What the entries take in a state file.
    bytes: usize,
    /// How many of the entries are on disk.
    durable: usize,
}

impl Log {
    /// Entries read from disk.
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

    /// Changes leave room for the empty entries of new leaders, as much as the longest entry:
    /// nothing commits without them. `beside` is what else the state file holds past its fixed
    /// fields.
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

    /// Drops the first `count` entries, which a snapshot covers. The files hold the old log until
    /// they are written with that snapshot.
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
mod tests {
    use super::*;

    #[test]
    fn the_byte_count_and_the_durable_length_follow_the_entries() {
        let entry = |index: u64| LogEntry {
            term: 1,
            index,
            data: vec![0; index as usize],
        };
        let mut log = Log::stored((1..=4).map(entry).collect());
        assert_eq!((log.bytes(), log.durable()), (encoded_len(&log), 4));
        log.push(entry(5));
        assert_eq!((log.bytes(), log.durable()), (encoded_len(&log), 4));
        log.truncate(3);
        assert_eq!((log.bytes(), log.durable()), (encoded_len(&log), 3));
        log.push(entry(4));
        log.set_durable();
        log.drop_covered(2);
        assert_eq!((log.bytes(), log.durable()), (encoded_len(&log), 0));
        assert_eq!(
            log.iter().map(|entry| entry.index).collect::<Vec<_>>(),
            [3, 4]
        );
    }
}
