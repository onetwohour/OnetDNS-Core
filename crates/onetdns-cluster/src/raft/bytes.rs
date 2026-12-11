//! How messages, the state file and the WAL write their values: integers in big endian, and byte
//! strings behind a 32-bit length.

use super::LogEntry;

/// The term, index and length before an entry's data.
pub(super) const ENTRY_HEADER_LEN: usize = 8 + 8 + 4;

impl LogEntry {
    pub(crate) fn encoded_len(&self) -> usize {
        ENTRY_HEADER_LEN + self.data.len()
    }
}

pub(crate) fn encoded_len(entries: &[LogEntry]) -> usize {
    entries.iter().map(LogEntry::encoded_len).sum()
}

pub(crate) fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_len(out, bytes.len());
    out.extend_from_slice(bytes);
}

pub(crate) fn put_entries(out: &mut Vec<u8>, entries: &[LogEntry]) {
    put_len(out, entries.len());
    for entry in entries {
        put_u64(out, entry.term);
        put_u64(out, entry.index);
        put_bytes(out, &entry.data);
    }
}

fn put_len(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&(len as u32).to_be_bytes());
}

/// What is left to read. The bytes are untrusted: nothing here allocates more than their length
/// calls for.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_be_bytes)
    }

    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    pub(crate) fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub(crate) fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.len()?;
        self.take(len)
    }

    pub(crate) fn entries(&mut self) -> Option<Vec<LogEntry>> {
        let count = self.len()?;
        if count > self.0.len() / ENTRY_HEADER_LEN {
            return None;
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(LogEntry {
                term: self.u64()?,
                index: self.u64()?,
                data: self.bytes()?.to_vec(),
            });
        }
        Some(entries)
    }

    fn len(&mut self) -> Option<usize> {
        usize::try_from(self.array().map(u32::from_be_bytes)?).ok()
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*taken)
    }
}
