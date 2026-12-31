use super::{voters, Kind, LogEntry};

pub(crate) const ENTRY_HEADER_LEN: usize = 8 + 8 + 1 + 4;

impl LogEntry {
    pub(crate) fn encoded_len(&self) -> usize {
        ENTRY_HEADER_LEN + self.data.len()
    }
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
        put_entry_header(out, entry);
        out.extend_from_slice(&entry.data);
    }
}

pub(super) fn put_entry_header(out: &mut Vec<u8>, entry: &LogEntry) {
    put_u64(out, entry.term);
    put_u64(out, entry.index);
    out.push(match entry.kind {
        Kind::Part => 0,
        Kind::End => 1,
        Kind::Voters => 2,
    });
    put_len(out, entry.data.len());
}

pub(super) fn put_len(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&(len as u32).to_be_bytes());
}

/// Set in a kind that a reader must understand; it skips others it does not know.
pub const MUST_UNDERSTAND: u64 = 1 << 63;

pub fn skip_later_values(bytes: &[u8], what: &str) -> Result<(), String> {
    let mut values = Reader::new(bytes);
    while !values.is_empty() {
        let kind = values.u64().ok_or_else(|| format!("Malformed {what}"))?;
        values.bytes().ok_or_else(|| format!("Malformed {what}"))?;
        if kind & MUST_UNDERSTAND != 0 {
            return Err(format!("{what} needs a later release"));
        }
    }
    Ok(())
}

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
            let (term, index) = (self.u64()?, self.u64()?);
            let kind = match self.u8()? {
                0 => Kind::Part,
                1 => Kind::End,
                2 => Kind::Voters,
                _ => return None,
            };
            let data = self.bytes()?;
            if kind == Kind::Voters && !voters::well_formed(data) {
                return None;
            }
            entries.push(LogEntry {
                term,
                index,
                kind,
                data: data.to_vec(),
            });
        }
        Some(entries)
    }

    pub(crate) fn rest(self) -> &'a [u8] {
        self.0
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
