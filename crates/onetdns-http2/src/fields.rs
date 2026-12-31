use std::cell::Cell;
use std::fmt;

use crate::huffman;
use crate::server::MAX_DNS_MESSAGE;
use crate::table::ENTRY_OVERHEAD;

/// One buffer, where a vector per name and value would allocate twice a line.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Fields {
    bytes: Vec<u8>,
    ends: Vec<(usize, usize)>,
}

#[derive(Clone, Copy, Debug)]
pub enum Coded<'a> {
    Plain(&'a [u8]),
    Huffman(&'a [u8]),
}

impl Coded<'_> {
    fn append_to(self, out: &mut Vec<u8>) -> Option<()> {
        match self {
            Coded::Plain(bytes) => {
                out.extend_from_slice(bytes);
                Some(())
            }
            Coded::Huffman(bytes) => huffman::decode(out, bytes),
        }
    }
}

impl Fields {
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            ends: Vec::new(),
        }
    }

    pub fn lend<T>(with: impl FnOnce(&mut Self) -> T) -> T {
        thread_local! {
            static LIST: Cell<Fields> = const { Cell::new(Fields::new()) };
        }
        let mut list = LIST.take();
        let result = with(&mut list);
        if list.retained_bytes() <= MAX_DNS_MESSAGE {
            LIST.set(list);
        }
        result
    }

    pub fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }

    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        self.bytes.extend_from_slice(name);
        let name_end = self.bytes.len();
        self.bytes.extend_from_slice(value);
        self.ends.push((name_end, self.bytes.len()));
    }

    pub fn push_coded(&mut self, name: Coded<'_>, value: Coded<'_>) -> Option<()> {
        let start = self.bytes.len();
        if name.append_to(&mut self.bytes).is_some() {
            let name_end = self.bytes.len();
            if value.append_to(&mut self.bytes).is_some() {
                self.ends.push((name_end, self.bytes.len()));
                return Some(());
            }
        }
        self.bytes.truncate(start);
        None
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    fn line(&self, index: usize) -> (&[u8], &[u8]) {
        let start = index.checked_sub(1).map_or(0, |before| self.ends[before].1);
        let (name_end, value_end) = self.ends[index];
        (
            &self.bytes[start..name_end],
            &self.bytes[name_end..value_end],
        )
    }

    pub fn iter(
        &self,
    ) -> impl DoubleEndedIterator<Item = (&[u8], &[u8])> + ExactSizeIterator + Clone {
        (0..self.ends.len()).map(|index| self.line(index))
    }

    pub fn last(&self) -> Option<(&[u8], &[u8])> {
        self.ends.len().checked_sub(1).map(|index| self.line(index))
    }

    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.iter()
            .find(|&(n, _)| n == name)
            .map(|(_, value)| value)
    }

    /// HTTP/2 and HTTP/3 count 32 bytes a line beside name and value.
    pub fn list_size(&self) -> usize {
        self.bytes
            .len()
            .saturating_add(self.ends.len().saturating_mul(ENTRY_OVERHEAD))
    }

    pub fn retained_bytes(&self) -> usize {
        self.ends
            .capacity()
            .saturating_mul(std::mem::size_of::<(usize, usize)>())
            .saturating_add(self.bytes.capacity())
    }
}

impl fmt::Debug for Fields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.iter().map(|(name, value)| {
                (
                    String::from_utf8_lossy(name),
                    String::from_utf8_lossy(value),
                )
            }))
            .finish()
    }
}

impl<'a> FromIterator<(&'a [u8], &'a [u8])> for Fields {
    fn from_iter<I: IntoIterator<Item = (&'a [u8], &'a [u8])>>(lines: I) -> Self {
        let mut fields = Fields::default();
        for (name, value) in lines {
            fields.push(name, value);
        }
        fields
    }
}

#[cfg(test)]
#[path = "../tests/unit/fields.rs"]
mod tests;
