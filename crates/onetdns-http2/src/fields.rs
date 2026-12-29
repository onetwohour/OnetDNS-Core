//! Field sections (RFC 9110) as HPACK and QPACK decode them.

use std::fmt;

use crate::huffman;
use crate::table::ENTRY_OVERHEAD;

/// Field lines in order. Names and values sit back to back in one buffer, so decoding into a
/// cleared list that kept its capacity allocates nothing, where a vector per name and value would
/// allocate twice per line.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Fields {
    bytes: Vec<u8>,
    /// Where each name and each value ends in `bytes`. A name starts where the value before it
    /// ends.
    ends: Vec<(usize, usize)>,
}

/// A string as HPACK and QPACK carry it.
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
    /// Empties the list and keeps its capacity.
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

    /// `push` for strings as they came. `None` when a Huffman string does not decode; the list is
    /// then as it was.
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

    /// The value of the first line named `name`.
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.iter()
            .find(|&(n, _)| n == name)
            .map(|(_, value)| value)
    }

    /// The size HTTP/2 and HTTP/3 limit: every name and value, and 32 bytes per line.
    pub fn list_size(&self) -> usize {
        self.bytes
            .len()
            .saturating_add(self.ends.len().saturating_mul(ENTRY_OVERHEAD))
    }

    /// The memory the list holds, spare capacity included.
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
mod tests {
    use super::*;

    #[test]
    fn lines_come_back_in_order_with_their_sizes() {
        let mut fields = Fields::default();
        fields.push(b":method", b"POST");
        fields.push(b"accept", b"");
        fields.push(b"", b"x");
        let expected: [(&[u8], &[u8]); 3] = [(b":method", b"POST"), (b"accept", b""), (b"", b"x")];
        assert_eq!(fields.iter().collect::<Vec<_>>(), expected);
        assert_eq!(fields.iter().next_back(), fields.last());
        assert_eq!(fields.get(b"accept"), Some(b"".as_slice()));
        assert_eq!(fields.get(b"content-type"), None);
        assert_eq!(fields.list_size(), 7 + 4 + 6 + 1 + 3 * 32);
        fields.clear();
        assert!(fields.is_empty() && fields.list_size() == 0);
    }

    #[test]
    fn a_huffman_string_that_does_not_decode_leaves_the_list_as_it_was() {
        let mut fields: Fields = [(b"a".as_slice(), b"b".as_slice())].into_iter().collect();
        let before = fields.clone();
        let mut www = Vec::new();
        huffman::encode(&mut www, b"www.example.com");
        assert!(fields
            .push_coded(Coded::Huffman(&www), Coded::Huffman(&[0x00]))
            .is_none());
        assert_eq!(fields, before, "실패한 줄이 목록에 남으면 안 됩니다");
        fields
            .push_coded(Coded::Plain(b"host"), Coded::Huffman(&www))
            .unwrap();
        assert_eq!(fields.get(b"host"), Some(b"www.example.com".as_slice()));
    }
}
