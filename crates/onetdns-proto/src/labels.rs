use std::cmp::Ordering;

pub const MAX_NAME_LEN: usize = 255;

/// Each label below the root takes at least two octets.
pub(crate) const MAX_LABELS: usize = (MAX_NAME_LEN - 1) / 2;

pub(crate) const POINTER: u16 = 0xC000;

/// Eight bytes at a time, where the standard library takes one.
pub(crate) fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    let (Some(a_end), Some(b_end)) = (a.last_chunk(), b.last_chunk()) else {
        return a.eq_ignore_ascii_case(b);
    };
    let same = |a: &[u8; 8], b: &[u8; 8]| a == b || folded(a) == folded(b);
    a.len() == b.len()
        && std::iter::zip(a.as_chunks().0, b.as_chunks().0).all(|(a, b)| same(a, b))
        && same(a_end, b_end)
}

fn folded(bytes: &[u8; 8]) -> u64 {
    const EACH: u64 = u64::MAX / 0xFF;
    let word = u64::from_ne_bytes(*bytes);
    let low = word & (0x7F * EACH);
    let from_a = low + EACH * u64::from(0x80 - b'A');
    let past_z = low + EACH * u64::from(0x7F - b'Z');
    let upper = (from_a ^ past_z) & !word & (0x80 * EACH);
    word | upper >> 2
}

pub fn split_name(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut end = 0;
    loop {
        let len = usize::from(*bytes.get(end)?);
        end += len + 1;
        if len > 63 || end > MAX_NAME_LEN {
            return None;
        }
        if len == 0 {
            return Some(bytes.split_at(end));
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Labels<'a> {
    pub wire: &'a [u8],
    pub front: usize,
    pub back: usize,
}

impl<'a> Labels<'a> {
    pub fn split_from(bytes: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let (wire, rest) = split_name(bytes)?;
        let (front, back) = (0, wire.len() - 1);
        Some((Self { wire, front, back }, rest))
    }

    pub fn from_uncompressed_wire(bytes: &'a [u8]) -> Option<Self> {
        let (name, rest) = Self::split_from(bytes)?;
        rest.is_empty().then_some(name)
    }

    pub fn write_text(self, out: &mut impl std::fmt::Write) -> std::fmt::Result {
        if self.is_empty() {
            return out.write_char('.');
        }
        for label in self {
            write_label(out, label, false)?;
            out.write_char('.')?;
        }
        Ok(())
    }

    /// Each label behind its length, without the root.
    pub fn as_wire(&self) -> &'a [u8] {
        self.wire.get(self.front..self.back).unwrap_or_default()
    }

    pub fn iter(&self) -> Self {
        *self
    }

    pub fn first(&self) -> Option<&'a [u8]> {
        let mut labels = *self;
        labels.next()
    }

    pub fn len(&self) -> usize {
        let mut count = 0;
        let mut cursor = self.front;
        while cursor < self.back {
            let Some(&len) = self.wire.get(cursor) else {
                break;
            };
            cursor += usize::from(len) + 1;
            count += 1;
        }
        count
    }

    pub fn is_empty(&self) -> bool {
        self.front >= self.back
    }
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.front >= self.back {
            return None;
        }
        let len = usize::from(*self.wire.get(self.front)?);
        let start = self.front + 1;
        let end = start.checked_add(len)?;
        if end > self.back {
            return None;
        }
        let label = self.wire.get(start..end)?;
        self.front = end;
        Some(label)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.back.saturating_sub(self.front) / 2))
    }
}

impl PartialEq for Labels<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for Labels<'_> {}

impl<'a> DoubleEndedIterator for Labels<'a> {
    fn next_back(&mut self) -> Option<Self::Item> {
        if self.front >= self.back {
            return None;
        }
        let mut last = self.front;
        let mut cursor = self.front;
        while cursor < self.back {
            last = cursor;
            cursor += usize::from(*self.wire.get(cursor)?) + 1;
        }
        let len = usize::from(*self.wire.get(last)?);
        self.back = last;
        self.wire.get(last + 1..last + 1 + len)
    }
}

/// RFC 4034, for two names in uncompressed wire form.
pub fn canonical_order(left: &[u8], right: &[u8]) -> Ordering {
    fn split_label(name: &[u8]) -> (&[u8], &[u8]) {
        name[1..].split_at(usize::from(name[0]))
    }
    fn labels(mut name: &[u8]) -> usize {
        let mut count = 0;
        while name[0] != 0 {
            (count, name) = (count + 1, split_label(name).1);
        }
        count
    }
    fn above(mut name: &[u8], labels: usize) -> &[u8] {
        for _ in 0..labels {
            name = split_label(name).1;
        }
        name
    }
    fn folded(label: &[u8]) -> impl Iterator<Item = u8> + '_ {
        label.iter().map(u8::to_ascii_lowercase)
    }
    let (left_count, right_count) = (labels(left), labels(right));
    let mut left = above(left, left_count.saturating_sub(right_count));
    let mut right = above(right, right_count.saturating_sub(left_count));
    let mut order = left_count.cmp(&right_count);
    // The label nearest the root that differs decides, and it is the last one met.
    while left != right {
        let ((a, above_left), (b, above_right)) = (split_label(left), split_label(right));
        order = folded(a).cmp(folded(b)).then(order);
        (left, right) = (above_left, above_right);
    }
    order
}

pub fn parent_canonical_key(key: &[u8]) -> Option<&[u8]> {
    let label_len = usize::from(*key.first()?);
    if label_len == 0 {
        return None;
    }
    key.get(label_len.checked_add(1)?..)
}

pub fn shared_suffix_len<'k>(mut left: &'k [u8], mut right: &'k [u8]) -> usize {
    while left != right {
        let longer = if left.len() >= right.len() {
            &mut left
        } else {
            &mut right
        };
        *longer = parent_canonical_key(longer).unwrap_or_default();
    }
    left.len()
}

pub fn write_lower_labels<'a>(
    out: &mut impl std::fmt::Write,
    labels: impl IntoIterator<Item = &'a [u8]>,
) -> std::fmt::Result {
    for (index, label) in labels.into_iter().enumerate() {
        if index != 0 {
            out.write_char('.')?;
        }
        write_label(out, label, true)?;
    }
    Ok(())
}

fn write_label(out: &mut impl std::fmt::Write, label: &[u8], lower: bool) -> std::fmt::Result {
    for &byte in label {
        match byte {
            b'.' | b'\\' | b'"' | b'(' | b')' | b';' | b'@' | b'$' => {
                out.write_char('\\')?;
                out.write_char(char::from(byte))?;
            }
            0x21..=0x7e if lower => out.write_char(char::from(byte.to_ascii_lowercase()))?,
            0x21..=0x7e => out.write_char(char::from(byte))?,
            other => {
                out.write_char('\\')?;
                for digit in [other / 100, other / 10 % 10, other % 10] {
                    out.write_char(char::from(b'0' + digit))?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/labels.rs"]
mod tests;
