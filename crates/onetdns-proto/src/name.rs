use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt::Write as _;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::compression::POINTER;
use crate::wire::{Reader, Writer};
use crate::ProtoError;

pub const MAX_NAME_LEN: usize = 255;

/// Each label below the root takes at least two octets.
pub(crate) const MAX_LABELS: usize = (MAX_NAME_LEN - 1) / 2;

/// A pointer leads to a label or the root: one per label a name holds, and one more.
const MAX_JUMPS: usize = MAX_LABELS + 1;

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

/// A map key: names that differ only in case are one.
#[derive(Debug, Clone)]
pub struct Caseless(pub Name);

impl PartialEq for Caseless {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_case(&other.0)
    }
}

impl Eq for Caseless {}

impl Hash for Caseless {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut folded = [0; MAX_NAME_LEN];
        let folded = self.0.canonical_key_into(&mut folded);
        state.write(folded.expect("no name is longer"));
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Labels<'a> {
    wire: &'a [u8],
    front: usize,
    back: usize,
}

impl<'a> Labels<'a> {
    pub fn from_uncompressed_wire(bytes: &'a [u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > MAX_NAME_LEN {
            return None;
        }
        let mut pos = 0usize;
        loop {
            let len = *bytes.get(pos)? as usize;
            if len == 0 {
                return (pos + 1 == bytes.len()).then_some(Labels {
                    wire: bytes,
                    front: 0,
                    back: pos,
                });
            }
            if len & 0xC0 != 0 {
                return None;
            }
            pos = pos.checked_add(1)?.checked_add(len)?;
        }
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

impl<'a> From<&'a Name> for Labels<'a> {
    fn from(name: &'a Name) -> Self {
        name.labels()
    }
}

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

/// Equality and hashing are case-sensitive; `eq_ignore_case` compares as DNS does.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name {
    wire: Arc<[u8]>,
}

impl Default for Name {
    fn default() -> Self {
        Self::root()
    }
}

impl std::borrow::Borrow<[u8]> for Name {
    fn borrow(&self) -> &[u8] {
        &self.wire
    }
}

pub fn parent_canonical_key(key: &[u8]) -> Option<&[u8]> {
    let label_len = usize::from(*key.first()?);
    if label_len == 0 {
        return None;
    }
    key.get(label_len.checked_add(1)?..)
}

impl Name {
    /// One for each thread, or every core would write the same reference count.
    pub fn root() -> Self {
        thread_local! {
            static ROOT: Arc<[u8]> = Arc::from([0u8]);
        }
        let shared = ROOT.try_with(Arc::clone);
        Self {
            wire: shared.unwrap_or_else(|_| Arc::from([0u8])),
        }
    }

    pub fn is_root(&self) -> bool {
        self.wire.len() == 1
    }

    pub fn heap_bytes(&self) -> usize {
        crate::heap_block(2 * std::mem::size_of::<usize>() + self.wire.len())
    }

    pub(crate) fn shares(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.wire, &other.wire)
    }

    pub fn labels(&self) -> Labels<'_> {
        Labels {
            wire: &self.wire,
            front: 0,
            back: self.wire.len().saturating_sub(1),
        }
    }

    pub fn num_labels(&self) -> usize {
        self.labels().len()
    }

    pub fn from_str(s: &str) -> Result<Self, ProtoError> {
        let bytes = s.as_bytes();
        let mut labels: Vec<Vec<u8>> = Vec::new();
        let mut current: Vec<u8> = Vec::new();
        let mut index = 0usize;
        let mut ended_with_separator = false;

        while index < bytes.len() {
            match bytes[index] {
                b'\\' => {
                    let digits = bytes
                        .get(index + 1..index + 4)
                        .filter(|triple| triple.iter().all(|byte| byte.is_ascii_digit()));
                    if let Some(triple) = digits {
                        let value = triple
                            .iter()
                            .fold(0u16, |acc, byte| acc * 10 + u16::from(byte - b'0'));
                        if value > 255 {
                            return Err(ProtoError::Name("Decimal escape exceeds 255".into()));
                        }
                        current.push(value as u8);
                        index += 4;
                    } else if let Some(byte) = bytes.get(index + 1) {
                        current.push(*byte);
                        index += 2;
                    } else {
                        return Err(ProtoError::Name("Unterminated escape".into()));
                    }
                    ended_with_separator = false;
                }
                b'.' => {
                    labels.push(std::mem::take(&mut current));
                    index += 1;
                    ended_with_separator = true;
                }
                byte => {
                    current.push(byte);
                    index += 1;
                    ended_with_separator = false;
                }
            }
        }
        if !ended_with_separator {
            labels.push(current);
        }

        if labels.is_empty() || (labels.len() == 1 && labels[0].is_empty()) {
            return Ok(Self::root());
        }
        if labels.iter().any(Vec::is_empty) {
            return Err(ProtoError::Name("Root label appears more than once".into()));
        }
        Self::from_labels(labels)
    }

    pub fn from_labels(labels: Vec<Vec<u8>>) -> Result<Self, ProtoError> {
        let mut total = 1usize;
        for label in &labels {
            if label.is_empty() || label.len() > 63 {
                return Err(ProtoError::Name("Invalid label length".into()));
            }
            total = total
                .checked_add(label.len() + 1)
                .ok_or_else(|| ProtoError::Name("Name too long".into()))?;
        }
        if total > MAX_NAME_LEN {
            return Err(ProtoError::Name("Name too long".into()));
        }
        let mut wire = Vec::with_capacity(total);
        for label in labels {
            wire.push(label.len() as u8);
            wire.extend_from_slice(&label);
        }
        wire.push(0);
        Ok(Self { wire: wire.into() })
    }

    pub fn canonical_key(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire.len());
        self.push_canonical_key(&mut out);
        out
    }

    pub fn push_canonical_key(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(&self.wire);
        out[start..].make_ascii_lowercase();
    }

    pub fn canonical_key_into<'a>(&self, out: &'a mut [u8]) -> Option<&'a [u8]> {
        self.write_canonical_from(0, out)
    }

    pub fn canonical_suffix_key_into<'a>(
        &self,
        label_count: usize,
        out: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        let total = self.num_labels();
        let skip = total.saturating_sub(label_count.min(total));
        let mut start = 0;
        for _ in 0..skip {
            start += usize::from(*self.wire.get(start)?) + 1;
        }
        self.write_canonical_from(start, out)
    }

    /// A length octet is at most 63, below every letter.
    fn write_canonical_from<'a>(&self, start: usize, out: &'a mut [u8]) -> Option<&'a [u8]> {
        let suffix = self.wire.get(start..)?;
        let out = out.get_mut(..suffix.len())?;
        out.copy_from_slice(suffix);
        out.make_ascii_lowercase();
        Some(out)
    }

    pub fn to_ascii_lower(&self) -> String {
        let mut out = String::with_capacity(self.wire.len());
        let _ = write_lower_labels(&mut out, self.labels());
        out
    }

    pub fn to_ascii_lower_name(&self) -> Cow<'_, Name> {
        if !self.wire.iter().any(|byte| byte.is_ascii_uppercase()) {
            return Cow::Borrowed(self);
        }
        Cow::Owned(self.with_case(|_| false))
    }

    pub fn with_case(&self, upper: impl Fn(usize) -> bool) -> Self {
        let octets = self.wire.iter().enumerate();
        let cased = octets.map(|(at, octet)| match upper(at) {
            true => octet.to_ascii_uppercase(),
            false => octet.to_ascii_lowercase(),
        });
        Self {
            wire: cased.collect(),
        }
    }

    pub fn suffix(&self, n: usize) -> Name {
        let mut skip = self.num_labels().saturating_sub(n);
        if skip == 0 {
            return self.clone();
        }
        let mut start = 0;
        while skip != 0 {
            start += usize::from(self.wire[start]) + 1;
            skip -= 1;
        }
        Name {
            wire: Arc::from(&self.wire[start..]),
        }
    }

    pub fn replace_suffix(&self, n: usize, with: &Name) -> Option<Name> {
        let mut kept = self.num_labels().saturating_sub(n);
        let mut end = 0;
        while kept != 0 {
            end += usize::from(self.wire[end]) + 1;
            kept -= 1;
        }
        let len = end + with.wire.len();
        if len > MAX_NAME_LEN {
            return None;
        }
        let mut wire = [0u8; MAX_NAME_LEN];
        wire[..end].copy_from_slice(&self.wire[..end]);
        wire[end..len].copy_from_slice(&with.wire);
        Some(Name {
            wire: Arc::from(&wire[..len]),
        })
    }

    pub fn eq_ignore_case(&self, other: &Name) -> bool {
        eq_ignore_case(&self.wire, &other.wire)
    }

    pub fn ends_with_ignore_case(&self, suffix: &Name) -> bool {
        let Some(cut) = self.wire.len().checked_sub(suffix.wire.len()) else {
            return false;
        };
        let mut label = 0;
        while label < cut {
            label += usize::from(self.wire[label]) + 1;
        }
        label == cut && eq_ignore_case(&self.wire[cut..], &suffix.wire)
    }

    /// RFC 4034 canonical order.
    pub fn canonical_cmp(&self, other: &Name) -> Ordering {
        fn starts(wire: &[u8]) -> ([u8; MAX_LABELS], usize) {
            let (mut starts, mut count, mut at) = ([0; MAX_LABELS], 0, 0);
            while wire[at] != 0 {
                starts[count] = at as u8;
                count += 1;
                at += usize::from(wire[at]) + 1;
            }
            (starts, count)
        }
        fn label(wire: &[u8], start: u8) -> &[u8] {
            let start = usize::from(start);
            &wire[start + 1..][..usize::from(wire[start])]
        }
        fn folded(label: &[u8]) -> impl Iterator<Item = u8> + '_ {
            label.iter().map(u8::to_ascii_lowercase)
        }
        let ((own, own_count), (theirs, their_count)) = (starts(&self.wire), starts(&other.wire));
        let own = own[..own_count].iter().rev();
        own.zip(theirs[..their_count].iter().rev())
            .map(|(&a, &b)| (label(&self.wire, a), label(&other.wire, b)))
            .find(|(a, b)| !eq_ignore_case(a, b))
            .map_or(own_count.cmp(&their_count), |(a, b)| {
                folded(a).cmp(folded(b))
            })
    }

    pub fn from_uncompressed_wire(bytes: &[u8]) -> Option<Self> {
        Labels::from_uncompressed_wire(bytes)?;
        Some(if bytes.len() == 1 {
            Self::root()
        } else {
            Self {
                wire: Arc::from(bytes),
            }
        })
    }

    pub fn as_uncompressed_wire(&self) -> &[u8] {
        &self.wire
    }

    /// Also says where a pointer to the name leads. One to `above` shares its allocation.
    pub(crate) fn parse_below(
        r: &mut Reader,
        above: Option<(&Self, usize)>,
    ) -> Result<(Self, usize), ProtoError> {
        let start = r.pos;
        let pointer = r.buf[start..r.limit]
            .first_chunk()
            .map(|two| u16::from_be_bytes(*two));
        let pointed = pointer.filter(|pointer| *pointer >= POINTER);
        let at = pointed.map_or(start, |pointer| usize::from(pointer & !POINTER));
        if let Some((name, _)) = above.filter(|(_, held)| *held == at) {
            r.pos = start + 2;
            return Ok((name.clone(), at));
        }
        Ok((Self::parse(r)?, at))
    }

    pub fn parse(r: &mut Reader) -> Result<Self, ProtoError> {
        let mut space = [0; MAX_NAME_LEN];
        let wire = Self::read(r, &mut space)?;
        if wire.len() == 1 {
            return Ok(Self::root());
        }
        Ok(Self { wire: wire.into() })
    }

    /// Without compression: in the message itself, or in `space` for a name that points.
    pub fn read<'a, 'm: 'a>(
        r: &mut Reader<'m>,
        space: &'a mut [u8; MAX_NAME_LEN],
    ) -> Result<&'a [u8], ProtoError> {
        let buf = r.buf;
        let mut pos = r.pos;
        let mut run = r.pos;
        let mut before_len = 0usize;
        let mut end = None;
        let mut jumps = 0usize;
        let mut total = 1usize;

        loop {
            let limit = if end.is_none() { r.limit } else { buf.len() };
            if pos >= limit {
                return Err(ProtoError::Eof);
            }
            let len = *buf.get(pos).ok_or(ProtoError::Eof)? as usize;
            match len & 0xC0 {
                0x00 if len == 0 => break,
                0x00 => {
                    pos += len + 1;
                    if pos > limit {
                        return Err(ProtoError::Eof);
                    }
                    total += len + 1;
                    if total > MAX_NAME_LEN {
                        return Err(ProtoError::Name("Name too long".into()));
                    }
                }
                0xC0 => {
                    if pos + 2 > limit {
                        return Err(ProtoError::Eof);
                    }
                    let low = *buf.get(pos + 1).ok_or(ProtoError::Eof)? as usize;
                    jumps += 1;
                    if jumps > MAX_JUMPS {
                        return Err(ProtoError::Name("Compression pointer loop".into()));
                    }
                    let to = ((len & 0x3F) << 8) | low;
                    if to >= pos {
                        return Err(ProtoError::Name("Invalid compression pointer".into()));
                    }
                    let labels = &buf[run..pos];
                    space[before_len..before_len + labels.len()].copy_from_slice(labels);
                    before_len += labels.len();
                    end.get_or_insert(pos + 2);
                    (pos, run) = (to, to);
                }
                _ => return Err(ProtoError::Name("Reserved label length bits".into())),
            }
        }
        r.pos = end.unwrap_or(pos + 1);
        let last = &buf[run..=pos];
        if before_len == 0 {
            return Ok(last);
        }
        let whole = before_len + last.len();
        space[before_len..whole].copy_from_slice(last);
        Ok(&space[..whole])
    }

    pub(crate) fn parse_uncompressed(r: &mut Reader) -> Result<Self, ProtoError> {
        let mut wire = [0u8; MAX_NAME_LEN];
        let mut wire_len = 0usize;
        let mut total = 1usize;
        loop {
            let len = r.u8()? as usize;
            if len == 0 {
                if wire_len == 0 {
                    return Ok(Self::root());
                }
                wire[wire_len] = 0;
                return Ok(Self {
                    wire: Arc::from(&wire[..=wire_len]),
                });
            }
            if len & 0xc0 != 0 || len > 63 {
                return Err(ProtoError::Name(
                    "Invalid label in a DNS name that cannot be compressed".into(),
                ));
            }
            total = total
                .checked_add(len + 1)
                .ok_or_else(|| ProtoError::Name("Name too long".into()))?;
            if total > MAX_NAME_LEN {
                return Err(ProtoError::Name("Name too long".into()));
            }
            wire[wire_len] = len as u8;
            wire_len += 1;
            let wire_end = wire_len + len;
            wire[wire_len..wire_end].copy_from_slice(r.bytes(len)?);
            wire_len = wire_end;
        }
    }

    pub fn encode(&self, w: &mut Writer) {
        if self.is_root() {
            return w.push_u8(0);
        }
        if let Some(pointer) = w.names.again(&self.wire, &w.buf) {
            return w.push_u16(pointer);
        }
        let offset = w.buf.len();
        if w.names.is_empty() {
            w.push_bytes(&self.wire);
            if !w.is_failed() {
                w.names.add_first(offset);
            }
            return;
        }
        w.names.hash_first(&w.buf);
        let suffixes = w.names.suffixes(&self.wire);
        let held = w.names.find(&suffixes, &self.wire, &w.buf);
        match held {
            Some((at, pointer)) => {
                w.push_bytes(&self.wire[..suffixes.start(at)]);
                w.push_u16(pointer);
            }
            None => w.push_bytes(&self.wire),
        }
        if !w.is_failed() {
            w.names.add(&suffixes, held, offset);
        }
    }

    pub(crate) fn encode_uncompressed(&self, w: &mut Writer) {
        w.push_bytes(&self.wire);
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        let mut text = Text {
            bytes: [0; SHOWN_MAX],
            len: 0,
        };
        for label in self.labels() {
            write_label(&mut text, label, false)?;
            text.write_str(".")?;
        }
        f.write_str(std::str::from_utf8(&text.bytes[..text.len]).map_err(|_| std::fmt::Error)?)
    }
}

/// Each octet becomes at most four characters, an escape or a label's dot.
const SHOWN_MAX: usize = 4 * (MAX_NAME_LEN - 1);

struct Text {
    bytes: [u8; SHOWN_MAX],
    len: usize,
}

impl std::fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len + s.len();
        let room = self.bytes.get_mut(self.len..end).ok_or(std::fmt::Error)?;
        room.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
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
#[path = "../tests/unit/name.rs"]
mod tests;
