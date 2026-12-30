//! DNS names: label storage, parsing, and compressed encoding. A name is stored as its wire-format
//! label octets, not as a String: labels need not be UTF-8, and a round trip through a string would
//! corrupt octets like 0xFF and make different names look equal. Case is ignored only when
//! comparing.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{hash_map::RandomState, HashMap};
use std::fmt::Write as _;
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};
use std::sync::Arc;

use crate::wire::{Reader, Writer};
use crate::ProtoError;

/// Including length octets and the root label (RFC 1035).
pub const MAX_NAME_LEN: usize = 255;

/// Each label below the root takes at least two octets.
const MAX_LABELS: usize = (MAX_NAME_LEN - 1) / 2;

/// Compression pointers one name may follow. A compressor points where a name it wrote starts, so
/// each pointer leads to a label or to the root: one per label a name holds, and one more.
const MAX_JUMPS: usize = MAX_LABELS + 1;

/// Entries NameMap::clear keeps for reuse. Compression state is discarded per message; keeping the
/// capacity left by one pathological message would tie up that memory for the worker's lifetime, so
/// everything is dropped past this.
const MAX_RETAINED_NAME_ENTRIES: usize = 64;

/// Walks labels from either end without copying. `front` and `back` are byte offsets into the wire.
/// Labels are length-prefixed, so stepping back one label means scanning from the front again,
/// which is why next_back is linear.
///
/// `back` excludes the root label's 0 octet.
#[derive(Debug, Clone, Copy)]
pub struct Labels<'a> {
    wire: &'a [u8],
    front: usize,
    back: usize,
}

impl<'a> Labels<'a> {
    /// The labels of an uncompressed wire name, accepted as [`Name::from_uncompressed_wire`]
    /// accepts it, without copying it into a name.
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

    /// Counts in O(labels): the storage is a chain of length prefixes.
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

/// Uncompressed wire form in shared ownership. `Arc<[u8]>` makes a clone a reference count
/// increment; names are cloned constantly in response assembly and cache keys, so this removes
/// hot-path allocations.
///
/// The derived PartialEq is case-sensitive; use eq_ignore_case for DNS comparison. Hash and Ord see
/// the same bytes, so as hash map keys, names differing in case are different entries.
///
/// `wire` always ends in a 0 octet and is at most MAX_NAME_LEN long.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name {
    wire: Arc<[u8]>,
}

impl Default for Name {
    fn default() -> Self {
        Self::root()
    }
}

/// Lets a map keyed by names be searched with a wire form, without building a name.
impl std::borrow::Borrow<[u8]> for Name {
    fn borrow(&self) -> &[u8] {
        &self.wire
    }
}

/// Drops the first label of a [`Name::canonical_key_into`] key; None at the root.
pub fn parent_canonical_key(key: &[u8]) -> Option<&[u8]> {
    let label_len = usize::from(*key.first()?);
    if label_len == 0 {
        return None;
    }
    key.get(label_len.checked_add(1)?..)
}

impl Name {
    /// Allocates instead of sharing one global root: every EDNS message has a root owner, and a
    /// shared one would have every core write its reference count.
    pub fn root() -> Self {
        Self {
            wire: Arc::from([0u8]),
        }
    }

    pub fn is_root(&self) -> bool {
        self.wire.len() == 1
    }

    /// Its allocation's size, counted whole even when other names share it.
    pub fn heap_bytes(&self) -> usize {
        crate::heap_block(2 * std::mem::size_of::<usize>() + self.wire.len())
    }

    /// Excludes the trailing root label.
    pub fn labels(&self) -> Labels<'_> {
        Labels {
            wire: &self.wire,
            front: 0,
            back: self.wire.len().saturating_sub(1),
        }
    }

    /// 0 for the root.
    pub fn num_labels(&self) -> usize {
        self.labels().len()
    }

    /// Parses presentation format, decoding RFC 1035 escapes: a backslash and three decimal digits
    /// is one octet of that value, and a backslash before any other character removes its special
    /// meaning. An escaped dot is a byte inside the label, not a separator.
    ///
    /// Without decoding them, names in zone files written by other servers change silently: a label
    /// containing a dot becomes two labels, and a decimal escape stays four characters.
    ///
    /// One trailing unescaped dot marks the root. Empty labels, labels over 63 octets, and names
    /// over 255 octets are refused.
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

    /// Labels need not be UTF-8; each must be 1 to 63 octets, and the total is checked for overflow
    /// too.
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

    /// Lowercased wire form, for cache and map keys. Length prefixes stay: joining with dots would
    /// make a.b+c and a+b.c the same key. Allocates; hot paths use canonical_key_into.
    pub fn canonical_key(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire.len());
        self.push_canonical_key(&mut out);
        out
    }

    /// Appends the canonical key to `out`: the form RFC 4034 signs a name in, never compressed.
    pub fn push_canonical_key(&self, out: &mut Vec<u8>) {
        for label in self.labels() {
            out.push(label.len() as u8);
            out.extend(label.iter().map(u8::to_ascii_lowercase));
        }
        out.push(0);
    }

    /// Writes the canonical key into `out` without allocating; usually a [u8; 255] stack array.
    /// `None` when `out` is too small.
    pub fn canonical_key_into<'a>(&self, out: &'a mut [u8]) -> Option<&'a [u8]> {
        self.write_canonical_from(0, out)
    }

    /// Canonical key of the rightmost `label_count` labels, without building the suffix name. QNAME
    /// minimization and zone selection use it to walk several suffixes of one name. A count above
    /// the actual one gives the whole name.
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

    /// `start` must be a label boundary; anywhere else yields a broken name.
    fn write_canonical_from<'a>(&self, start: usize, out: &'a mut [u8]) -> Option<&'a [u8]> {
        let needed = self.wire.len().checked_sub(start)?;
        if needed > out.len() {
            return None;
        }
        let mut offset = 0;
        let labels = Labels {
            wire: &self.wire,
            front: start,
            back: self.wire.len().checked_sub(1)?,
        };
        for label in labels {
            out[offset] = label.len() as u8;
            offset += 1;
            for &byte in label {
                out[offset] = byte.to_ascii_lowercase();
                offset += 1;
            }
        }
        out[offset] = 0;
        Some(&out[..needed])
    }

    /// Lowercase presentation form without the trailing dot; the root is empty. `from_str` reads it
    /// back as the same name, so names that differ beyond case never share a text.
    pub fn to_ascii_lower(&self) -> String {
        let mut out = String::with_capacity(self.wire.len());
        let _ = write_lower_labels(&mut out, self.labels());
        out
    }

    /// The derived PartialEq and Hash are case-sensitive, so names collected as hash map keys must
    /// go through this, or one name splits into several. An already lowercase name is borrowed
    /// without touching even the reference count; aggregation then only bumps a counter.
    pub fn to_ascii_lower_name(&self) -> Cow<'_, Name> {
        if !self.wire.iter().any(|byte| byte.is_ascii_uppercase()) {
            return Cow::Borrowed(self);
        }
        Cow::Owned(self.with_case(|_| false))
    }

    /// The same name with a capital wherever `upper` says so of a letter's place in the wire form.
    pub fn with_case(&self, upper: impl Fn(usize) -> bool) -> Self {
        let octets = self.wire.iter().enumerate();
        // A length octet is at most 63, below every letter.
        let cased = octets.map(|(at, octet)| match upper(at) {
            true => octet.to_ascii_uppercase(),
            false => octet.to_ascii_lowercase(),
        });
        Self {
            wire: cased.collect(),
        }
    }

    /// Ancestor made of the rightmost `n` labels; the name itself when it has no more than that.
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

    /// The name with its rightmost `n` labels replaced by `with`, the substitution a DNAME makes
    /// (RFC 6672); an `n` of 0 appends `with`. None when the result would pass 255 octets.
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

    /// DNS name comparison: label octets compared ASCII case-insensitively.
    pub fn eq_ignore_case(&self, other: &Name) -> bool {
        self.wire.eq_ignore_ascii_case(&other.wire)
    }

    /// Whether `suffix` is this name or an ancestor of it. Matches only at label boundaries: x.test
    /// is under test, attest is not. Bailiwick and zone membership checks rely on this.
    pub fn ends_with_ignore_case(&self, suffix: &Name) -> bool {
        let own_labels = self.num_labels();
        let suffix_labels = suffix.num_labels();
        if own_labels < suffix_labels {
            return false;
        }
        let mut start = 0;
        for _ in 0..own_labels - suffix_labels {
            start += usize::from(self.wire[start]) + 1;
        }
        self.wire[start..].eq_ignore_ascii_case(&suffix.wire)
    }

    /// RFC 4034 canonical order: labels compared from the TLD end, by octet with case folded, so
    /// siblings sit next to each other and an NSEC interval holds. A shorter name sorts first.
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
            .find(|(a, b)| a != b && !a.eq_ignore_ascii_case(b))
            .map_or(own_count.cmp(&their_count), |(a, b)| {
                folded(a).cmp(folded(b))
            })
    }

    /// Accepts uncompressed wire bytes whose label chain ends in a 0 octet exactly at the slice
    /// end. Trailing bytes and compression pointers are refused: a name read from storage has no
    /// message to resolve pointers against.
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

    /// Follows compression pointers while reading a name. Pointers may only point backward (ptr >=
    /// pos is refused), the first defense against loops; MAX_JUMPS bounds the chain as the second.
    /// The expanded result is checked against 255 octets at every label, so a short message cannot
    /// inflate into a huge name.
    ///
    /// The cursor ends after the first pointer, not where the pointers led, so the fields that
    /// follow are read in place.
    ///
    /// Loops, reserved bits, overlong names, and out-of-range pointers are all errors.
    pub fn parse(r: &mut Reader) -> Result<Self, ProtoError> {
        let buf = r.buf;
        let mut wire = [0u8; MAX_NAME_LEN];
        let mut wire_len = 0usize;
        let mut pos = r.pos;
        let mut jumped = false;
        let mut jumps = 0usize;
        let mut end = r.pos;
        let mut total = 1usize;

        loop {
            if !jumped && pos >= r.limit {
                return Err(ProtoError::Eof);
            }
            let len = *buf.get(pos).ok_or(ProtoError::Eof)? as usize;
            match len & 0xC0 {
                0x00 => {
                    if len == 0 {
                        if !jumped {
                            end = pos + 1;
                        }
                        break;
                    }
                    let start = pos.checked_add(1).ok_or(ProtoError::Eof)?;
                    let label_end = start.checked_add(len).ok_or(ProtoError::Eof)?;
                    if !jumped && label_end > r.limit {
                        return Err(ProtoError::Eof);
                    }
                    let lab = buf.get(start..label_end).ok_or(ProtoError::Eof)?;
                    total = total
                        .checked_add(len + 1)
                        .ok_or_else(|| ProtoError::Name("Name too long".into()))?;
                    if total > MAX_NAME_LEN {
                        return Err(ProtoError::Name("Name too long".into()));
                    }
                    wire[wire_len] = len as u8;
                    wire_len += 1;
                    let wire_end = wire_len + len;
                    wire[wire_len..wire_end].copy_from_slice(lab);
                    wire_len = wire_end;
                    pos = label_end;
                }
                0xC0 => {
                    if !jumped && pos.checked_add(2).ok_or(ProtoError::Eof)? > r.limit {
                        return Err(ProtoError::Eof);
                    }
                    let b2 = *buf.get(pos + 1).ok_or(ProtoError::Eof)? as usize;
                    if !jumped {
                        end = pos + 2;
                    }
                    jumped = true;
                    jumps += 1;
                    if jumps > MAX_JUMPS {
                        return Err(ProtoError::Name("Compression pointer loop".into()));
                    }
                    let ptr = ((len & 0x3F) << 8) | b2;
                    if ptr >= pos {
                        return Err(ProtoError::Name("Invalid compression pointer".into()));
                    }
                    pos = ptr;
                }
                _ => return Err(ProtoError::Name("Reserved label length bits".into())),
            }
        }
        r.pos = end;
        if wire_len == 0 {
            return Ok(Self::root());
        }
        wire[wire_len] = 0;
        Ok(Self {
            wire: Arc::from(&wire[..=wire_len]),
        })
    }

    /// DNSSEC canonical form and some RDATA forbid pointers; a set 0xC0 bit is refused without
    /// following it.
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

    /// Replaces a known suffix with a compression pointer, looking up the canonical key of the
    /// remaining suffix at every label boundary so suffixes differing only in case still compress.
    /// Pointer offsets have 14 bits, so positions from 0x4000 on are not recorded; an offset that
    /// cannot be expressed would later produce a wrong pointer.
    pub fn encode(&self, w: &mut Writer) {
        let mut key_buf = [0u8; MAX_NAME_LEN];
        let Some(key) = self.canonical_key_into(&mut key_buf) else {
            w.fail("Canonical DNS name key exceeds 255 bytes");
            return;
        };
        let mut key_offset = 0;
        for label in self.labels() {
            let key = &key[key_offset..];
            if let Some(off) = w.names.get(key) {
                w.push_u16(0xC000 | off);
                return;
            }
            if !w.is_failed() && w.buf.len() < 0x4000 {
                w.names.insert(key, w.buf.len() as u16);
            }
            w.push_u8(label.len() as u8);
            w.push_bytes(label);
            key_offset += label.len() + 1;
        }
        w.push_u8(0);
    }

    /// For the canonical form under signatures, and for RDATA where compression could break on
    /// reserialization.
    pub(crate) fn encode_uncompressed(&self, w: &mut Writer) {
        w.push_bytes(&self.wire);
    }
}

/// Presentation form with the trailing dot, case kept.
impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        // Written once, so a `String` formatted into grows once.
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

/// The longest presentation form: a name's label and length octets number at most
/// `MAX_NAME_LEN - 1`, and each becomes at most four characters, an escape or a label's dot.
const SHOWN_MAX: usize = 4 * (MAX_NAME_LEN - 1);

/// A name's presentation form on the stack.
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

/// Writes labels as [`Name::to_ascii_lower`] does, nothing for the root.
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

/// Escapes as RFC 1035 has it: a backslash before bytes with special meaning in master files, a
/// decimal escape for bytes outside printable ASCII. Unescaped, a label holding a dot reads back as
/// two labels, and a newline starts a new record line.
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

/// Compression offset table of the message being encoded. Entries pile up in the `entries` arena
/// and `heads` maps a hash to the head of its chain. `active` is the logical length, so clear
/// reuses the entry allocations; a new table per message would add an allocation to every response.
///
/// Offsets are always below 0x4000, expressible in 14 bits; callers guarantee this.
#[derive(Default)]
pub(crate) struct NameMap {
    heads: HashMap<u64, usize, BuildHasherDefault<IdentityHasher>>,
    entries: Vec<NameMapEntry>,
    active: usize,
    hash_builder: RandomState,
}

/// `next` is the next arena index in the hash collision chain.
struct NameMapEntry {
    key: Vec<u8>,
    offset: u16,
    next: Option<usize>,
}

/// Passes an already hashed value through. hash_builder, randomly seeded, hashes each key once and
/// the map uses that u64 without rehashing; the random seed keeps resistance to collision attacks.
#[derive(Default)]
struct IdentityHasher(u64);

impl Hasher for IdentityHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut value = 0u64;
        for (shift, byte) in bytes.iter().take(8).enumerate() {
            value |= u64::from(*byte) << (shift * 8);
        }
        self.0 = value;
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = value;
    }
}

impl NameMap {
    fn hash(&self, key: &[u8]) -> u64 {
        let mut hasher = self.hash_builder.build_hasher();
        hasher.write(key);
        hasher.finish()
    }

    /// Compares the whole key even when hashes match: one collision turning into a wrong pointer
    /// would put the wrong name in the response.
    pub(crate) fn get(&self, key: &[u8]) -> Option<u16> {
        let mut current = self.heads.get(&self.hash(key)).copied();
        while let Some(index) = current {
            let entry = self.entries.get(index)?;
            if entry.key == key {
                return Some(entry.offset);
            }
            current = entry.next;
        }
        None
    }

    /// Reuses the Vec of a used arena slot instead of allocating.
    pub(crate) fn insert(&mut self, key: &[u8], offset: u16) {
        let hash = self.hash(key);
        let next = self.heads.insert(hash, self.active);
        if let Some(entry) = self.entries.get_mut(self.active) {
            entry.key.clear();
            entry.key.extend_from_slice(key);
            entry.offset = offset;
            entry.next = next;
        } else {
            self.entries.push(NameMapEntry {
                key: key.to_vec(),
                offset,
                next,
            });
        }
        self.active += 1;
    }

    /// Usually only the index is cleared so the arena is reused; a pathologically grown table is
    /// dropped entirely, so the worker does not hold that memory forever.
    pub(crate) fn clear(&mut self) {
        if self.entries.len() > MAX_RETAINED_NAME_ENTRIES {
            self.entries = Vec::new();
            self.heads = HashMap::default();
        } else {
            self.heads.clear();
        }
        self.active = 0;
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.active == 0
    }
}

#[cfg(test)]
#[path = "../tests/unit/name.rs"]
mod tests;
