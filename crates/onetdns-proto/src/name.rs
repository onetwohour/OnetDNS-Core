use std::borrow::Cow;
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::labels::{
    canonical_order, eq_ignore_case, write_lower_labels, Labels, MAX_LABELS, MAX_NAME_LEN, POINTER,
};
use crate::master_file::unescape;
use crate::wire::{Reader, Writer};
use crate::ProtoError;

/// A pointer leads to a label or the root: one per label a name holds, and one more.
const MAX_JUMPS: usize = MAX_LABELS + 1;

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

impl<'a> From<&'a Name> for Labels<'a> {
    fn from(name: &'a Name) -> Self {
        name.labels()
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
        crate::arc_block(self.wire.len())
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

    pub fn from_str(text: &str) -> Result<Self, ProtoError> {
        Self::under(text, &[0])
    }

    pub fn under(text: &str, origin: &[u8]) -> Result<Self, ProtoError> {
        let mut wire = [0; MAX_NAME_LEN];
        let len = read_text(text, origin, &mut wire)?;
        Ok(Self {
            wire: Arc::from(&wire[..len]),
        })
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
        Arc::ptr_eq(&self.wire, &other.wire) || eq_ignore_case(&self.wire, &other.wire)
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

    pub fn canonical_cmp(&self, other: &Name) -> Ordering {
        canonical_order(&self.wire, &other.wire)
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
        w.push_name(&self.wire);
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut text = Text {
            bytes: [0; SHOWN_MAX],
            len: 0,
        };
        self.labels().write_text(&mut text)?;
        f.write_str(std::str::from_utf8(&text.bytes[..text.len]).map_err(|_| std::fmt::Error)?)
    }
}

pub fn read_text(
    text: &str,
    origin: &[u8],
    wire: &mut [u8; MAX_NAME_LEN],
) -> Result<usize, ProtoError> {
    let refused = |why: &str| ProtoError::Name(why.into());
    let label_len = |len| match len {
        0 => Err(refused("Root label appears more than once")),
        1..=63 => Ok(len as u8),
        _ => Err(refused("Invalid label length")),
    };
    let mut rest = if text == "." { &[] } else { text.as_bytes() };
    let (mut label, mut at) = (0, 1);
    while let Some((&byte, after)) = rest.split_first() {
        let octet;
        (octet, rest) = match byte {
            b'\\' => unescape(after).ok_or_else(|| refused("Invalid escape"))?,
            b'"' => return Err(refused("A name takes no quotes")),
            b'.' => {
                wire[label] = label_len(at - label - 1)?;
                label = at;
                (0, after)
            }
            _ => (byte, after),
        };
        *wire.get_mut(at).ok_or_else(|| refused("Name too long"))? = octet;
        at += 1;
    }
    if text.is_empty() {
        at = 0;
    } else if at == label + 1 {
        wire[label] = 0;
        return Ok(at);
    } else {
        wire[label] = label_len(at - label - 1)?;
    }
    let end = at + origin.len();
    let tail = wire.get_mut(at..end);
    tail.ok_or_else(|| refused("Name too long"))?
        .copy_from_slice(origin);
    Ok(end)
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

#[cfg(test)]
#[path = "../tests/unit/name.rs"]
mod tests;
