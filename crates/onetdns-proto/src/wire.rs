use crate::compression::Compression;
use crate::ProtoError;

pub const MAX_DNS_WIRE_LEN: usize = u16::MAX as usize;
pub const HEADER_LEN: usize = 12;

pub struct Reader<'a> {
    pub buf: &'a [u8],
    pub pos: usize,
    pub(crate) limit: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            limit: buf.len(),
        }
    }

    pub fn u8(&mut self) -> Result<u8, ProtoError> {
        if self.pos >= self.limit {
            return Err(ProtoError::Eof);
        }
        let b = *self.buf.get(self.pos).ok_or(ProtoError::Eof)?;
        self.pos += 1;
        Ok(b)
    }

    pub fn u16(&mut self) -> Result<u16, ProtoError> {
        let hi = self.u8()? as u16;
        let lo = self.u8()? as u16;
        Ok((hi << 8) | lo)
    }

    pub fn u32(&mut self) -> Result<u32, ProtoError> {
        let a = self.u16()? as u32;
        let b = self.u16()? as u32;
        Ok((a << 16) | b)
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        let end = self.pos.checked_add(n).ok_or(ProtoError::Eof)?;
        if end > self.limit {
            return Err(ProtoError::Eof);
        }
        let s = self.buf.get(self.pos..end).ok_or(ProtoError::Eof)?;
        self.pos = end;
        Ok(s)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], ProtoError> {
        let found = self.bytes(N)?;
        Ok(*found.first_chunk().ok_or(ProtoError::Eof)?)
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        self.bytes(self.remaining()).unwrap_or_default()
    }

    pub fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.pos)
    }

    pub(crate) fn skip(&mut self, next: &[u8]) -> bool {
        let found = self.buf[self.pos..self.limit].starts_with(next);
        self.pos += if found { next.len() } else { 0 };
        found
    }
}

/// Stays failed after its first error; callers must check `error()` or `finish()`.
pub struct Writer {
    pub buf: Vec<u8>,
    pub(crate) names: Compression,
    error: Option<ProtoError>,
    limit: usize,
}

impl Default for Writer {
    fn default() -> Self {
        Self {
            buf: Vec::new(),
            names: Compression::default(),
            error: None,
            limit: MAX_DNS_WIRE_LEN,
        }
    }
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limit(limit: usize) -> Self {
        Self {
            limit: limit.min(MAX_DNS_WIRE_LEN),
            ..Self::default()
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn limit_to(&mut self, limit: usize) {
        self.limit = limit.min(MAX_DNS_WIRE_LEN);
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.names.clear();
        self.error = None;
    }

    pub fn fail(&mut self, message: impl Into<String>) {
        if self.error.is_none() {
            self.error = Some(ProtoError::Message(message.into()));
        }
    }

    pub fn is_failed(&self) -> bool {
        self.error.is_some()
    }

    pub fn error(&self) -> Option<&ProtoError> {
        self.error.as_ref()
    }

    pub(crate) fn check(&self) -> Result<(), ProtoError> {
        match &self.error {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    pub(crate) fn reserve_append(&mut self, additional: usize) -> bool {
        if self.error.is_some() {
            return false;
        }
        let Some(total) = self.buf.len().checked_add(additional) else {
            self.fail("DNS message length arithmetic overflowed");
            return false;
        };
        if total > self.limit {
            self.error = Some(ProtoError::TooLong { limit: self.limit });
            return false;
        }
        true
    }

    pub fn push_u8(&mut self, v: u8) {
        self.push_array([v]);
    }

    pub fn push_u16(&mut self, v: u16) {
        self.push_array(v.to_be_bytes());
    }

    pub fn push_u32(&mut self, v: u32) {
        self.push_array(v.to_be_bytes());
    }

    pub fn push_array<const N: usize>(&mut self, bytes: [u8; N]) {
        if self.reserve_append(N) {
            self.buf.extend_from_slice(&bytes);
        }
    }

    pub fn push_bytes(&mut self, b: &[u8]) {
        if self.reserve_append(b.len()) {
            self.buf.extend_from_slice(b);
        }
    }

    pub fn begin_reply(&mut self, id: u16, name: &[u8], qtype: u16, qclass: u16) {
        let end = HEADER_LEN + name.len();
        let Some(head) = self.reserve_block(end + 4) else {
            return;
        };
        head[..2].copy_from_slice(&id.to_be_bytes());
        head[4..6].copy_from_slice(&1u16.to_be_bytes());
        head[HEADER_LEN..end].copy_from_slice(name);
        head[end..end + 2].copy_from_slice(&qtype.to_be_bytes());
        head[end + 2..].copy_from_slice(&qclass.to_be_bytes());
        if name.len() > 1 {
            self.names.add_first(HEADER_LEN);
        }
    }

    pub fn begin_message(&mut self, id: u16) {
        if let Some(head) = self.reserve_block(HEADER_LEN) {
            head[..2].copy_from_slice(&id.to_be_bytes());
        }
    }

    pub fn end_reply(&mut self, flags: u16, counts: [u16; 3]) {
        if self.is_failed() {
            return;
        }
        self.buf[2..4].copy_from_slice(&flags.to_be_bytes());
        for (at, count) in (6..).step_by(2).zip(counts) {
            self.buf[at..at + 2].copy_from_slice(&count.to_be_bytes());
        }
    }

    pub fn push_name(&mut self, name: &[u8]) {
        if name.len() <= 1 {
            return self.push_u8(0);
        }
        if let Some(pointer) = self.names.again(name, &self.buf) {
            return self.push_u16(pointer);
        }
        let offset = self.buf.len();
        if self.names.is_empty() {
            self.push_bytes(name);
            if !self.is_failed() {
                self.names.add_first(offset);
            }
            return;
        }
        self.names.hash_first(&self.buf);
        let suffixes = self.names.suffixes(name);
        let held = self.names.find(&suffixes, name, &self.buf);
        match held {
            Some((at, pointer)) => {
                self.push_bytes(&name[..suffixes.start(at)]);
                self.push_u16(pointer);
            }
            None => self.push_bytes(name),
        }
        if !self.is_failed() {
            self.names.add(&suffixes, held, offset);
        }
    }

    pub fn reserve_block(&mut self, additional: usize) -> Option<&mut [u8]> {
        if !self.reserve_append(additional) {
            return None;
        }
        let start = self.buf.len();
        self.buf.resize(start + additional, 0);
        Some(&mut self.buf[start..])
    }

    pub fn placeholder_u16(&mut self) -> usize {
        let at = self.buf.len();
        self.push_u16(0);
        at
    }

    pub fn backpatch_len(&mut self, at: usize) {
        if self.error.is_some() {
            return;
        }
        let Some(start) = at.checked_add(2) else {
            self.fail("DNS length placeholder overflowed");
            return;
        };
        let Some(slice) = self.buf.get(at..start) else {
            self.fail("Invalid DNS length placeholder range");
            return;
        };
        let _ = slice;
        let Some(len) = self.buf.len().checked_sub(start) else {
            self.fail("Invalid DNS RDATA length range");
            return;
        };
        let Ok(len) = u16::try_from(len) else {
            self.fail("DNS record data exceeds 65,535 bytes");
            return;
        };
        self.buf[at..start].copy_from_slice(&len.to_be_bytes());
    }

    pub fn finish(self) -> Result<Vec<u8>, ProtoError> {
        match self.error {
            Some(error) => Err(error),
            None => Ok(self.buf),
        }
    }
}
