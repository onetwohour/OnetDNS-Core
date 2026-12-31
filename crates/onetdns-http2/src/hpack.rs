//! The table is shared by the connection, so an error in it ends the connection.

use crate::huffman;
use crate::line::{position, Coded, Line, Named};
use crate::table::{entry_size, Table};

/// RFC 7541; indexes start at 1.
static STATIC: [Line<'static>; 61] = [
    Line::known(":authority", ""),
    Line::known(":method", "GET"),
    Line::known(":method", "POST"),
    Line::known(":path", "/"),
    Line::known(":path", "/index.html"),
    Line::known(":scheme", "http"),
    Line::known(":scheme", "https"),
    Line::known(":status", "200"),
    Line::known(":status", "204"),
    Line::known(":status", "206"),
    Line::known(":status", "304"),
    Line::known(":status", "400"),
    Line::known(":status", "404"),
    Line::known(":status", "500"),
    Line::known("accept-charset", ""),
    Line::known("accept-encoding", "gzip, deflate"),
    Line::known("accept-language", ""),
    Line::known("accept-ranges", ""),
    Line::known("accept", ""),
    Line::known("access-control-allow-origin", ""),
    Line::known("age", ""),
    Line::known("allow", ""),
    Line::known("authorization", ""),
    Line::known("cache-control", ""),
    Line::known("content-disposition", ""),
    Line::known("content-encoding", ""),
    Line::known("content-language", ""),
    Line::known("content-length", ""),
    Line::known("content-location", ""),
    Line::known("content-range", ""),
    Line::known("content-type", ""),
    Line::known("cookie", ""),
    Line::known("date", ""),
    Line::known("etag", ""),
    Line::known("expect", ""),
    Line::known("expires", ""),
    Line::known("from", ""),
    Line::known("host", ""),
    Line::known("if-match", ""),
    Line::known("if-modified-since", ""),
    Line::known("if-none-match", ""),
    Line::known("if-range", ""),
    Line::known("if-unmodified-since", ""),
    Line::known("last-modified", ""),
    Line::known("link", ""),
    Line::known("location", ""),
    Line::known("max-forwards", ""),
    Line::known("proxy-authenticate", ""),
    Line::known("proxy-authorization", ""),
    Line::known("range", ""),
    Line::known("referer", ""),
    Line::known("refresh", ""),
    Line::known("retry-after", ""),
    Line::known("server", ""),
    Line::known("set-cookie", ""),
    Line::known("strict-transport-security", ""),
    Line::known("transfer-encoding", ""),
    Line::known("user-agent", ""),
    Line::known("vary", ""),
    Line::known("via", ""),
    Line::known("www-authenticate", ""),
];

/// `None` on overflow: continuation bytes could otherwise go on for ever.
pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Option<(u64, usize)> {
    if !(1..=8).contains(&prefix_bits) {
        return None;
    }
    let mask = (1u16 << prefix_bits) as u64 - 1;
    let first = *buf.first()? as u64;
    let mut value = first & mask;
    if value < mask {
        return Some((value, 1));
    }
    let mut m = 0u32;
    let mut i = 1usize;
    loop {
        let b = *buf.get(i)? as u64;
        i += 1;
        let low = b & 0x7f;
        if m >= 64 || low > (u64::MAX >> m) {
            return None;
        }
        value = value.checked_add(low << m)?;
        m += 7;
        if b & 0x80 == 0 {
            break;
        }
        if m > 63 {
            return None;
        }
    }
    Some((value, i))
}

pub fn encode_int(out: &mut Vec<u8>, value: u64, prefix_bits: u8, first_high: u8) {
    let mask = (1u16 << prefix_bits) as u64 - 1;
    if value < mask {
        out.push(first_high | value as u8);
        return;
    }
    out.push(first_high | mask as u8);
    let mut v = value - mask;
    while v >= 128 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// The high bit means Huffman.
fn read_string(buf: &[u8]) -> Option<(Coded<'_>, usize)> {
    let huffman = buf.first()? & 0x80 != 0;
    let (len, n) = decode_int(buf, 7)?;
    let end = n.checked_add(usize::try_from(len).ok()?)?;
    let raw = buf.get(n..end)?;
    let string = if huffman {
        Coded::Huffman(raw)
    } else {
        Coded::Plain(raw)
    };
    Some((string, end))
}

fn encode_string(out: &mut Vec<u8>, s: &[u8], use_huffman: bool) {
    if use_huffman && s.is_ascii() {
        let len = huffman::encoded_len(s);
        if len < s.len() {
            encode_int(out, len as u64, 7, 0x80);
            huffman::encode(out, s);
            return;
        }
    }
    encode_int(out, s.len() as u64, 7, 0x0);
    out.extend_from_slice(s);
}

pub struct Decoder {
    table: Table,
    max_size: usize,
}

impl Decoder {
    pub fn new(max_size: u16) -> Self {
        Decoder {
            table: Table::new(max_size),
            max_size: usize::from(max_size),
        }
    }

    pub fn retained_bytes(&self) -> usize {
        self.table.retained_bytes()
    }

    fn lookup(&self, index: u64) -> Option<Line<'_>> {
        let i = usize::try_from(index).ok()?.checked_sub(1)?;
        match STATIC.get(i) {
            Some(&line) => Some(line),
            None => {
                let newer = i - STATIC.len();
                self.table.get(self.table.len().checked_sub(newer + 1)?)
            }
        }
    }

    /// RFC 7541: an entry larger than the table empties it.
    fn insert(&mut self, line: Line<'_>) {
        let size = entry_size(line.name.len() + line.value.len());
        self.table.evict_to(self.max_size.saturating_sub(size));
        if size <= self.max_size {
            self.table.push(line);
        }
    }

    /// Above the advertised limit the peer would decide this side's memory use.
    fn set_max(&mut self, m: usize) -> bool {
        if m > self.table.limit() {
            return false;
        }
        self.max_size = m;
        self.table.evict_to(m);
        true
    }

    pub fn decode(
        &mut self,
        mut block: &[u8],
        scratch: &mut Vec<u8>,
        mut each: impl FnMut(Line<'_>),
    ) -> Option<()> {
        let mut started = false;
        let mut size_updates = 0u8;
        while let Some(&first) = block.first() {
            let used = if first & 0x80 != 0 {
                let (index, used) = decode_int(block, 7)?;
                each(self.lookup(index)?);
                used
            } else if first & 0x40 != 0 {
                let (line, used) = self.read_literal(block, 6, scratch)?;
                each(line);
                self.insert(line);
                used
            } else if first & 0x20 != 0 {
                let (new_size, used) = decode_int(block, 5)?;
                let new_size = usize::try_from(new_size).ok()?;
                // Anywhere but at the start of a block, the two tables would part ways.
                if started || size_updates >= 2 || !self.set_max(new_size) {
                    return None;
                }
                size_updates += 1;
                block = &block[used..];
                continue;
            } else {
                let (line, used) = self.read_literal(block, 4, scratch)?;
                each(line);
                used
            };
            started = true;
            block = &block[used..];
        }
        Some(())
    }

    fn read_literal<'a>(
        &self,
        block: &'a [u8],
        prefix_bits: u8,
        scratch: &'a mut Vec<u8>,
    ) -> Option<(Line<'a>, usize)> {
        let (index, mut at) = decode_int(block, prefix_bits)?;
        let named = if index == 0 {
            let (name, used) = read_string(&block[at..])?;
            at += used;
            Named::coded(name, scratch)?
        } else if index <= STATIC.len() as u64 {
            Named::known(STATIC[index as usize - 1].name, scratch)
        } else {
            Named::copied(self.lookup(index)?.name, scratch)
        };
        let (value, used) = read_string(&block[at..])?;
        Some((named.with(value)?, at + used))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Allowance {
    size: u16,
    lowered: bool,
}

impl Default for Allowance {
    fn default() -> Self {
        Self {
            size: 4096,
            lowered: false,
        }
    }
}

impl Allowance {
    pub(crate) const MAX_UPDATE: usize = 3;

    pub(crate) fn limit(&mut self, size: u32) {
        let size = u16::try_from(size).unwrap_or(u16::MAX);
        if size < self.size {
            self.size = size;
            self.lowered = true;
        }
    }

    pub(crate) fn fits(self, entries: usize) -> bool {
        entries <= usize::from(self.size)
    }

    /// A peer that lowered the size may refuse a block that does not begin with this.
    pub(crate) fn announce(&mut self, out: &mut Vec<u8>) {
        if std::mem::take(&mut self.lowered) {
            encode_int(out, self.size.into(), 5, 0x20);
        }
    }
}

pub(crate) const fn index_of(name: &str, value: &str) -> u8 {
    position(&STATIC, name, value) as u8 + 1
}

pub(crate) const fn recent(newer: u8) -> u8 {
    STATIC.len() as u8 + 1 + newer
}

pub(crate) fn encode_literal(out: &mut Vec<u8>, name: u8, value: &str, adds: bool) {
    let (prefix_bits, high) = if adds { (6, 0x40) } else { (4, 0x00) };
    encode_int(out, name.into(), prefix_bits, high);
    encode_string(out, value.as_bytes(), true);
}

pub fn encode_field(out: &mut Vec<u8>, name: &str, value: &str) {
    let (name, value) = (name.as_bytes(), value.as_bytes());
    if let Some(first) = STATIC.iter().position(|line| line.name == name) {
        // Entries of one name are next to each other.
        let named = STATIC[first..].iter().take_while(|line| line.name == name);
        if let Some(at) = named.map(|line| line.value).position(|v| v == value) {
            encode_int(out, (first + at + 1) as u64, 7, 0x80);
            return;
        }
        encode_int(out, (first + 1) as u64, 4, 0x00);
    } else {
        out.push(0x00);
        encode_string(out, name, true);
    }
    encode_string(out, value, true);
}

pub fn encode_response(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, value) in headers {
        encode_field(&mut out, name, value);
    }
    out
}

#[cfg(test)]
#[path = "../tests/unit/hpack.rs"]
mod tests;
