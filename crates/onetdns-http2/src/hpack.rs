//! HPACK header compression (RFC 7541). The dynamic table is compression context shared for the
//! whole connection: one wrong table update desyncs every later header, so errors are connection
//! errors, not stream errors.

use crate::fields::{Coded, Fields};
use crate::huffman;
use crate::table::{entry_size, Table};

/// The RFC 7541 static table; indexes start at 1.
const STATIC: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// Reads an HPACK integer whose first byte holds `prefix_bits` bits of the value. Returns the value
/// and the bytes consumed; `None` when it would overflow, since continuation bytes could otherwise
/// go on forever.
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

/// `first_high` holds the indicator bits above the prefix in the first byte.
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

/// A string and the bytes it took. A set high bit means Huffman encoding.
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

/// Huffman is used only when it comes out shorter.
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

/// Keeps the dynamic table for the whole connection. `max_size <= allowed_max_size`, so the peer
/// cannot grow the table past what this side advertised.
pub struct Decoder {
    /// Never set larger than the size advertised to the peer, so its buffer stays within it.
    table: Table,
    /// Current limit, set by table size updates.
    max_size: usize,
    /// Limit advertised to the peer; a larger table size update is refused.
    allowed_max_size: usize,
}

impl Decoder {
    /// `max_size` is the table size advertised to the peer.
    pub fn new(max_size: usize) -> Self {
        Decoder {
            table: Table::new(max_size),
            max_size,
            allowed_max_size: max_size,
        }
    }

    /// Static entries come first, then dynamic ones, newest first. Index 0 is invalid.
    fn lookup(&self, index: u64) -> Option<(&[u8], &[u8])> {
        let i = usize::try_from(index).ok()?.checked_sub(1)?;
        if let Some((name, value)) = STATIC.get(i) {
            return Some((name.as_bytes(), value.as_bytes()));
        }
        let newer = i - STATIC.len();
        self.table.get(self.table.len().checked_sub(newer + 1)?)
    }

    /// Evicts the oldest entries until the new one fits, then adds it as the newest. An entry
    /// larger than the whole table empties it and is not added.
    fn insert(&mut self, name: &[u8], value: &[u8]) {
        let size = entry_size(name.len() + value.len());
        self.table.evict_to(self.max_size.saturating_sub(size));
        if size <= self.max_size {
            self.table.push(name, value);
        }
    }

    /// Refuses a size above the advertised limit; accepting it would let the peer decide this
    /// side's memory use.
    fn set_max(&mut self, m: usize) -> bool {
        if m > self.allowed_max_size {
            return false;
        }
        self.max_size = m;
        self.table.evict_to(m);
        true
    }

    /// Decodes `buf` into `out` while `keep` agrees, the rest only into the table.
    pub fn decode(
        &mut self,
        buf: &[u8],
        out: &mut Fields,
        mut keep: impl FnMut(&Fields) -> bool,
    ) -> Option<bool> {
        out.clear();
        let mut kept = true;
        self.each_field(buf, out, |out| {
            kept = kept && keep(out);
            if !kept {
                out.clear();
            }
        })?;
        Some(kept)
    }

    /// Hands each field in `buf` to `each` through `scratch`; true if `each` took them all.
    pub fn decode_each(
        &mut self,
        buf: &[u8],
        scratch: &mut Fields,
        mut each: impl FnMut(&[u8], &[u8]) -> bool,
    ) -> Option<bool> {
        scratch.clear();
        let mut took = true;
        self.each_field(buf, scratch, |scratch| {
            if let Some((name, value)) = scratch.last() {
                took &= each(name, value);
            }
            scratch.clear();
        })?;
        Some(took)
    }

    /// Appends each field in `buf` to `out`, then calls `after`, which may clear it.
    fn each_field(
        &mut self,
        mut buf: &[u8],
        out: &mut Fields,
        mut after: impl FnMut(&mut Fields),
    ) -> Option<()> {
        let mut started = false;
        let mut size_updates = 0u8;
        let mut first_size_update = None;
        while let Some(&first) = buf.first() {
            let consumed = if first & 0x80 != 0 {
                let (index, n) = decode_int(buf, 7)?;
                let (name, value) = self.lookup(index)?;
                out.push(name, value);
                n
            } else if first & 0x40 != 0 {
                let consumed = self.read_literal(buf, 6, out)?;
                let (name, value) = out.last()?;
                self.insert(name, value);
                consumed
            } else if first & 0x20 != 0 {
                let (new_size, n) = decode_int(buf, 5)?;
                let new_size = usize::try_from(new_size).ok()?;
                // Anywhere but the start of a block, the two tables would part ways.
                if started
                    || size_updates >= 2
                    || first_size_update.is_some_and(|first| new_size < first)
                    || !self.set_max(new_size)
                {
                    return None;
                }
                size_updates += 1;
                first_size_update.get_or_insert(new_size);
                buf = &buf[n..];
                continue;
            } else {
                self.read_literal(buf, 4, out)?
            };
            started = true;
            after(out);
            buf = &buf[consumed..];
        }
        Some(())
    }

    /// Appends a literal field to `out` and returns the bytes it took. The name comes as an index
    /// or a string.
    fn read_literal(&self, buf: &[u8], prefix_bits: u8, out: &mut Fields) -> Option<usize> {
        let (name_index, mut pos) = decode_int(buf, prefix_bits)?;
        let name = if name_index == 0 {
            let (name, used) = read_string(&buf[pos..])?;
            pos += used;
            name
        } else {
            Coded::Plain(self.lookup(name_index)?.0)
        };
        let (value, used) = read_string(&buf[pos..])?;
        out.push_coded(name, value)?;
        Some(pos + used)
    }
}

/// Appends one field and never touches the dynamic table. DoH messages carry a few fields, so
/// compression gains little, and having no encoder table state is simpler.
pub fn encode_field(out: &mut Vec<u8>, name: &str, value: &str) {
    if let Some(i) = STATIC.iter().position(|&(n, v)| n == name && v == value) {
        encode_int(out, (i + 1) as u64, 7, 0x80);
    } else if let Some(i) = STATIC.iter().position(|&(n, _)| n == name) {
        encode_int(out, (i + 1) as u64, 4, 0x00);
        encode_string(out, value.as_bytes(), true);
    } else {
        out.push(0x00);
        encode_string(out, name.as_bytes(), true);
        encode_string(out, value.as_bytes(), true);
    }
}

/// A new header block holding `headers`.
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
