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

#[cfg(test)]
impl Decoder {
    /// `decode` into a new list of any size.
    pub(crate) fn decoded(&mut self, block: &[u8]) -> Option<Fields> {
        let mut fields = Fields::default();
        self.decode(block, &mut fields, |_| true)?;
        Some(fields)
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
mod tests {
    use super::*;

    fn s(v: &[u8]) -> String {
        String::from_utf8(v.to_vec()).unwrap()
    }

    /// The header list in `block`, as text.
    fn decoded(d: &mut Decoder, block: &[u8]) -> Option<Vec<(String, String)>> {
        let fields = d.decoded(block)?;
        Some(fields.iter().map(|(n, v)| (s(n), s(v))).collect())
    }

    fn lines(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|&(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn integer_rfc_examples() {
        let mut o = Vec::new();
        encode_int(&mut o, 10, 5, 0);
        assert_eq!(o, vec![0x0a]);
        assert_eq!(decode_int(&[0x0a], 5).unwrap(), (10, 1));

        let mut o = Vec::new();
        encode_int(&mut o, 1337, 5, 0);
        assert_eq!(o, vec![0x1f, 0x9a, 0x0a]);
        assert_eq!(decode_int(&[0x1f, 0x9a, 0x0a], 5).unwrap(), (1337, 3));
    }

    #[test]
    fn decode_indexed_static() {
        let mut d = Decoder::new(4096);
        assert_eq!(
            decoded(&mut d, &[0x82]).unwrap(),
            lines(&[(":method", "GET")])
        );
    }

    #[test]
    fn decoding_replaces_the_list_it_is_given() {
        let mut fields: Fields = [(b"stale".as_slice(), b"line".as_slice())]
            .into_iter()
            .collect();
        Decoder::new(4096)
            .decode(&[0x82], &mut fields, |_| true)
            .unwrap();
        let expected: [(&[u8], &[u8]); 1] = [(b":method", b"GET")];
        assert_eq!(fields.iter().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn rfc_c31_request_with_huffman_and_indexing() {
        let block = [
            0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
            0x90, 0xf4, 0xff,
        ];
        let mut d = Decoder::new(4096);
        assert_eq!(
            decoded(&mut d, &block).unwrap(),
            lines(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
            ])
        );
    }

    #[test]
    /// RFC 7541 C.4: three requests sharing one dynamic table, which later blocks index by name
    /// and by whole entry.
    fn rfc_c4_requests_share_the_dynamic_table() {
        let mut d = Decoder::new(4096);
        let first = [
            0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
            0x90, 0xf4, 0xff,
        ];
        decoded(&mut d, &first).unwrap();
        let second = [
            0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf,
        ];
        assert_eq!(
            decoded(&mut d, &second).unwrap(),
            lines(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache"),
            ])
        );
        let third = [
            0x82, 0x87, 0x85, 0xbf, 0x40, 0x88, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f,
            0x89, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf,
        ];
        assert_eq!(
            decoded(&mut d, &third).unwrap(),
            lines(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value"),
            ])
        );
        assert_eq!(d.table.size(), 164);
    }

    #[test]
    /// RFC 7541 C.5: responses in a 256-byte table, where inserts evict one entry or several.
    fn rfc_c5_responses_evict_the_oldest_entries() {
        let mut d = Decoder::new(256);
        let first = b"\x48\x03302\x58\x07private\x61\x1dMon, 21 Oct 2013 20:13:21 GMT\
            \x6e\x17https://www.example.com";
        let found = lines(&[
            (":status", "302"),
            ("cache-control", "private"),
            ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("location", "https://www.example.com"),
        ]);
        assert_eq!(decoded(&mut d, first).unwrap(), found);
        assert_eq!(d.table.size(), 222);

        let second = b"\x48\x03307\xc1\xc0\xbf";
        let mut moved = found.clone();
        moved[0].1 = "307".to_string();
        assert_eq!(decoded(&mut d, second).unwrap(), moved);
        assert_eq!(d.table.size(), 222);

        let third = b"\x88\xc1\x61\x1dMon, 21 Oct 2013 20:13:22 GMT\xc0\x5a\x04gzip\
            \x77\x38foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1";
        assert_eq!(
            decoded(&mut d, third).unwrap(),
            lines(&[
                (":status", "200"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
                ("location", "https://www.example.com"),
                ("content-encoding", "gzip"),
                (
                    "set-cookie",
                    "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
                ),
            ])
        );
        assert_eq!(d.table.size(), 215);
        assert_eq!(d.table.len(), 3);
    }

    #[test]
    /// Entries of every size churn through the table and through size updates, and indexes keep
    /// matching a list of separate entries evicted the way RFC 7541 describes.
    fn the_table_matches_a_list_of_separate_entries() {
        use std::collections::VecDeque;

        let allowed = 256;
        let mut d = Decoder::new(allowed);
        let mut model: VecDeque<(Vec<u8>, Vec<u8>)> = VecDeque::new();
        let mut max = allowed;
        let model_size = |model: &VecDeque<(Vec<u8>, Vec<u8>)>| -> usize {
            model
                .iter()
                .map(|(n, v)| entry_size(n.len() + v.len()))
                .sum()
        };
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for step in 0..20_000u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            if step % 101 == 0 {
                max = (seed % (allowed as u64 + 1)) as usize;
                assert!(d.set_max(max));
                while model_size(&model) > max {
                    model.pop_back();
                }
            }
            let name = vec![b'n' + (step % 7) as u8; (seed >> 8) as usize % 40];
            let value = vec![step as u8; (seed >> 16) as usize % 260];
            d.insert(&name, &value);
            let size = entry_size(name.len() + value.len());
            while !model.is_empty() && model_size(&model) + size > max {
                model.pop_back();
            }
            if size <= max {
                model.push_front((name, value));
            }

            assert_eq!(d.table.size(), model_size(&model));
            assert_eq!(d.table.len(), model.len());
            for (newer, (name, value)) in model.iter().enumerate() {
                let index = (STATIC.len() + 1 + newer) as u64;
                assert_eq!(d.lookup(index), Some((name.as_slice(), value.as_slice())));
            }
            assert_eq!(d.lookup((STATIC.len() + 1 + model.len()) as u64), None);
        }
    }

    #[test]
    fn encode_then_decode_response() {
        let fields = [
            (":status", "200"),
            ("content-type", "application/dns-message"),
            ("content-length", "42"),
        ];
        let block = encode_response(&fields);
        let mut d = Decoder::new(4096);
        assert_eq!(decoded(&mut d, &block).unwrap(), lines(&fields));
    }

    #[test]
    fn literal_with_incremental_indexing_roundtrips_dynamic() {
        let mut d = Decoder::new(4096);

        let mut block = vec![0x40];
        encode_string(&mut block, b"x-custom", false);
        encode_string(&mut block, b"hello", false);
        let custom = lines(&[("x-custom", "hello")]);
        assert_eq!(decoded(&mut d, &block).unwrap(), custom);
        assert_eq!(decoded(&mut d, &[0xbe]).unwrap(), custom);
    }

    #[test]
    /// Allowing them mid-block desyncs the two tables.
    fn table_size_updates_are_limited_to_the_start_of_a_header_block() {
        let mut after_header = vec![0x82];
        encode_int(&mut after_header, 0, 5, 0x20);
        assert!(decoded(&mut Decoder::new(4096), &after_header).is_none());

        let three_updates = [0x20, 0x20, 0x20, 0x82];
        assert!(decoded(&mut Decoder::new(4096), &three_updates).is_none());
    }

    #[test]
    fn a_list_let_go_still_updates_the_table() {
        let mut block = vec![0x82, 0x82, 0x40];
        encode_string(&mut block, b"x-custom", false);
        encode_string(&mut block, b"hello", false);
        let custom = lines(&[("x-custom", "hello")]);
        let mut fields = Fields::default();

        let mut d = Decoder::new(4096);
        let mut asked = 0;
        let kept = d.decode(&block, &mut fields, |fields| {
            asked += 1;
            fields.iter().count() < 2
        });
        assert_eq!((kept, asked), (Some(false), 2), "놓은 뒤에도 물었습니다");
        assert!(fields.is_empty(), "놓은 목록을 남겼습니다");
        assert_eq!(decoded(&mut d, &[0xbe]).unwrap(), custom);

        let mut d = Decoder::new(4096);
        let mut seen = 0;
        let took = d.decode_each(&block, &mut fields, |name, _| {
            seen += 1;
            name != b":method"
        });
        assert_eq!((took, seen), (Some(false), 3), "거절한 줄에서 멈췄습니다");
        assert_eq!(decoded(&mut d, &[0xbe]).unwrap(), custom);
    }

    #[cfg(target_pointer_width = "32")]
    #[test]
    fn rejects_lengths_indexes_and_table_sizes_wider_than_usize() {
        let wider = u64::from(u32::MAX) + 1;

        let mut string = Vec::new();
        encode_int(&mut string, wider, 7, 0);
        assert!(read_string(&string).is_none());

        let mut indexed = Vec::new();
        encode_int(&mut indexed, wider + 2, 7, 0x80);
        assert!(decoded(&mut Decoder::new(4096), &indexed).is_none());

        let mut table_update = Vec::new();
        encode_int(&mut table_update, wider, 5, 0x20);
        assert!(decoded(&mut Decoder::new(4096), &table_update).is_none());
    }
}
