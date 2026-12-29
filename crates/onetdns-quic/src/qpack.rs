//! QPACK header compression (RFC 9204) without the dynamic table. This side allows the peer no
//! table and never uses the peer's, so every field line is a static table reference or a literal,
//! and no field section waits for or acknowledges table updates. The static table already holds the
//! DoH media type.
//!
//! Compression amplifies: a byte that names a static entry decodes to the whole entry, so a caller
//! that keeps the lines it decodes says how many it may keep.

use onetdns_http2::fields::Coded;
use onetdns_http2::Fields;

/// RFC 9204 static table.
pub static STATIC: &[(&str, &str)] = &[
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

fn static_entry(idx: u64) -> Option<(&'static str, &'static str)> {
    STATIC.get(usize::try_from(idx).ok()?).copied()
}

/// Caps the continuation bytes so the value cannot grow without bound.
fn read_int(buf: &[u8], pos: &mut usize, prefix_bits: u32) -> Option<u64> {
    if !(1..=8).contains(&prefix_bits) {
        return None;
    }
    let mask = (1u64 << prefix_bits) - 1;
    let first = *buf.get(*pos)? as u64;
    *pos += 1;
    let mut val = first & mask;
    if val < mask {
        return Some(val);
    }
    let mut m = 0u32;
    loop {
        let b = *buf.get(*pos)? as u64;
        *pos += 1;
        let low = b & 0x7f;
        if m >= 64 || low > (u64::MAX >> m) {
            return None;
        }
        val = val.checked_add(low << m)?;
        if b & 0x80 == 0 {
            break;
        }
        m += 7;
        if m > 62 {
            return None;
        }
    }
    Some(val)
}

/// A string whose length has `prefix_bits` bits in the first byte; the bit above them marks
/// Huffman coding.
fn read_coded<'a>(buf: &'a [u8], pos: &mut usize, prefix_bits: u32) -> Option<Coded<'a>> {
    let huff = buf.get(*pos)? & (1 << prefix_bits) != 0;
    let len = usize::try_from(read_int(buf, pos, prefix_bits)?).ok()?;
    let end = pos.checked_add(len)?;
    let bytes = buf.get(*pos..end)?;
    *pos = end;
    Some(if huff {
        Coded::Huffman(bytes)
    } else {
        Coded::Plain(bytes)
    })
}

fn push_int(out: &mut Vec<u8>, mut val: u64, prefix_bits: u32, flags: u8) {
    let mask = (1u64 << prefix_bits) - 1;
    if val < mask {
        out.push(flags | val as u8);
        return;
    }
    out.push(flags | mask as u8);
    val -= mask;
    while val >= 128 {
        out.push((val as u8 & 0x7f) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn push_string(out: &mut Vec<u8>, s: &[u8]) {
    push_int(out, s.len() as u64, 7, 0x00);
    out.extend_from_slice(s);
}

/// Decodes the field section `buf` into `out` while `keep` agrees with the list so far, and the
/// rest only to check it. None when the section is malformed or refers to the dynamic table;
/// otherwise whether every line was kept.
pub fn decode(buf: &[u8], out: &mut Fields, mut keep: impl FnMut(&Fields) -> bool) -> Option<bool> {
    out.clear();
    let mut kept = true;
    each_line(buf, out, |out| {
        kept = kept && keep(out);
        if !kept {
            out.clear();
        }
    })?;
    Some(kept)
}

/// Hands each line of the field section `buf` to `each` through `scratch`; true if `each` took
/// them all.
pub fn decode_each(
    buf: &[u8],
    scratch: &mut Fields,
    mut each: impl FnMut(&[u8], &[u8]) -> bool,
) -> Option<bool> {
    scratch.clear();
    let mut took = true;
    each_line(buf, scratch, |scratch| {
        if let Some((name, value)) = scratch.last() {
            took &= each(name, value);
        }
        scratch.clear();
    })?;
    Some(took)
}

/// Appends each line of `buf` to `out`, then calls `after`, which may clear it.
fn each_line(buf: &[u8], out: &mut Fields, mut after: impl FnMut(&mut Fields)) -> Option<()> {
    let mut pos = 0;
    // With no table the Required Insert Count is zero and the Base goes unused, but RFC 9204
    // still rejects the negative Base a sign bit would give.
    if read_int(buf, &mut pos, 8)? != 0 || buf.get(pos)? & 0x80 != 0 {
        return None;
    }
    read_int(buf, &mut pos, 7)?;
    while pos < buf.len() {
        read_line(out, buf, &mut pos)?;
        after(out);
    }
    Some(())
}

/// Appends the field line at `pos`. A line that refers to the dynamic table fails: the table is
/// always empty.
fn read_line(fields: &mut Fields, buf: &[u8], pos: &mut usize) -> Option<()> {
    let first = *buf.get(*pos)?;
    if first & 0xc0 == 0xc0 {
        let (name, value) = static_entry(read_int(buf, pos, 6)?)?;
        fields.push(name.as_bytes(), value.as_bytes());
    } else if first & 0xd0 == 0x50 {
        let name = static_entry(read_int(buf, pos, 4)?)?.0;
        fields.push_coded(Coded::Plain(name.as_bytes()), read_coded(buf, pos, 7)?)?;
    } else if first & 0xe0 == 0x20 {
        let name = read_coded(buf, pos, 3)?;
        fields.push_coded(name, read_coded(buf, pos, 7)?)?;
    } else {
        return None;
    }
    Some(())
}

/// Appends the field section for `headers`. A header in the static table becomes its index, one
/// whose name is there refers to the name, and the rest are literals.
pub fn encode_field_section(out: &mut Vec<u8>, headers: &[(&[u8], &[u8])]) {
    // Required Insert Count and Base: no line refers to the dynamic table.
    out.extend_from_slice(&[0, 0]);
    for &(name, value) in headers {
        match static_index(name, value) {
            Some((index, true)) => push_int(out, index, 6, 0xc0),
            Some((index, false)) => {
                push_int(out, index, 4, 0x50);
                push_string(out, value);
            }
            None => {
                push_int(out, name.len() as u64, 3, 0x20);
                out.extend_from_slice(name);
                push_string(out, value);
            }
        }
    }
}

/// The most bytes encode_field_section writes for `headers`: every line as a literal, which is never
/// shorter than a static reference.
pub(crate) fn max_field_section_len(headers: &[(&[u8], &[u8])]) -> usize {
    headers.iter().fold(2, |len, (name, value)| {
        len + int_len(name.len(), 3) + name.len() + int_len(value.len(), 7) + value.len()
    })
}

/// The static entry for a header and whether its value matches too; when not, only the name does.
fn static_index(name: &[u8], value: &[u8]) -> Option<(u64, bool)> {
    let mut name_only = None;
    for (index, (n, v)) in (0..).zip(STATIC) {
        if n.as_bytes() == name {
            if v.as_bytes() == value {
                return Some((index, true));
            }
            name_only.get_or_insert((index, false));
        }
    }
    name_only
}

/// The bytes push_int writes for `val` after a prefix of `prefix_bits` bits.
fn int_len(val: usize, prefix_bits: u32) -> usize {
    let mask = (1 << prefix_bits) - 1;
    if val < mask {
        return 1;
    }
    let mut rest = val - mask;
    let mut len = 2;
    while rest >= 128 {
        rest >>= 7;
        len += 1;
    }
    len
}

/// Set Dynamic Table Capacity with zero, the only encoder instruction a decoder that allows no
/// table can take: every other one adds or refers to an entry.
const SET_ZERO_CAPACITY: u8 = 0x20;

/// Whether bytes from the peer's encoder stream hold only instructions this side's decoder accepts.
/// Each is one byte, so any piece of the stream can be checked alone.
pub(crate) fn valid_encoder_instructions(data: &[u8]) -> bool {
    data.iter().all(|&byte| byte == SET_ZERO_CAPACITY)
}

/// Reads the peer's decoder stream. Field sections from this side never refer to the dynamic table,
/// so the only instruction the peer may send is Stream Cancellation, which asks nothing of this side.
#[derive(Default)]
pub(crate) struct DecoderInstructions {
    /// Continuation bytes read of a stream ID that goes on; None between instructions.
    continued: Option<u8>,
}

/// A stream ID has at most 62 bits: past the 6-bit prefix, nine 7-bit continuation bytes.
const MAX_CONTINUATION: u8 = 9;

impl DecoderInstructions {
    pub(crate) fn read(&mut self, data: &[u8]) -> Result<(), ()> {
        for &byte in data {
            self.continued = match self.continued {
                // Section Acknowledgment and Insert Count Increment report table use that never
                // happened.
                None if byte & 0xc0 != 0x40 => return Err(()),
                None if byte & 0x3f == 0x3f => Some(0),
                None => None,
                Some(_) if byte & 0x80 == 0 => None,
                Some(read) if read + 1 < MAX_CONTINUATION => Some(read + 1),
                Some(_) => return Err(()),
            };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut section = Vec::new();
        encode_field_section(&mut section, headers);
        section
    }

    fn decoded(buf: &[u8]) -> Option<Fields> {
        let mut out = Fields::default();
        decode(buf, &mut out, |_| true).map(|_| out)
    }

    #[test]
    fn a_refused_list_is_dropped_and_the_rest_still_checked() {
        let section = encoded(&[
            (b"x-name", &[b'v'; 100]),
            (b"x-other", b"value"),
            (b"x-last", b"v"),
        ]);
        let mut out = Fields::default();
        assert_eq!(
            decode(&section, &mut out, |fields| fields.iter().len() < 2),
            Some(false)
        );
        assert!(out.is_empty(), "거절한 목록을 남겼습니다");
        let mut table_reference = section.clone();
        table_reference.push(0x80);
        assert_eq!(
            decode(&table_reference, &mut out, |_| false),
            None,
            "거절한 뒤의 줄도 검사해야 합니다"
        );
        let mut lines = Vec::new();
        let took = decode_each(&section, &mut out, |name, value| {
            lines.push((name.to_vec(), value.len()));
            true
        });
        assert_eq!(took, Some(true));
        assert_eq!(
            lines,
            [
                (b"x-name".to_vec(), 100),
                (b"x-other".to_vec(), 5),
                (b"x-last".to_vec(), 1)
            ]
        );
        assert_eq!(
            decode_each(&section, &mut out, |name, _| name != b"x-other"),
            Some(false)
        );
    }

    #[test]
    fn static_table_key_entries() {
        assert_eq!(STATIC[20], (":method", "POST"));
        assert_eq!(STATIC[25], (":status", "200"));
        assert_eq!(STATIC[44], ("content-type", "application/dns-message"));
        assert_eq!(STATIC.len(), 99);
    }

    #[test]
    /// A header in the static table takes one byte, and one whose name is there refers to it.
    fn request_headers_roundtrip() {
        let headers: [(&[u8], &[u8]); 6] = [
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"dns.example"),
            (b":path", b"/dns-query"),
            (b"content-type", b"application/dns-message"),
            (b"content-length", b"33"),
        ];
        let section = encoded(&headers);
        assert_eq!(section[..5], [0, 0, 0xc0 | 20, 0xc0 | 23, 0x50]);
        let fields = decoded(&section).unwrap();
        assert_eq!(fields.iter().collect::<Vec<_>>(), headers);
    }

    #[test]
    /// The bound holds for static entries, static names, and literals, with integers on both sides
    /// of each prefix.
    fn sections_stay_within_their_bound() {
        let long = [b'a'; 200];
        let cases: [&[(&[u8], &[u8])]; 6] = [
            &[(b":status", b"200")],
            &[(b":status", b"400")],
            &[(b"cache-control", b"private, max-age=300")],
            &[(b"x-name", b"value")],
            &[(&long, &long)],
            &[(b":status", b"405"), (b"allow", b"GET, POST")],
        ];
        for headers in cases {
            let section = encoded(headers);
            assert!(section.len() <= max_field_section_len(headers));
            let fields = decoded(&section).unwrap();
            assert_eq!(fields.iter().collect::<Vec<_>>(), headers);
        }
    }

    #[test]
    /// Huffman strings decode wherever a string may appear: a literal name, and a value after a
    /// static or a literal name.
    fn huffman_names_and_values_decode() {
        let huffman = |text: &[u8]| {
            let mut coded = Vec::new();
            onetdns_http2::huffman::encode(&mut coded, text);
            coded
        };
        let mut section = vec![0, 0, 0x51];
        let path = huffman(b"/dns-query");
        push_int(&mut section, path.len() as u64, 7, 0x80);
        section.extend_from_slice(&path);
        let name = huffman(b"x-name");
        push_int(&mut section, name.len() as u64, 3, 0x28);
        section.extend_from_slice(&name);
        let value = huffman(b"value");
        push_int(&mut section, value.len() as u64, 7, 0x80);
        section.extend_from_slice(&value);

        let fields = decoded(&section).unwrap();
        let lines: [(&[u8], &[u8]); 2] = [(b":path", b"/dns-query"), (b"x-name", b"value")];
        assert_eq!(fields.iter().collect::<Vec<_>>(), lines);
        section.push(0x51);
        section.extend_from_slice(&[0x81, 0x00]);
        assert_eq!(
            decoded(&section),
            None,
            "잘못된 Huffman 값은 오류여야 합니다"
        );
    }

    #[test]
    /// The table is always empty, so a nonzero Required Insert Count, a negative Base, and every
    /// line that refers to the table fail.
    fn dynamic_table_references_are_rejected() {
        for section in [
            &[0x01, 0x00][..],
            &[0x00, 0x80],
            &[0x00, 0x00, 0x80],
            &[0x00, 0x00, 0x40, 0x00],
            &[0x00, 0x00, 0x10],
            &[0x00, 0x00, 0x00, 0x00],
        ] {
            assert_eq!(decoded(section), None, "거부해야 할 섹션: {section:02x?}");
        }
    }

    #[test]
    /// Every encoder instruction but Set Dynamic Table Capacity with zero adds or refers to an
    /// entry.
    fn encoder_instructions_may_only_set_a_zero_capacity() {
        assert!(valid_encoder_instructions(&[0x20; 3]));
        for instruction in [
            &[0x21][..],
            &[0x3f, 0x01],
            &[0xc0 | 20, 0x00],
            &[0x41, b'x', 0x00],
            &[0x00],
        ] {
            assert!(
                !valid_encoder_instructions(instruction),
                "거부해야 할 명령: {instruction:02x?}"
            );
        }
    }

    #[test]
    /// Stream Cancellation is read across pieces of the stream; Section Acknowledgment and Insert
    /// Count Increment report table use that never happened.
    fn decoder_instructions_may_only_cancel_streams() {
        let mut cancellations = Vec::new();
        push_int(&mut cancellations, 4, 6, 0x40);
        push_int(&mut cancellations, 1 << 61, 6, 0x40);
        let mut reader = DecoderInstructions::default();
        for byte in cancellations.chunks(1) {
            assert_eq!(reader.read(byte), Ok(()));
        }
        assert_eq!(reader.continued, None);
        for instruction in [&[0x84][..], &[0x01], &[0x00]] {
            assert_eq!(DecoderInstructions::default().read(instruction), Err(()));
        }
        let mut overlong = vec![0x7f];
        overlong.extend([0xff; 9]);
        assert_eq!(DecoderInstructions::default().read(&overlong), Err(()));
    }
}
