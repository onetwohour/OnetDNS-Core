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
