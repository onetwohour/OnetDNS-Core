use super::*;

impl Decoder {
    /// `decode` into a new list of any size.
    pub(crate) fn decoded(&mut self, block: &[u8]) -> Option<Fields> {
        let mut fields = Fields::default();
        self.decode(block, &mut fields, |_| true)?;
        Some(fields)
    }
}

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
fn every_field_of_the_static_table_survives_encoding() {
    let mut d = Decoder::new(4096);
    for (name, _) in STATIC {
        for (_, value) in STATIC {
            let field = [(name, value)];
            let block = encode_response(&field);
            assert_eq!(decoded(&mut d, &block).unwrap(), lines(&field));
        }
    }
}

#[test]
fn a_table_grows_no_larger_than_was_allowed() {
    for (size, allowed) in [(4096, true), (4097, false)] {
        let mut block = Vec::new();
        encode_int(&mut block, size, 5, 0x20);
        block.push(0x82);
        let mut d = Decoder::new(4096);
        assert_eq!(decoded(&mut d, &block).is_some(), allowed, "{size}바이트");
    }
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
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90,
        0xf4, 0xff,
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
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90,
        0xf4, 0xff,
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
        0x82, 0x87, 0x85, 0xbf, 0x40, 0x88, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f, 0x89,
        0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf,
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
    let mut d = Decoder::new(allowed as u16);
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
