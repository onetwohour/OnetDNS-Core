use super::*;

#[test]
/// Without decoding, names in zone files from other servers change silently: a label containing
/// a dot becomes two, and a decimal escape stays four characters. The writer must match too, so
/// exporting to a file and reading back does not change names.
fn escapes_in_names_are_decoded_and_written_back() {
    // \X removes the character's special meaning: one label containing a dot.
    let dotted = Name::from_str(r"a\.b.example").unwrap();
    let labels: Vec<&[u8]> = dotted.labels().collect();
    assert_eq!(labels, vec![b"a.b".as_slice(), b"example".as_slice()]);

    // \DDD is the octet the decimal number names; 065 is A.
    let decimal = Name::from_str(r"esc\065ape.example").unwrap();
    let labels: Vec<&[u8]> = decimal.labels().collect();
    assert_eq!(labels[0], b"escAape".as_slice());

    // A space is written as a decimal escape too.
    let spaced = Name::from_str(r"sp\032ace.example").unwrap();
    assert_eq!(spaced.labels().next().unwrap(), b"sp ace".as_slice());

    // The writer must escape again for a round trip.
    for name in [r"a\.b.example", r"esc\065ape.example", r"sp\032ace.example"] {
        let parsed = Name::from_str(name).unwrap();
        let written = parsed.to_ascii_lower();
        let again = Name::from_str(&written).unwrap();
        // The writer lowercases, so compare case-insensitively; in DNS these are the same name.
        assert!(
            parsed.eq_ignore_case(&again),
            "{name} 이 왕복하지 않습니다: {written}"
        );
        assert_eq!(
            parsed.num_labels(),
            again.num_labels(),
            "{name} 의 라벨 경계가 달라졌습니다: {written}"
        );
    }

    // Only an unescaped trailing dot marks the root.
    assert_eq!(
        Name::from_str("example.").unwrap(),
        Name::from_str("example").unwrap()
    );
    assert!(Name::from_str("a..b").is_err(), "빈 라벨은 거부한다");
    assert!(
        Name::from_str(r"a\").is_err(),
        "끝나지 않은 이스케이프는 거부한다"
    );
    assert!(
        Name::from_str(r"a\999").is_err(),
        "255를 넘는 십진값은 거부한다"
    );

    // Plain names come out unchanged.
    assert_eq!(
        Name::from_str("www.example.com").unwrap().to_ascii_lower(),
        "www.example.com"
    );
}

#[test]
/// Names are keyed and saved by their text, so a byte the writer leaves unescaped would make two
/// names one key, or change a name in a saved zone.
fn every_byte_in_a_label_reads_back_from_both_texts() {
    let dotted = Name::from_str(r"a\.b.example").unwrap();
    let separate = Name::from_str("a.b.example").unwrap();
    assert_ne!(dotted.to_ascii_lower(), separate.to_ascii_lower());
    assert_eq!(dotted.to_string(), r"a\.b.example.");

    for byte in 0..=u8::MAX {
        let name = Name::from_labels(vec![vec![b'A', byte, b'z'], b"Test".to_vec()]).unwrap();
        let lower = name.to_ascii_lower();
        assert!(
            lower.bytes().all(|written| written.is_ascii_graphic()),
            "{byte} 이 공백이나 출력할 수 없는 글자로 나왔습니다: {lower}"
        );
        assert_eq!(
            Name::from_str(&lower).unwrap(),
            *name.to_ascii_lower_name(),
            "{byte} 가 소문자 표기에서 바뀌었습니다: {lower}"
        );
        let shown = name.to_string();
        assert_eq!(
            Name::from_str(&shown).unwrap(),
            name,
            "{byte} 가 대소문자를 지킨 표기에서 바뀌었습니다: {shown}"
        );
    }
}

#[test]
/// A name is shown from a buffer on the stack; one that did not fit would fail to format, and
/// `to_string` would panic.
fn the_longest_name_of_escapes_is_shown_whole() {
    let labels = [63, 63, 63, 61].map(|len| vec![0xFF; len]);
    let name = Name::from_labels(Vec::from(labels)).unwrap();
    assert_eq!(name.as_uncompressed_wire().len(), MAX_NAME_LEN);
    let shown = name.to_string();
    assert_eq!(shown.len(), 4 * 250 + 4);
    assert_eq!(Name::from_str(&shown).unwrap(), name);
}

#[test]
fn roundtrip_simple() {
    let n = Name::from_str("www.example.com").unwrap();
    let mut w = Writer::new();
    n.encode(&mut w);

    assert_eq!(w.buf.len(), 17);
    let mut r = Reader::new(&w.buf);
    let back = Name::parse(&mut r).unwrap();
    assert!(n.eq_ignore_case(&back));
    assert_eq!(back.to_ascii_lower(), "www.example.com");
}

#[test]
/// Copying every time would allocate per name.
fn clone_shares_immutable_label_storage() {
    let name = Name::from_str("www.example.com").unwrap();
    let cloned = name.clone();

    assert!(Arc::ptr_eq(&name.wire, &cloned.wire));
    assert_eq!(name, cloned);
}

#[test]
fn contiguous_wire_preserves_label_views_and_reverse_iteration() {
    let name = Name::from_labels(vec![b"WwW".to_vec(), vec![0xff], b"TEST".to_vec()]).unwrap();

    assert_eq!(&*name.wire, b"\x03WwW\x01\xff\x04TEST\0");
    assert!(name
        .labels()
        .eq([b"WwW".as_slice(), [0xff].as_slice(), b"TEST".as_slice()]));
    assert!(name
        .labels()
        .rev()
        .eq([b"TEST".as_slice(), [0xff].as_slice(), b"WwW".as_slice()]));
    let mut alternating = name.labels();
    assert_eq!(alternating.next(), Some(b"WwW".as_slice()));
    assert_eq!(alternating.next_back(), Some(b"TEST".as_slice()));
    assert_eq!(alternating.next(), Some([0xff].as_slice()));
    assert_eq!(alternating.next_back(), None);
    assert!(name.ends_with_ignore_case(&Name::from_str("test").unwrap()));
    assert!(!name.ends_with_ignore_case(&Name::from_str("x.test").unwrap()));
}

/// The rebind allow list matches with this, so a configured U+FFFD must not cover a raw 0xFF
/// label that lossy text would show the same way.
#[test]
fn suffix_matching_compares_raw_label_octets() {
    let configured = Name::from_str("\u{fffd}").unwrap();
    let child = Name::from_str("host.\u{fffd}").unwrap();
    let raw = Name::from_labels(vec![b"host".to_vec(), vec![0xff]]).unwrap();

    assert!(child.ends_with_ignore_case(&configured));
    assert!(!raw.ends_with_ignore_case(&configured));
}

#[test]
fn compression_pointer() {
    let base = Name::from_str("example.com").unwrap();
    let sub = Name::from_str("www.example.com").unwrap();
    let mut w = Writer::new();
    base.encode(&mut w);
    let after_base = w.buf.len();
    sub.encode(&mut w);

    assert_eq!(w.buf.len() - after_base, 6);

    let mut r = Reader::new(&w.buf);
    let _ = Name::parse(&mut r).unwrap();
    let parsed_sub = Name::parse(&mut r).unwrap();
    assert_eq!(parsed_sub.to_ascii_lower(), "www.example.com");
}

#[test]
/// Allowing it would let a loop spin forever.
fn rejects_forward_pointer_loop() {
    let buf = [0xC0u8, 0x00];
    let mut r = Reader::new(&buf);
    assert!(Name::parse(&mut r).is_err());
}

#[test]
fn root_name() {
    let n = Name::root();
    let mut w = Writer::new();
    n.encode(&mut w);
    assert_eq!(w.buf, vec![0]);
}

#[test]
fn root_names_from_different_messages_share_no_storage() {
    let mut compressed_reader = Reader::new(&[0]);
    let compressed = Name::parse(&mut compressed_reader).unwrap();
    let mut uncompressed_reader = Reader::new(&[0]);
    let uncompressed = Name::parse_uncompressed(&mut uncompressed_reader).unwrap();
    let borrowed = Name::from_uncompressed_wire(&[0]).unwrap();
    assert!(compressed.is_root() && uncompressed.is_root() && borrowed.is_root());
    assert!(
        !Arc::ptr_eq(&compressed.wire, &uncompressed.wire)
            && !Arc::ptr_eq(&uncompressed.wire, &borrowed.wire)
            && !Arc::ptr_eq(&borrowed.wire, &Name::root().wire),
        "루트 이름이 저장 공간을 공유하면 모든 코어가 참조 카운트 하나에 씁니다"
    );
}

#[test]
/// Storage holds one whole name; trailing bytes, a pointer, or a label or name over its limit
/// would otherwise be read as some other name.
fn an_uncompressed_wire_name_is_taken_whole_or_refused() {
    let wire_of = |lens: &[usize]| -> Vec<u8> {
        let labels = lens
            .iter()
            .flat_map(|&len| std::iter::once(len as u8).chain(std::iter::repeat_n(b'a', len)));
        labels.chain([0]).collect()
    };
    let www = b"\x03www\x07example\x00";
    let labels: Vec<&[u8]> = Labels::from_uncompressed_wire(www).unwrap().collect();
    assert_eq!(labels, [b"www".as_slice(), b"example".as_slice()]);
    assert_eq!(Labels::from_uncompressed_wire(&[0]).unwrap().count(), 0);
    let longest = wire_of(&[63, 63, 63, 61]);
    assert_eq!(longest.len(), MAX_NAME_LEN);
    for whole in [&www[..], &[0][..], &longest[..]] {
        let name = Name::from_uncompressed_wire(whole).unwrap();
        assert_eq!(name.as_uncompressed_wire(), whole);
    }

    let refused = [
        vec![],
        b"\x03www".to_vec(),
        b"\x03www\x00\x00".to_vec(),
        b"\x03www\xc0\x00".to_vec(),
        wire_of(&[64]),
        wire_of(&[63, 63, 63, 62]),
    ];
    for wire in &refused {
        assert!(
            Labels::from_uncompressed_wire(wire).is_none(),
            "{wire:?} 를 이름으로 읽었습니다"
        );
        assert!(
            Name::from_uncompressed_wire(wire).is_none(),
            "{wire:?} 를 이름으로 읽었습니다"
        );
    }
}

#[test]
fn canonical_key_preserves_label_boundaries_and_raw_octets() {
    let a = Name::from_labels(vec![b"a.b".to_vec(), b"c".to_vec()]).unwrap();
    let b = Name::from_labels(vec![b"a".to_vec(), b"b.c".to_vec()]).unwrap();
    assert_ne!(a.canonical_key(), b.canonical_key());

    let raw1 = Name::from_labels(vec![vec![0xff]]).unwrap();
    let raw2 = Name::from_labels(vec![vec![0xfe]]).unwrap();
    assert_ne!(raw1.canonical_key(), raw2.canonical_key());
}

#[test]
fn borrowed_canonical_keys_match_owned_keys() {
    let name = Name::from_labels(vec![b"WWW".to_vec(), vec![0xff], b"TEST".to_vec()]).unwrap();
    let mut key = [0u8; 255];
    assert_eq!(
        name.canonical_key_into(&mut key).unwrap(),
        name.canonical_key()
    );

    let mut suffix = [0u8; 255];
    assert_eq!(
        name.canonical_suffix_key_into(2, &mut suffix).unwrap(),
        name.suffix(2).canonical_key()
    );
}

#[test]
fn a_replaced_suffix_keeps_the_labels_in_front_and_fits_in_255_octets() {
    let name = |text: &str| Name::from_str(text).unwrap();
    for (of, n, with, expected) in [
        ("a.b.Old.test", 2, "new.example", "a.b.new.example"),
        ("Bad.test", 0, "garden.example", "Bad.test.garden.example"),
        ("a.test", 5, "other.example", "other.example"),
        ("a.test", 0, ".", "a.test"),
    ] {
        assert_eq!(
            name(of).replace_suffix(n, &name(with)),
            Some(name(expected)),
            "{of} {n} {with}"
        );
    }

    let three_full_labels = name(&vec!["x".repeat(63); 3].join("."));
    let fits = three_full_labels.replace_suffix(0, &name(&"y".repeat(61)));
    assert_eq!(
        fits.map(|name| name.as_uncompressed_wire().len()),
        Some(MAX_NAME_LEN)
    );
    assert_eq!(
        three_full_labels.replace_suffix(0, &name(&"y".repeat(62))),
        None,
        "255옥텟을 넘는 이름은 만들면 안 됩니다"
    );
}

fn backward_pointer_chain(count: usize) -> (Vec<u8>, usize) {
    let mut wire = vec![0u8];
    for index in 0..count {
        let target = if index == 0 {
            0usize
        } else {
            1 + 2 * (index - 1)
        };
        wire.push(0xC0 | ((target >> 8) as u8 & 0x3F));
        wire.push(target as u8);
    }
    let last = 1 + 2 * (count - 1);
    (wire, last)
}

/// The longest name, with the root and every label behind its own pointer.
fn pointer_per_label() -> (Vec<u8>, usize) {
    let mut wire = vec![0u8];
    let mut target = 0usize;
    for _ in 0..MAX_LABELS {
        let start = wire.len();
        wire.extend([1, b'a', 0xC0 | (target >> 8) as u8, target as u8]);
        target = start;
    }
    let start = wire.len();
    wire.extend([0xC0 | (target >> 8) as u8, target as u8]);
    (wire, start)
}

#[test]
/// Without a cap, a short packet keeps the parser busy.
fn wire_parse_bounds_pointer_jumps() {
    let (wire, start) = pointer_per_label();
    let mut reader = Reader::new(&wire);
    reader.pos = start;
    let name = Name::parse(&mut reader).expect("라벨마다 포인터를 둔 가장 긴 이름을 거절했다");
    assert_eq!(name.num_labels(), MAX_LABELS);
    let (wire, last) = backward_pointer_chain(MAX_LABELS + 2);
    let mut reader = Reader::new(&wire);
    reader.pos = last;
    let error = Name::parse(&mut reader).expect_err("이름 하나가 따를 수 없는 사슬을 받아들였다");
    assert!(
        error.to_string().contains("Compression pointer loop"),
        "{error}"
    );
}

#[test]
fn wire_parse_bounds_expanded_name_length() {
    let mut wire = Vec::new();

    let mut previous = usize::MAX;
    let mut starts = Vec::new();
    for _ in 0..4 {
        let start = wire.len();
        wire.push(63);
        wire.extend(std::iter::repeat_n(b'a', 63));
        if previous == usize::MAX {
            wire.push(0);
        } else {
            wire.push(0xC0 | ((previous >> 8) as u8 & 0x3F));
            wire.push(previous as u8);
        }
        starts.push(start);
        previous = start;
    }
    let last = *starts.last().expect("라벨을 넣었다");
    let mut reader = Reader::new(&wire);
    reader.pos = last;
    let error = Name::parse(&mut reader).expect_err("확장 후 255바이트를 넘는다");
    assert!(error.to_string().contains("Name too long"), "{error}");
}

#[test]
fn from_labels_enforces_wire_limits() {
    assert!(Name::from_labels(vec![vec![]]).is_err());
    assert!(Name::from_labels(vec![vec![b'a'; 64]]).is_err());
    assert!(Name::from_labels(vec![vec![b'a'; 63]; 5]).is_err());
}

#[test]
fn from_str_rejects_multiple_trailing_root_labels() {
    assert!(Name::from_str("example..").is_err());
    assert!(Name::from_str("..").is_err());
    assert_eq!(
        Name::from_str("example.").unwrap().to_ascii_lower(),
        "example"
    );
    assert!(Name::from_str(".").unwrap().is_root());
}

#[test]
fn a_changed_case_touches_nothing_but_letters() {
    let longest_label = vec![b'a'; 63];
    let name = Name::from_labels(vec![longest_label, b"Z-09[`{".to_vec(), vec![0xE1]]).unwrap();
    let upper = name.with_case(|_| true);
    let labels = [vec![b'A'; 63], b"Z-09[`{".to_vec(), vec![0xE1]];
    assert!(upper.labels().eq(labels.iter().map(Vec::as_slice)));
    let first_letter_only = name.with_case(|at| at == 1);
    assert_eq!(
        &first_letter_only.as_uncompressed_wire()[..3],
        &[63, b'A', b'a']
    );
    assert!(first_letter_only.eq_ignore_case(&name));
}

#[test]
fn to_ascii_lower_name_folds_case_and_shares_when_already_lower() {
    use std::collections::HashSet;

    let mixed = Name::from_str("WWW.Example.COM").unwrap();
    let lower = Name::from_str("www.example.com").unwrap();
    assert_eq!(mixed.to_ascii_lower_name().as_ref(), &lower);
    assert_eq!(
        mixed.to_ascii_lower_name().as_uncompressed_wire(),
        lower.as_uncompressed_wire()
    );

    let folded: HashSet<Name> = ["WWW.Example.COM", "www.EXAMPLE.com", "www.example.com"]
        .iter()
        .map(|s| {
            Name::from_str(s)
                .unwrap()
                .to_ascii_lower_name()
                .into_owned()
        })
        .collect();
    assert_eq!(folded.len(), 1, "소문자로 바꾼 뒤에는 키가 하나여야 합니다");

    // Borrowed when already lowercase, so aggregation does not touch even the reference count
    // per query.
    assert!(matches!(lower.to_ascii_lower_name(), Cow::Borrowed(_)));
    assert!(matches!(mixed.to_ascii_lower_name(), Cow::Owned(_)));

    // A label length of 65 cannot be built to test that length octets never overlap uppercase,
    // so check the maximum, 63.
    let long = Name::from_labels(vec![vec![b'A'; 63]]).unwrap();
    assert_eq!(long.to_ascii_lower_name().to_ascii_lower(), "a".repeat(63));
    assert_eq!(long.to_ascii_lower_name().num_labels(), 1);
}

#[test]
fn canonical_cmp_follows_the_rfc_4034_example_order() {
    let names: Vec<Name> = [
        "example",
        "a.example",
        "yljkjljk.a.example",
        "Z.a.example",
        "zABC.a.EXAMPLE",
        "z.example",
        r"\001.z.example",
        "*.z.example",
        r"\200.z.example",
    ]
    .iter()
    .map(|s| Name::from_str(s).unwrap())
    .collect();
    for pair in names.windows(2) {
        assert_eq!(pair[0].canonical_cmp(&pair[1]), Ordering::Less, "{pair:?}");
        assert_eq!(
            pair[1].canonical_cmp(&pair[0]),
            Ordering::Greater,
            "{pair:?}"
        );
    }
    let upper = Name::from_str("Z.A.EXAMPLE").unwrap();
    assert_eq!(upper.canonical_cmp(&names[3]), Ordering::Equal);

    let deep = |first: &str| Name::from_str(&format!("{first}{}.test", ".a".repeat(60))).unwrap();
    assert_eq!(deep("a").canonical_cmp(&deep("b")), Ordering::Less);
    let parent = Name::from_str("test").unwrap();
    assert_eq!(parent.canonical_cmp(&deep("a")), Ordering::Less);
}

#[test]
fn canonical_cmp_is_the_order_of_labels_from_the_root_down() {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    let names: Vec<Name> = (0..200)
        .map(|_| {
            let labels = (0..random(5)).map(|_| {
                let octets =
                    (0..1 + random(3)).map(|_| [0, b'A', b'a', b'Z', b'[', 0xff][random(6)]);
                octets.collect::<Vec<u8>>()
            });
            Name::from_labels(labels.collect::<Vec<_>>()).unwrap()
        })
        .collect();
    let folded = |name: &Name| -> Vec<Vec<u8>> {
        name.labels()
            .rev()
            .map(<[u8]>::to_ascii_lowercase)
            .collect()
    };
    for left in &names {
        for right in &names {
            assert_eq!(
                left.canonical_cmp(right),
                folded(left).cmp(&folded(right)),
                "{left} {right}"
            );
        }
    }
}

#[test]
fn parent_canonical_keys_reach_lowercase_names_up_to_the_root() {
    let keys: HashMap<Name, usize> = ["www.example.com", "com", ""]
        .iter()
        .enumerate()
        .map(|(at, s)| (Name::from_str(s).unwrap(), at))
        .collect();
    let mut buf = [0; MAX_NAME_LEN];
    let key = Name::from_str("WWW.Example.COM")
        .unwrap()
        .canonical_key_into(&mut buf);
    let found: Vec<Option<usize>> = std::iter::successors(key, |key| parent_canonical_key(key))
        .map(|key| keys.get(key).copied())
        .collect();
    assert_eq!(found, [Some(0), None, Some(1), Some(2)]);
    assert_eq!(parent_canonical_key(&[0]), None);
}

#[test]
fn name_map_clear_discards_pathological_retained_state() {
    let mut names = NameMap::default();
    for index in 0..1024u16 {
        let mut key = vec![63];
        key.extend(std::iter::repeat_n((index & 0xff) as u8, 63));
        key.extend_from_slice(&index.to_be_bytes());
        names.insert(&key, index);
    }
    assert_eq!(names.entries.len(), 1024);

    names.clear();

    assert!(names.entries.is_empty());
    assert!(names.entries.capacity() <= 64);
    assert!(names.heads.capacity() < 1024);
}
