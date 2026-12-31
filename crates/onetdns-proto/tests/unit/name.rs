use std::collections::HashMap;

use super::*;

#[test]
fn escapes_in_names_are_decoded_and_written_back() {
    let dotted = Name::from_str(r"a\.b.example").unwrap();
    let labels: Vec<&[u8]> = dotted.labels().collect();
    assert_eq!(labels, vec![b"a.b".as_slice(), b"example".as_slice()]);

    let decimal = Name::from_str(r"esc\065ape.example").unwrap();
    let labels: Vec<&[u8]> = decimal.labels().collect();
    assert_eq!(labels[0], b"escAape".as_slice());

    let spaced = Name::from_str(r"sp\032ace.example").unwrap();
    assert_eq!(spaced.labels().next().unwrap(), b"sp ace".as_slice());

    for name in [r"a\.b.example", r"esc\065ape.example", r"sp\032ace.example"] {
        let parsed = Name::from_str(name).unwrap();
        let written = parsed.to_ascii_lower();
        let again = Name::from_str(&written).unwrap();
        // The writer lowercases, so compare case-insensitively.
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
    assert!(
        Name::from_str("a\"b\"").is_err(),
        "따옴표로 감싼 이름은 거부한다"
    );

    assert_eq!(
        Name::from_str("www.example.com").unwrap().to_ascii_lower(),
        "www.example.com"
    );
}

#[test]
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
fn a_pointer_to_the_name_above_ends_within_its_reader() {
    let above = Name::from_str("above.test").unwrap();
    let mut reader = Reader::new(&[0xC0, 12]);
    reader.limit = 1;
    assert!(Name::parse_below(&mut reader, Some((&above, 12))).is_err());
    reader.limit = 2;
    let (name, at) = Name::parse_below(&mut reader, Some((&above, 12))).unwrap();
    assert!(name.shares(&above));
    assert_eq!((at, reader.pos), (12, 2));
}

#[test]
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

#[test]
fn suffix_matching_compares_raw_label_octets() {
    let configured = Name::from_str("\u{fffd}").unwrap();
    let child = Name::from_str("host.\u{fffd}").unwrap();
    let raw = Name::from_labels(vec![b"host".to_vec(), vec![0xff]]).unwrap();

    assert!(child.ends_with_ignore_case(&configured));
    assert!(!raw.ends_with_ignore_case(&configured));

    let com = Name::from_str("com").unwrap();
    let inside_a_label = Name::from_labels(vec![b"x\x03com".to_vec()]).unwrap();
    assert!(!inside_a_label.ends_with_ignore_case(&com));
}

#[test]
fn a_caseless_key_finds_the_name_in_any_case() {
    let key = |name| Caseless(Name::from_str(name).unwrap());
    let held = HashMap::from([(key("WWW.Example.com"), 1)]);
    assert_eq!(held.get(&key("www.eXample.COM")), Some(&1));
    assert_ne!(key("www.example.com"), key("www.example.org"));
}

#[test]
fn a_name_stays_within_the_record_it_is_read_from() {
    let mut wire = b"\x03com\x00\x03www\x03net\x00".to_vec();
    for limit in 6..=14 {
        let mut reader = Reader::new(&wire);
        (reader.pos, reader.limit) = (5, limit);
        assert_eq!(Name::parse(&mut reader).is_ok(), limit == 14, "{limit}");
    }
    wire.splice(9.., [0xC0, 0]);
    let mut reader = Reader::new(&wire);
    (reader.pos, reader.limit) = (5, 11);
    let name = Name::parse(&mut reader).unwrap();
    assert_eq!(
        (name.to_ascii_lower().as_str(), reader.pos),
        ("www.com", 11)
    );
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
fn a_pointer_that_does_not_lead_back_is_refused() {
    for buf in [&[0xC0, 0][..], &[0xC0, 2, 0]] {
        assert!(Name::parse(&mut Reader::new(buf)).is_err(), "{buf:?}");
    }
}

#[test]
fn root_name() {
    let n = Name::root();
    let mut w = Writer::new();
    n.encode(&mut w);
    assert_eq!(w.buf, vec![0]);
}

#[test]
fn a_thread_shares_one_root_name_and_no_other_thread_does() {
    let compressed = Name::parse(&mut Reader::new(&[0])).unwrap();
    let uncompressed = Name::parse_uncompressed(&mut Reader::new(&[0])).unwrap();
    let borrowed = Name::from_uncompressed_wire(&[0]).unwrap();
    let root = Name::root();
    for name in [&compressed, &uncompressed, &borrowed] {
        assert!(name.is_root());
        assert!(
            Arc::ptr_eq(&name.wire, &root.wire),
            "루트 이름마다 메모리를 할당합니다"
        );
    }
    let elsewhere = std::thread::spawn(Name::root).join().unwrap();
    assert!(
        elsewhere.is_root() && !Arc::ptr_eq(&elsewhere.wire, &root.wire),
        "여러 스레드가 루트 이름의 참조 카운트 하나에 함께 씁니다"
    );
}

#[test]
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

    assert!(matches!(lower.to_ascii_lower_name(), Cow::Borrowed(_)));
    assert!(matches!(mixed.to_ascii_lower_name(), Cow::Owned(_)));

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
fn names_compare_like_the_standard_library_does() {
    for (a, b) in (0..=u8::MAX).flat_map(|a| (0..=u8::MAX).map(move |b| (a, b))) {
        let (mut left, mut right) = ([b'a', 0xE1, 0, b'Z', b'@', b'[', a, 0x7F], [0; 8]);
        right.copy_from_slice(&left.to_ascii_uppercase());
        right[6] = b;
        assert_eq!(
            eq_ignore_case(&left, &right),
            a.eq_ignore_ascii_case(&b),
            "{a:#x} {b:#x}"
        );
        left.rotate_left(3);
        right.rotate_left(3);
        assert_eq!(eq_ignore_case(&left, &right), a.eq_ignore_ascii_case(&b));
    }
    for (a, b) in (0..40).flat_map(|a| (0..40).map(move |b| (a, b))) {
        assert_eq!(eq_ignore_case(&vec![b'a'; a], &vec![b'A'; b]), a == b);
    }
    let bytes: Vec<u8> = (0..40).map(|i| b'a' + i % 26).collect();
    for len in 0..bytes.len() {
        let name = &bytes[..len];
        assert!(eq_ignore_case(name, &name.to_ascii_uppercase()), "{len}");
        assert!(!eq_ignore_case(name, &bytes[..len + 1]), "{len}");
        assert!(!eq_ignore_case(&bytes[..len + 1], name), "{len}");
        for at in 0..len {
            let mut other = name.to_vec();
            other[at] = b'-';
            assert!(!eq_ignore_case(name, &other), "{len} {at}");
        }
    }
}

#[test]
fn two_names_share_the_longest_name_they_are_both_at_or_below() {
    for (left, right, shared) in [
        ("a.b.example", "a.b.example", "a.b.example"),
        ("x.a.b.example", "b.example", "b.example"),
        ("ab.example", "b.example", "example"),
        ("a.b.example", "a.c.example", "example"),
        ("example", "test", "."),
    ] {
        let key = |name: &str| Name::from_str(name).unwrap().canonical_key();
        let (left, right, shared) = (key(left), key(right), key(shared));
        assert_eq!(shared_suffix_len(&left, &right), shared.len());
        assert_eq!(shared_suffix_len(&right, &left), shared.len());
    }
}

#[test]
fn text_is_read_under_its_origin_unless_it_ends_in_a_dot() {
    let origin = Name::from_str("zone.test").unwrap();
    let under = |text: &str| {
        let name = Name::under(text, origin.as_uncompressed_wire());
        name.map(|name| name.to_string()).ok()
    };
    assert_eq!(under("a.b").as_deref(), Some("a.b.zone.test."));
    assert_eq!(under("a.b.").as_deref(), Some("a.b."));
    assert_eq!(under(r"a\.").as_deref(), Some(r"a\..zone.test."));
    assert_eq!(under("").as_deref(), Some("zone.test."));
    assert_eq!(under(".").as_deref(), Some("."));
    assert_eq!(under("a..b"), None);
    assert_eq!(under(&"x".repeat(64)), None);
    let longest = |last: usize| {
        let label = "x".repeat(63);
        [&label, &label, &label, &"x".repeat(last)[..]].join(".")
    };
    assert!(under(&longest(51)).is_some());
    assert_eq!(under(&longest(52)), None);
    assert!(Name::from_str(&longest(61)).is_ok());
    assert!(Name::from_str(&longest(62)).is_err());
}
