use super::*;
use crate::Name;

fn key(name: &str) -> Vec<u8> {
    Name::from_str(name).unwrap().canonical_key()
}

fn wire(name: &str) -> Vec<u8> {
    Name::from_str(name)
        .unwrap()
        .as_uncompressed_wire()
        .to_vec()
}

fn map(names: &[&str]) -> SuffixMap<usize> {
    SuffixMap::new(names.iter().map(|name| key(name)).zip(0..).collect()).unwrap()
}

#[test]
fn the_longest_configured_suffix_wins_on_label_boundaries_in_any_case() {
    let map = map(&["example", "a.Example", "deep.b.example"]);
    let longest = |name: &str| map.longest(&wire(name)).copied();
    assert_eq!(longest("x.A.example"), Some(1));
    assert_eq!(longest("a.example"), Some(1));
    assert_eq!(
        longest("b.example"),
        Some(0),
        "설정한 이름의 접미사일 뿐이면 더 짧은 이름이 맞습니다"
    );
    assert_eq!(longest("x.deep.B.example"), Some(2));
    assert_eq!(longest("ba.example"), Some(0));
    assert_eq!(longest("example.org"), None);
    assert_eq!(longest("org"), None);
    let dotted = Name::from_labels(vec![b"x.a".to_vec(), b"example".to_vec()]).unwrap();
    assert_eq!(
        map.longest(dotted.as_uncompressed_wire()).copied(),
        Some(0),
        "레이블 안의 점은 레이블 경계가 아닙니다"
    );
    assert_eq!(
        map.longest(b"\x01a\x07example"),
        None,
        "루트로 끝나지 않으면 이름이 아닙니다"
    );

    assert!(map.any(&wire("x.a.example")));
    assert!(!map.any(&wire("example.org")));
}

#[test]
fn the_root_backs_every_name() {
    let map = map(&["a.example", "."]);
    assert_eq!(map.longest(&wire("other.test")).copied(), Some(1));
    assert_eq!(map.longest(&wire("x.a.example")).copied(), Some(0));
    assert!(map.any(&wire("other.test")));
    assert_eq!(
        map.longest(b"a").copied(),
        None,
        "이름이 아니면 루트도 맞지 않습니다"
    );
}

#[test]
fn a_name_given_twice_is_reported() {
    let entries = |names: &[&str]| names.iter().map(|name| (key(name), ())).collect();
    assert_eq!(
        SuffixMap::new(entries(&["a.example", "b.example", "A.example."])).err(),
        Some(SuffixMapError::Duplicate(2))
    );
    assert_eq!(
        SuffixMap::new(entries(&[".", "x", "."])).err(),
        Some(SuffixMapError::Duplicate(2))
    );
    assert!(
        SuffixMap::new(entries(&["x.a.example", "a.example"])).is_ok(),
        "다른 이름의 접미사를 따로 설정하는 것은 중복이 아닙니다"
    );
}

#[test]
fn a_set_covers_its_names_and_what_is_under_them() {
    let set = SuffixSet::new([key("a.example"), key("b.test"), key("A.example.")]).unwrap();
    for (name, covered) in [
        ("a.example", true),
        ("x.y.A.Example", true),
        ("ba.example", false),
        ("example", false),
        (".", false),
    ] {
        assert_eq!(set.covers(&wire(name)), covered, "{name}");
    }
    let everything = SuffixSet::new([key(".")]).unwrap();
    let nothing = SuffixSet::new([]).unwrap();
    for name in [".", "a.example"] {
        assert!(everything.covers(&wire(name)), "{name}");
        assert!(!nothing.covers(&wire(name)), "{name}");
    }
}

#[test]
fn raw_octets_and_their_replacement_stay_apart() {
    let map = map(&["\u{fffd}"]);
    assert!(map.any(&wire("\u{fffd}")));
    let raw = Name::from_labels(vec![vec![0xff]]).unwrap();
    assert!(!map.any(raw.as_uncompressed_wire()));
}

#[test]
fn labels_hash_the_same_whichever_way_they_are_read() {
    let map = map(&["a.b", "long-label-name.example"]);
    assert!(
        map.any(&wire("0123456789.A.b")),
        "짧은 키와 긴 질의는 레이블을 다른 방법으로 읽어도 같은 해시를 내야 합니다"
    );
    assert!(map.any(&wire("x.LONG-label-name.example")));
    assert!(!map.any(&wire("x.long-label-nam.example")));
}

#[test]
fn many_names_sharing_suffixes_all_stay_findable() {
    let names: Vec<String> = (0..2000)
        .map(|i| format!("n{i}.zone{}.example", i % 7))
        .collect();
    let map = SuffixMap::new(names.iter().map(|name| key(name)).zip(0..).collect()).unwrap();
    for i in 0..2000 {
        assert_eq!(
            map.longest(&wire(&format!("www.n{i}.zone{}.example", i % 7))),
            Some(&i)
        );
        assert!(!map.any(&wire(&format!("n{i}.zone{}.example", (i + 1) % 7))));
    }
    assert!(
        !map.any(&wire("zone1.example")),
        "설정한 이름의 접미사일 뿐인 이름은 대상이 아닙니다"
    );
}

#[test]
fn eight_bytes_lowercase_like_one() {
    for byte in 0..=u8::MAX {
        let lane = |b: u8| u64::from_le_bytes([b, b'Q', 0x80 | b, b'a', b, 63, b'Z', b]);
        assert_eq!(
            lower_word(lane(byte)),
            u64::from_le_bytes(lane(byte).to_le_bytes().map(|b| b.to_ascii_lowercase())),
            "{byte:#04x}"
        );
    }
}
