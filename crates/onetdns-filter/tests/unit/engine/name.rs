use super::*;

fn key(name: &Name) -> Option<String> {
    NameKey::default()
        .normalize(name.labels())
        .map(str::to_string)
}

#[test]
/// A label holding a dot is one label: joined plainly, a.b+example and a+b+example would be
/// one name to every rule.
fn a_dot_inside_a_label_keeps_its_label() {
    let of = |name: &str| key(&Name::from_str(name).unwrap()).unwrap();
    assert_eq!(of("A\\.B.Example."), "a\\.b.example");
    assert_eq!(of("a.b.example"), "a.b.example");
    assert_eq!(of("a\\\\.b"), "a\\\\.b");
    assert_eq!(normalize_str("A\\046B.example."), "a\\.b.example");
    assert_eq!(normalize_str("*.Ads.Example."), "ads.example");

    assert_eq!(
        suffixes("a\\.b.example").collect::<Vec<_>>(),
        ["a\\.b.example", "example"]
    );
    assert_eq!(
        suffixes("a\\\\.b.example").collect::<Vec<_>>(),
        ["a\\\\.b.example", "b.example", "example"]
    );
    assert!(!covers("b.example", "a\\.b.example"));
    assert!(covers("b.example", "a\\\\.b.example"));
    assert!(covers("example", "a\\.b.example"));
}

#[test]
/// The longest names of each kind fit the key: escaped octets take two bytes, and octets that
/// are not UTF-8 take three.
fn the_longest_names_fit() {
    let longest = |octet: &str| {
        let label = |len| octet.repeat(len);
        let text = format!("{0}.{0}.{0}.{1}", label(63), label(61));
        let name = Name::from_str(&text).unwrap();
        assert_eq!(name.as_uncompressed_wire().len(), MAX_NAME_LEN);
        key(&name).unwrap()
    };
    assert_eq!(longest("\\.").len(), 2 * 250 + 3);
    let replaced = longest("\\255");
    assert_eq!(replaced.len(), 3 * 250 + 3);
    assert_eq!(
        replaced.split('.').next(),
        Some("\u{FFFD}".repeat(63).as_str())
    );
}

#[test]
/// What is not UTF-8 is replaced as `String::from_utf8_lossy` replaces it, so a rule and a
/// query for the same name meet on the same key.
fn bytes_that_are_not_utf8_are_replaced_as_lossy_conversion_does() {
    for wire in [
        &b"\x03a\xffb\x07example\x00"[..],
        b"\x02\xc3\xa9\x01\xc3\x00",
        b"\x04\xe2\x82\xac\x2e\x03\xf0\x9f\x98\x00",
        b"\x03A\x80B\x00",
    ] {
        let name = Name::from_uncompressed_wire(wire).unwrap();
        let mut joined = Vec::new();
        for label in name.labels() {
            if !joined.is_empty() {
                joined.push(b'.');
            }
            for &b in label {
                if b == b'.' || b == b'\\' {
                    joined.push(b'\\');
                }
                joined.push(b.to_ascii_lowercase());
            }
        }
        assert_eq!(
            key(&name).unwrap(),
            String::from_utf8_lossy(&joined),
            "{wire:?}"
        );
    }
}
