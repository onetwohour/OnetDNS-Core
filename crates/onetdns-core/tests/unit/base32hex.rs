use super::*;

#[test]
fn rfc_4648_vectors_round_trip() {
    for (data, text) in [
        ("", ""),
        ("f", "co"),
        ("fo", "cpng"),
        ("foo", "cpnmu"),
        ("foob", "cpnmuog"),
        ("fooba", "cpnmuoj1"),
        ("foobar", "cpnmuoj1e8"),
    ] {
        assert_eq!(to_base32hex(data.as_bytes()), text);
        assert_eq!(
            from_base32hex(text.as_bytes()).as_deref(),
            Some(data.as_bytes())
        );
        assert_eq!(
            from_base32hex(text.to_ascii_uppercase().as_bytes()).as_deref(),
            Some(data.as_bytes()),
            "대문자도 같은 값으로 풀어야 합니다"
        );
    }
}

#[test]
/// Otherwise one hash would have several spellings.
fn every_byte_string_has_one_spelling() {
    assert_eq!(from_base32hex(b"00"), Some(vec![0]));
    assert_eq!(from_base32hex(b"0"), None, "5비트가 남는 길이");
    assert_eq!(from_base32hex(b"01"), None, "남는 비트가 0이 아님");
    assert_eq!(from_base32hex(b"co======"), None, "패딩");
    assert_eq!(from_base32hex(b"cw"), None, "알파벳 밖의 글자");
}

#[test]
fn an_array_takes_exactly_its_length() {
    let hash = [0xa5; 20];
    let text = to_base32hex(&hash);
    assert_eq!(text.len(), 32);
    assert_eq!(from_base32hex_array::<20>(text.as_bytes()), Some(hash));
    assert_eq!(from_base32hex_array::<20>(&text.as_bytes()[..31]), None);
    assert_eq!(
        from_base32hex_array::<20>(format!("{text}0").as_bytes()),
        None
    );
    assert_eq!(
        from_base32hex_array::<20>(format!("{text}00").as_bytes()),
        None
    );
}
