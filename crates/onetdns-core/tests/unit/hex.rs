use super::*;

#[test]
fn every_byte_is_two_lowercase_digits() {
    assert_eq!(to_hex(&[]), "");
    assert_eq!(to_hex(&[0x00, 0x1f, 0xa0, 0xff]), "001fa0ff");
    let mut out = "mac:".to_string();
    push_hex(&mut out, &[0x0a, 0xbc]);
    assert_eq!(out, "mac:0abc");
    let every: Vec<u8> = (0..=255).collect();
    let text = to_hex(&every);
    for (byte, pair) in every.iter().zip(text.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).unwrap();
        assert_eq!(u8::from_str_radix(pair, 16), Ok(*byte));
        assert_eq!(pair, pair.to_ascii_lowercase());
    }
    assert_eq!(from_hex(&text), Some(every));
}

#[test]
fn reading_takes_digits_of_either_case_and_nothing_else() {
    assert_eq!(from_hex(""), Some(Vec::new()));
    assert_eq!(from_hex("001FA0ff"), Some(vec![0x00, 0x1f, 0xa0, 0xff]));
    assert_eq!(from_hex_array::<2>("aBcD"), Some([0xab, 0xcd]));
    for bad in ["0", "fff", "zz", "+f", "-1", " f", "0x", "€a", "€€", "a€"] {
        assert_eq!(from_hex(bad), None, "{bad:?}");
    }
    assert_eq!(from_hex_array::<2>("abc"), None);
    assert_eq!(from_hex_array::<2>("abcdef"), None);
    assert_eq!(from_lower_hex_array::<2>("abcd"), Some([0xab, 0xcd]));
    assert_eq!(from_lower_hex_array::<2>("aBcd"), None);
}
