use super::*;

#[test]
fn a_name_is_a_token() {
    let taken: Vec<u8> = (0..=255).filter(|&byte| is_token(&[byte])).collect();
    let token = b"!#$%&'*+-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ^_`abcdefghijklmnopqrstuvwxyz|~";
    assert_eq!(taken, token);
    assert!(is_token(token));
    for refused in [b"".as_slice(), b"Accept ", b" Accept", b"Ac\0cept"] {
        assert!(!is_token(refused), "{refused:?}");
    }
}

#[test]
fn a_value_holds_no_control_character_but_a_tab() {
    let refused: Vec<u8> = (0..=255).filter(|&byte| !is_field_value(&[byte])).collect();
    let controls: Vec<u8> = (0..=8).chain(10..=31).chain([127]).collect();
    assert_eq!(refused, controls);
    assert!(is_field_value(b""));
    assert!(!is_field_value(b"a\r\nX-Injected: b"));
}
