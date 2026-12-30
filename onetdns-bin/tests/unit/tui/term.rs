use super::*;

fn keys(bytes: &[u8]) -> Vec<Key> {
    let mut keys = Vec::new();
    parse_keys(bytes, &mut keys);
    keys
}

#[test]
fn arrows_and_paging_decode_in_both_cursor_modes() {
    assert_eq!(
        keys(b"\x1b[A\x1bOB\x1b[5~\x1b[6~\x1b[H\x1b[4~q"),
        [
            Key::Up,
            Key::Down,
            Key::PageUp,
            Key::PageDown,
            Key::Home,
            Key::End,
            Key::Char('q')
        ]
    );
}

#[test]
fn unknown_or_cut_sequences_drop_without_eating_keys() {
    assert_eq!(keys(b"\x1b[1;5Cp"), [Key::Char('p')]);
    assert_eq!(keys(b"\x1b"), []);
    assert_eq!(keys(b"\x1b[12"), []);
    assert_eq!(keys(b"\x1bq"), [Key::Char('q')]);
    assert_eq!(keys("é\x03".as_bytes()), [Key::Interrupt]);
}

#[test]
/// A read can end inside a sequence; the next one brings the rest.
fn a_sequence_split_across_reads_is_one_key() {
    let input = b"\x1b[5~\x1bOA";
    for cut in 1..input.len() {
        let mut keys = Vec::new();
        let used = parse_keys(&input[..cut], &mut keys);
        let mut rest = input[used..cut].to_vec();
        rest.extend_from_slice(&input[cut..]);
        assert_eq!(parse_keys(&rest, &mut keys), rest.len(), "cut at {cut}");
        assert_eq!(keys, [Key::PageUp, Key::Up], "cut at {cut}");
    }
}
