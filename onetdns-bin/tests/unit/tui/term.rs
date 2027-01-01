use super::*;

fn read(bytes: &[u8]) -> (Vec<Key>, usize) {
    let mut keys = Vec::new();
    let used = parse_keys(bytes, &mut keys);
    (keys, used)
}

#[test]
fn arrows_and_paging_decode_in_both_cursor_modes() {
    let input = b"\x1b[A\x1bOB\x1b[5~\x1b[6~\x1b[H\x1b[4~q";
    let keys = [
        Key::Up,
        Key::Down,
        Key::PageUp,
        Key::PageDown,
        Key::Home,
        Key::End,
        Key::Char('q'),
    ];
    assert_eq!(read(input), (keys.into(), input.len()));
}

#[test]
fn unknown_or_cut_sequences_drop_without_eating_keys() {
    assert_eq!(read(b"\x1b[1;5Cp"), (vec![Key::Char('p')], 7));
    assert_eq!(read(b"\x1b"), (vec![], 0));
    assert_eq!(read(b"\x1b[12"), (vec![], 0));
    assert_eq!(read(b"\x1bq"), (vec![Key::Char('q')], 2));
    assert_eq!(read("é\x03".as_bytes()), (vec![Key::Interrupt], 3));
}

#[test]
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
