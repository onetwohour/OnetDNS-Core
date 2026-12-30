use super::*;

#[test]
fn lines_come_back_in_order_with_their_sizes() {
    let mut fields = Fields::default();
    fields.push(b":method", b"POST");
    fields.push(b"accept", b"");
    fields.push(b"", b"x");
    let expected: [(&[u8], &[u8]); 3] = [(b":method", b"POST"), (b"accept", b""), (b"", b"x")];
    assert_eq!(fields.iter().collect::<Vec<_>>(), expected);
    assert_eq!(fields.iter().next_back(), fields.last());
    assert_eq!(fields.get(b"accept"), Some(b"".as_slice()));
    assert_eq!(fields.get(b"content-type"), None);
    assert_eq!(fields.list_size(), 7 + 4 + 6 + 1 + 3 * 32);
    fields.clear();
    assert!(fields.is_empty() && fields.list_size() == 0);
}

#[test]
fn a_huffman_string_that_does_not_decode_leaves_the_list_as_it_was() {
    let mut fields: Fields = [(b"a".as_slice(), b"b".as_slice())].into_iter().collect();
    let before = fields.clone();
    let mut www = Vec::new();
    huffman::encode(&mut www, b"www.example.com");
    assert!(fields
        .push_coded(Coded::Huffman(&www), Coded::Huffman(&[0x00]))
        .is_none());
    assert_eq!(fields, before, "실패한 줄이 목록에 남으면 안 됩니다");
    fields
        .push_coded(Coded::Plain(b"host"), Coded::Huffman(&www))
        .unwrap();
    assert_eq!(fields.get(b"host"), Some(b"www.example.com".as_slice()));
}
