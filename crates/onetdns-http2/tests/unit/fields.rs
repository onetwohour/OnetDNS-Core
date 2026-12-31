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
