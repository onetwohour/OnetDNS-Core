use super::*;

#[test]
fn an_id_of_any_length_quic_allows_is_kept_whole() {
    let id: Vec<u8> = (1..=21).collect();
    for len in 0..=MAX_CID_LEN {
        assert_eq!(&*Cid::new(&id[..len]).unwrap(), &id[..len]);
    }
    assert_eq!(Cid::new(&id), None);
}

#[test]
fn ids_that_differ_only_in_length_differ() {
    assert_ne!(Cid::new(&[7]), Cid::new(&[7, 0]));
}
