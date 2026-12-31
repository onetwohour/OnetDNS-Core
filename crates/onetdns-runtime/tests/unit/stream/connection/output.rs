use super::*;

#[test]
fn a_write_goes_on_where_the_last_one_stopped() {
    let (mut landed, mut out) = (b"another's".to_vec(), Output::default());
    out.extend(&mut landed, |out| out.extend_from_slice(b"answer"));
    let mut sent = Vec::new();
    for _ in 0..3 {
        assert!(!out.is_empty());
        let count = out.send(&landed, |left| {
            sent.extend_from_slice(&left[..2]);
            Ok(2)
        });
        assert_eq!(count.unwrap(), 2);
        landed.clear();
    }
    assert!(out.is_empty() && out.held() == 0);
    assert_eq!(sent, b"answer");
}
