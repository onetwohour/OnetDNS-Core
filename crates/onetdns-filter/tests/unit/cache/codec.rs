use super::*;

/// Three one-byte elements followed by `bytes`.
fn decode_three(bytes: &[u8]) -> (Result<Vec<u8>, CacheError>, usize) {
    let mut payload = 3u32.to_le_bytes().to_vec();
    payload.extend_from_slice(bytes);
    let mut reads = 0;
    let decoded = decode_vec(&mut Decoder::new(payload.as_slice()), |r| {
        reads += 1;
        r.u8()
    });
    (decoded, reads)
}

#[test]
fn a_count_the_input_cannot_hold_fails_before_any_element_is_read() {
    let (decoded, reads) = decode_three(&[7, 7]);
    assert!(decoded.is_err());
    assert_eq!(reads, 0, "담을 수 없는 개수인데 원소를 읽었습니다");

    let (decoded, reads) = decode_three(&[7, 7, 7]);
    assert_eq!(
        decoded.unwrap(),
        [7, 7, 7],
        "남은 입력에 꼭 맞는 개수는 받아야 합니다"
    );
    assert_eq!(reads, 3);
}
