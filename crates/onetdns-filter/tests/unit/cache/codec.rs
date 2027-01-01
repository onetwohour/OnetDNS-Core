use super::*;

fn decode_three(bytes: &[u8]) -> (Result<Vec<u8>, CacheError>, usize) {
    let mut payload = 3u32.to_le_bytes().to_vec();
    payload.extend_from_slice(bytes);
    let mut reads = 0;
    let decoded = decode_vec(&mut Decoder::new(payload.as_slice(), payload.len()), |r| {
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

#[test]
fn a_name_or_record_is_read_only_as_long_as_it_says() {
    let read = |blob: &[u8], rtype: Option<u16>| {
        let mut payload = rtype.map_or(Vec::new(), |rtype| rtype.to_le_bytes().to_vec());
        payload.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        payload.extend_from_slice(blob);
        let mut decoder = Decoder::new(payload.as_slice(), payload.len());
        match rtype {
            Some(_) => decode_rdata(&mut decoder).is_ok(),
            None => decode_name(&mut decoder).is_ok(),
        }
    };
    let address = Some(RecordType::A.0);
    assert!(read(&[192, 0, 2, 1], address) && read(&[1, b'a', 0], None));
    assert!(!read(&[192, 0, 2, 1, 0], address));
    assert!(!read(&[1, b'a', 0, 0], None));
}
