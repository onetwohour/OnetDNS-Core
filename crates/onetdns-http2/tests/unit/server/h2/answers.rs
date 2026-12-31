use super::*;
use crate::hpack::Decoder;
use crate::Fields;

fn answer(answers: &mut Answers, len: usize, max_age: u32) -> Vec<u8> {
    let mut out = Vec::new();
    answers.dns(&mut out, len, max_age);
    assert!(out.len() <= Answers::MAX_DNS, "{} bytes", out.len());
    out
}

fn expected(len: usize, max_age: u32) -> Fields {
    let (age, len) = (format!("private, max-age={max_age}"), len.to_string());
    let lines: [(&[u8], &[u8]); 4] = [
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
        (b"cache-control", age.as_bytes()),
        (b"content-length", len.as_bytes()),
    ];
    lines.into_iter().collect()
}

#[test]
fn a_client_reads_the_same_head_whatever_its_table_holds() {
    let mut answers = Answers::default();
    let mut client = Decoder::new(4096);
    let mut sizes = Vec::new();
    let table = TYPE_SIZE as u32;
    for limit in [
        None,
        None,
        Some(table),
        None,
        Some(table - 1),
        None,
        Some(4096),
    ] {
        if let Some(limit) = limit {
            answers.limit(limit);
        }
        for (len, max_age) in [(17, 0), (65_535, u32::MAX)] {
            let head = answer(&mut answers, len, max_age);
            assert_eq!(client.decoded(&head).unwrap(), expected(len, max_age));
        }
        sizes.push(answer(&mut answers, 17, 0).len());
    }
    let known = sizes[0];
    assert_eq!(sizes[..4], [known; 4], "표에 남은 줄을 다시 적었습니다");
    assert!(sizes[4..].iter().all(|&size| size > known));
}

#[test]
fn a_table_that_shrinks_and_grows_at_once_has_lost_the_line() {
    let mut answers = Answers::default();
    let mut client = Decoder::new(4096);
    client.decoded(&answer(&mut answers, 1, 1)).unwrap();
    answers.limit(0);
    answers.limit(4096);
    let head = answer(&mut answers, 1, 1);
    assert_eq!(head[0], 0x20, "줄어든 표를 알리지 않았습니다");
    assert_eq!(client.decoded(&head).unwrap(), expected(1, 1));
}
