use super::*;

const TWO: &str = "사람이 읽는 설명 - 블록 밖의 글은 무시한다\n\
    -----BEGIN CERTIFICATE-----\nZm9v\nYmFy\n-----END CERTIFICATE-----\n\
    -----BEGIN PRIVATE KEY-----\nc2Vj\n-----END PRIVATE KEY-----\n\
    -----BEGIN CERTIFICATE-----\r\nZg==\r\n-----END CERTIFICATE-----\r\n";

fn read(pem: &str) -> Vec<Option<Vec<u8>>> {
    certificates(pem.as_bytes()).collect()
}

#[test]
fn blocks_are_read_by_their_label() {
    assert_eq!(read(TWO), [Some(b"foobar".to_vec()), Some(b"f".to_vec())]);
    let key = |label| private_key(TWO.as_bytes(), label);
    assert_eq!(**key("PRIVATE KEY").unwrap(), *b"sec");
    assert!(key("EC PRIVATE KEY").is_none());
    assert!(read("").is_empty());
    assert!(read("-----BEGIN CERTIFICATE REQUEST-----\nZg==\n").is_empty());
}

#[test]
fn a_broken_block_is_told_apart_from_none() {
    for broken in [
        "-----BEGIN CERTIFICATE-----\nZg==\n",
        "-----BEGIN CERTIFICATE-----\nZ!==\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nZg==\n-----END PRIVATE KEY-----\n",
        "-----BEGIN CERTIFICATE-----",
    ] {
        assert_eq!(read(broken), [None], "{broken}");
        let with_more = format!("{broken}\n{TWO}");
        let whole = read(&with_more).into_iter().flatten().count();
        assert_eq!(whole, 2, "{broken}");
    }
}

#[test]
fn what_is_written_reads_back() {
    for len in [0, 1, 47, 48, 49, 96, 1000] {
        let der: Vec<u8> = (0..len).map(|byte| byte as u8).collect();
        let text = encode("CERTIFICATE", &der);
        assert_eq!(
            text.len(),
            text.capacity(),
            "{len}바이트에서 다시 할당했습니다"
        );
        assert!(text.lines().all(|line| line.len() <= 64), "{text}");
        assert_eq!(read(&text), [Some(der)]);
    }
    assert_eq!(
        encode("PRIVATE KEY", b"sec"),
        "-----BEGIN PRIVATE KEY-----\nc2Vj\n-----END PRIVATE KEY-----\n"
    );
}
