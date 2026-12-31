use super::*;

const VECTORS: [(&[u8], &str); 8] = [
    (b"", ""),
    (b"f", "Zg=="),
    (b"fo", "Zm8="),
    (b"foo", "Zm9v"),
    (b"foob", "Zm9vYg=="),
    (b"fooba", "Zm9vYmE="),
    (b"foobar", "Zm9vYmFy"),
    (&[0xfb, 0xff], "+/8="),
];

#[test]
fn both_alphabets_write_and_read_every_length() {
    for (bytes, text) in VECTORS {
        assert_eq!(to_base64(bytes), text);
        assert_eq!(from_base64(text).as_deref(), Some(bytes), "{text}");
        let unpadded = text.trim_end_matches('=');
        assert_eq!(from_base64(unpadded).as_deref(), Some(bytes), "{text}");
        let url = unpadded.replace('+', "-").replace('/', "_");
        assert_eq!(to_base64url(bytes), url);
        assert_eq!(from_base64url(&url).as_deref(), Some(bytes), "{url}");
    }
    let every: Vec<u8> = (0..=255).collect();
    assert_eq!(from_base64(to_base64(&every)), Some(every.clone()));
    assert_eq!(from_base64url(to_base64url(&every)), Some(every));
}

#[test]
fn only_the_standard_alphabet_takes_whitespace_and_padding() {
    assert_eq!(from_base64(" Zm\r\n9v\tYg = =\n").unwrap(), b"foob");
    for text in ["Zg==", "Zm 9v", "Zm9v\n"] {
        assert_eq!(from_base64url(text), None, "{text:?}");
    }
}

#[test]
fn a_text_that_no_bytes_spell_is_refused() {
    for text in [
        "Z",
        "Zm9vY",
        "Zh==",
        "Zm9=",
        "Zg==Zg==",
        "=Zg",
        "Z*==",
        "Zm9v\u{e9}",
    ] {
        assert_eq!(from_base64(text), None, "{text:?}");
    }
    for text in ["Z", "Zh", "Zm9vY", "+_8", "-/8"] {
        assert_eq!(from_base64url(text), None, "{text:?}");
    }
}

#[test]
fn parts_are_read_as_one_text_without_growing_twice() {
    let text = to_base64(b"twenty octets of key");
    for at in 0..=text.len() {
        let (left, right) = text.split_at(at);
        let mut out = b"head".to_vec();
        read_base64(&[left, right], &mut out).unwrap();
        assert_eq!(out, b"headtwenty octets of key");
    }
    let mut out = Vec::new();
    read_base64(&[text], &mut out).unwrap();
    assert!(
        out.capacity() < 32,
        "두 배씩 늘리면 앞부분의 사본이 남습니다"
    );
}
