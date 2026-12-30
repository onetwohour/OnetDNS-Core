use super::*;
use crate::server::testing::base64url_encode;

#[test]
fn doh_path_takes_the_token() {
    assert_eq!(match_doh_path(b"/dns-query", "/dns-query"), Some(None));
    assert_eq!(match_doh_path(b"/", "/dns-query"), Some(None));
    assert_eq!(
        match_doh_path(b"/dns-query/0123abcd", "/dns-query"),
        Some(Some("0123abcd"))
    );

    assert_eq!(
        match_doh_path(b"/dns-query/0123abcd/extra", "/dns-query"),
        Some(Some("0123abcd"))
    );

    let token = Some(Some("0123abcd"));
    assert_eq!(match_doh_path(b"/q/0123abcd?dns=AAAB", "/q"), token);
    assert_eq!(match_doh_path(b"/q?token=0123abcd", "/q"), Some(None));
    assert_eq!(match_doh_path(b"/?token=0123abcd", "/q"), Some(None));

    assert_eq!(match_doh_path(b"/other", "/dns-query"), None);
    assert_eq!(match_doh_path(b"/dns-querX/x", "/dns-query"), None);

    assert_eq!(match_doh_path(b"/dns-query/", "/dns-query"), None);
}

#[test]
fn base64url_roundtrip() {
    let data = vec![0u8, 1, 2, 250, 255, 128, 64];
    let enc = base64url_encode(&data);
    assert_eq!(base64url_decode(enc.as_bytes()).unwrap(), data);
    assert_eq!(base64url_decode(b"YWJj").unwrap(), b"abc");
    assert_eq!(base64url_decode(b"YQ").unwrap(), b"a");
    assert_eq!(base64url_decode(b"-_8").unwrap(), [0xfb, 0xff]);
    assert!(base64url_decode(b"YQ==").is_none());
    assert!(base64url_decode(b"A").is_none());
    assert!(base64url_decode(b"YR").is_none());
}
