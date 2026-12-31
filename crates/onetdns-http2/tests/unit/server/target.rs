use super::*;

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
fn a_get_carries_its_query_in_unpadded_base64url() {
    let mut into = b"stale".to_vec();
    let query = get_dns_param(b"/q?a=1&dns=-_8", &mut into);
    assert_eq!(query, Some([0xfb, 0xff].as_slice()));
    for path in ["/q", "/q?dns=", "/q?dns=-_8=", "/q?dns=+/8", "/q?other=-_8"] {
        assert_eq!(get_dns_param(path.as_bytes(), &mut into), None, "{path}");
    }
}
