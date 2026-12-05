use super::*;
use crate::server::testing::owned_headers;

#[test]
/// Each rejection gets the status that matches its reason, the same on both transports. RFC
/// 8484 names 415 for an unsupported type, and a client seeing it may move to another server.
///
/// A missing content-type is 415 too: RFC 9110 lets it be read as application/octet-stream,
/// which this server does not accept either.
///
/// A duplicated content-type is 400, not 415: it lets a front end and this server read the same
/// bytes differently, which is not a type problem.
fn doh_header_rejections_carry_the_matching_status() {
    let base: [(&[u8], &[u8]); 5] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
    ];
    assert!(valid_doh_request_headers(&owned_headers(&base), 3).is_ok());

    let mut wrong_type = base;
    wrong_type[4] = (b"content-type", b"text/plain");
    assert_eq!(
        valid_doh_request_headers(&owned_headers(&wrong_type), 3),
        Err("415"),
        "다룰 수 없는 형식은 415 입니다"
    );

    let missing_type: [(&[u8], &[u8]); 4] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
    ];
    assert_eq!(
        valid_doh_request_headers(&owned_headers(&missing_type), 3),
        Err("415"),
        "형식을 아예 밝히지 않은 것도 이쪽이 받는 형식이 아닙니다"
    );

    let mut other_method = base;
    other_method[0] = (b":method", b"PUT");
    assert_eq!(
        valid_doh_request_headers(&owned_headers(&other_method), 3),
        Err("405"),
        "이 자원이 받지 않는 메서드는 405 입니다"
    );

    let duplicate_type: [(&[u8], &[u8]); 6] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
        (b"content-type", b"text/plain"),
    ];
    assert_eq!(
        valid_doh_request_headers(&owned_headers(&duplicate_type), 3),
        Err("400"),
        "겹친 헤더는 형식 문제가 아니라 요청이 어긋난 것입니다"
    );
}

#[test]
fn doh_headers_reject_duplicates_bad_order_and_body_length_mismatch() {
    let valid: [(&[u8], &[u8]); 6] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", b"3"),
    ];
    assert!(valid_doh_request_headers(&owned_headers(&valid), 3).is_ok());
    assert!(valid_doh_request_headers(&owned_headers(&valid), 2).is_err());

    let duplicate: [(&[u8], &[u8]); 7] = [
        (b":method", b"POST"),
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", b"3"),
    ];
    assert!(valid_doh_request_headers(&owned_headers(&duplicate), 3).is_err());

    let bad_order: [(&[u8], &[u8]); 6] = [
        (b"content-type", b"application/dns-message"),
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-length", b"3"),
    ];
    assert!(valid_doh_request_headers(&owned_headers(&bad_order), 3).is_err());

    for (name, value) in [
        (&b"bad\0name"[..], &b"value"[..]),
        (&b"x-test"[..], &b"bad\nvalue"[..]),
        (&b"x-test"[..], &b"trailing\t"[..]),
        (&b"te"[..], &b"gzip"[..]),
    ] {
        let mut headers = owned_headers(&valid);
        headers.push((name.to_vec(), value.to_vec()));
        assert!(
            valid_doh_request_headers(&headers, 3).is_err(),
            "{name:?}: {value:?}"
        );
    }

    let mut bad_length = owned_headers(&valid);
    bad_length
        .iter_mut()
        .find(|(name, _)| name == b"content-length")
        .unwrap()
        .1 = b"+3".to_vec();
    assert!(valid_doh_request_headers(&bad_length, 3).is_err());

    let mut matching_host = owned_headers(&valid);
    matching_host.push((b"host".to_vec(), b"dns.test".to_vec()));
    assert!(valid_doh_request_headers(&matching_host, 3).is_ok());
    matching_host.last_mut().unwrap().1 = b"other.test".to_vec();
    assert!(valid_doh_request_headers(&matching_host, 3).is_err());
}
