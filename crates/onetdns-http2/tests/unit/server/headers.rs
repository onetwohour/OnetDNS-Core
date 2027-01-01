use super::*;

use onetdns_core::memory::Holder;

use crate::media::{MAX_DNS_MESSAGE, MAX_ODOH_MESSAGE};
use crate::server::testing::owned_headers;

fn judged(headers: &Fields, body_len: usize) -> Result<Option<Media>, &'static str> {
    let lines = headers.iter().map(|(name, value)| Line::new(name, value));
    let content = lines.collect::<RequestHead>().content()?;
    content.check(body_len, true)?;
    Ok(content.media)
}

#[test]
fn a_head_past_a_dns_message_gives_its_room_back() {
    for (size, kept) in [(MAX_DNS_MESSAGE, MAX_DNS_MESSAGE), (MAX_DNS_MESSAGE + 1, 0)] {
        RequestHead::lend(|head| head.path = Vec::with_capacity(size));
        assert_eq!(RequestHead::lend(|head| head.held()), kept);
    }
}

#[test]
fn a_head_has_every_line_it_needs_and_none_twice() {
    let refusal = |lines: &[(&str, &str)]| {
        let lines = lines.iter();
        let lines = lines.map(|(name, value)| Line::new(name.as_bytes(), value.as_bytes()));
        lines.collect::<RequestHead>().content().err()
    };
    let head = [
        (":method", "POST"),
        (":scheme", "https"),
        (":path", "/dns-query"),
        (":authority", "dns.test"),
        ("host", "dns.test"),
        ("content-length", "3"),
        ("content-type", "application/dns-message"),
    ];
    assert_eq!(refusal(&head), None);
    for (at, line) in head.into_iter().enumerate() {
        let mut twice = head.to_vec();
        twice.insert(at, line);
        assert_eq!(refusal(&twice), Some("400"), "두 번 온 {}", line.0);
    }

    let without_host = [&head[..4], &head[5..]].concat();
    assert_eq!(refusal(&without_host), None);
    for at in 0..4 {
        let mut missing = without_host.clone();
        let (name, _) = missing.remove(at);
        assert_eq!(refusal(&missing), Some("400"), "오지 않은 {name}");
    }
    for at in 1..4 {
        let mut empty = without_host.clone();
        let name = empty[at].0;
        empty[at].1 = "";
        assert_eq!(refusal(&empty), Some("400"), "빈 {name}");
    }
}

#[test]
/// RFC 8484 names 415 for an unsupported type, on which a client may try another server.
fn doh_header_rejections_carry_the_matching_status() {
    let base: [(&[u8], &[u8]); 5] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
    ];
    assert!(judged(&owned_headers(&base), 3).is_ok());

    let mut wrong_type = base;
    wrong_type[4] = (b"content-type", b"text/plain");
    assert_eq!(
        judged(&owned_headers(&wrong_type), 3),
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
        judged(&owned_headers(&missing_type), 3),
        Err("415"),
        "형식을 아예 밝히지 않은 것도 이쪽이 받는 형식이 아닙니다"
    );

    let mut other_method = base;
    other_method[0] = (b":method", b"PUT");
    assert_eq!(
        judged(&owned_headers(&other_method), 3),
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
        judged(&owned_headers(&duplicate_type), 3),
        Err("400"),
        "겹친 헤더는 형식 문제가 아니라 요청이 어긋난 것입니다"
    );

    assert!(judged(&owned_headers(&base), MAX_DNS_MESSAGE).is_ok());
    let too_long = MAX_DNS_MESSAGE + 1;
    let mut declared = owned_headers(&base);
    declared.push(b"content-length", too_long.to_string().as_bytes());
    for headers in [owned_headers(&base), declared] {
        assert_eq!(
            judged(&headers, too_long),
            Err("413"),
            "DNS 메시지보다 긴 본문은 413 입니다"
        );
    }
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
    assert!(judged(&owned_headers(&valid), 3).is_ok());
    assert!(judged(&owned_headers(&valid), 2).is_err());

    let duplicate: [(&[u8], &[u8]); 7] = [
        (b":method", b"POST"),
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", b"3"),
    ];
    assert!(judged(&owned_headers(&duplicate), 3).is_err());

    let bad_order: [(&[u8], &[u8]); 6] = [
        (b"content-type", b"application/dns-message"),
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-length", b"3"),
    ];
    assert!(judged(&owned_headers(&bad_order), 3).is_err());

    for (name, value) in [
        (&b"bad\0name"[..], &b"value"[..]),
        (&b"x-test"[..], &b"bad\nvalue"[..]),
        (&b"x-test"[..], &b"trailing\t"[..]),
        (&b"te"[..], &b"gzip"[..]),
    ] {
        let mut headers = owned_headers(&valid);
        headers.push(name, value);
        assert!(judged(&headers, 3).is_err(), "{name:?}: {value:?}");
    }

    let mut bad_length = valid;
    bad_length[5].1 = &b"+3"[..];
    assert!(judged(&owned_headers(&bad_length), 3).is_err());

    let mut matching_host = owned_headers(&valid);
    matching_host.push(b"host", b"dns.test");
    assert!(judged(&matching_host, 3).is_ok());
    let mut other_host = owned_headers(&valid);
    other_host.push(b"host", b"other.test");
    assert!(judged(&other_host, 3).is_err());
}

#[test]
fn a_get_has_no_body_whatever_type_it_names() {
    for length in [None, Some(0)] {
        let content = Content::of(Method::Get, Some(Media::Dns), length).unwrap();
        assert_eq!((content.media, content.limit()), (None, 0));
    }
}

#[test]
fn a_body_may_be_as_long_as_its_type_allows() {
    for (media, most) in [
        (Media::Dns, MAX_DNS_MESSAGE),
        (Media::Oblivious, MAX_ODOH_MESSAGE),
        (Media::OhttpRequest, Holder::Connections.bytes()),
    ] {
        let refused = |length| Content::of(Method::Post, Some(media), Some(length)).err();
        assert_eq!(refused(most), None, "{media:?}");
        assert_eq!(refused(most + 1), Some("413"), "{media:?}");
    }
}
