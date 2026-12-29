use super::*;
use crate::h3::encode_frame;
use crate::h3::testing::{encoded_headers, fresh};

/// The head of a DNS POST with a body of `len` bytes.
fn post_head(len: usize) -> Vec<u8> {
    let len = len.to_string();
    encoded_headers(&[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"h"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", len.as_bytes()),
    ])
}

#[test]
fn extract_post_request() {
    let dns = b"\x12\x34 fake dns query";
    let mut buf = Vec::new();
    encode_frame(&mut buf, FRAME_HEADERS, &post_head(dns.len()));
    encode_frame(&mut buf, FRAME_DATA, dns);
    let mut dec = Fields::default();
    match extract_dns_request(&mut dec, usize::MAX, 0, &buf) {
        Extracted::Done(q) => {
            assert_eq!((q.wire(), q.path()), (&dns[..], &b"/dns-query"[..]));
            assert_eq!(
                q.held(),
                dns.len() + q.path().len(),
                "요청이 질의와 경로보다 많이 쥡니다"
            );
        }
        _ => panic!("정적 요청 추출 실패"),
    }
}

#[test]
fn a_header_list_past_the_limit_is_unpaid_and_the_trailers_still_checked() {
    let dns = b"\x12\x34 query";
    let mut buf = Vec::new();
    encode_frame(&mut buf, FRAME_HEADERS, &post_head(dns.len()));
    encode_frame(&mut buf, FRAME_DATA, dns);
    let mut whole = Fields::default();
    assert_eq!(
        outcome(extract_dns_request(&mut whole, usize::MAX, 0, &buf)),
        "done"
    );
    let needed = whole.retained_bytes();
    let mut head = Fields::default();
    assert_eq!(
        outcome(extract_dns_request(&mut head, needed, 0, &buf)),
        "done"
    );
    assert_eq!(
        outcome(extract_dns_request(&mut head, needed - 1, 0, &buf)),
        "unpaid"
    );
    assert!(head.is_empty(), "치르지 못한 헤더 목록이 남았습니다");

    let mut broken_trailers = buf.clone();
    encode_frame(&mut broken_trailers, FRAME_HEADERS, &[0x00, 0x00, 0x80]);
    assert_eq!(
        outcome(extract_dns_request(&mut head, 0, 0, &broken_trailers)),
        "DecompressionFailed"
    );
}

#[test]
fn a_dns_body_past_the_largest_message_is_too_large() {
    for (len, expected) in [(MAX_DNS_MESSAGE, "done"), (MAX_DNS_MESSAGE + 1, "413")] {
        let mut buf = Vec::new();
        encode_frame(&mut buf, FRAME_HEADERS, &post_head(len));
        encode_frame(&mut buf, FRAME_DATA, &vec![0; len]);
        assert_eq!(
            outcome(extract_dns_request(
                &mut Fields::default(),
                usize::MAX,
                0,
                &buf
            )),
            expected,
            "{len} 바이트 본문"
        );
    }
}

#[test]
fn grease_before_headers_is_ignored() {
    /// A reserved type that must be ignored.
    const GREASE_FRAME: u64 = 0x21;
    let dns = b"\x12\x34dns";

    let mut request = Vec::new();
    encode_frame(&mut request, GREASE_FRAME, b"GREASE is the word");
    encode_frame(&mut request, FRAME_HEADERS, &post_head(dns.len()));
    encode_frame(&mut request, FRAME_DATA, dns);
    let mut request_decoder = Fields::default();
    assert!(matches!(
        extract_dns_request(&mut request_decoder, usize::MAX, 0, &request),
        Extracted::Done(request) if request.wire() == dns
    ));

    let mut response = Vec::new();
    encode_frame(&mut response, GREASE_FRAME, b"GREASE is the word");
    encode_frame(
        &mut response,
        FRAME_HEADERS,
        &encoded_headers(&[
            (b":status", b"200"),
            (b"content-type", b"application/dns-message"),
        ]),
    );
    encode_frame(&mut response, FRAME_DATA, dns);
    let mut response_decoder = Fields::default();
    assert!(matches!(
        extract_dns_response(&mut response_decoder, response),
        Extracted::Done(H3Response::Dns { body, .. }) if body == dns
    ));
}

#[test]
fn get_carries_the_query_in_the_dns_parameter() {
    let get = |path: &[u8], body: &[u8]| {
        let mut buf = Vec::new();
        let headers: [(&[u8], &[u8]); 4] = [
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"dns.test"),
            (b":path", path),
        ];
        encode_frame(&mut buf, FRAME_HEADERS, &encoded_headers(&headers));
        if !body.is_empty() {
            encode_frame(&mut buf, FRAME_DATA, body);
        }
        extract_dns_request(&mut Fields::default(), usize::MAX, 0, &buf)
    };
    let path = b"/dns-query/kids?ct&dns=AAABAAAB";
    let Extracted::Done(request) = get(path, b"") else {
        panic!("dns 매개변수로 온 질의를 받지 않았습니다");
    };
    assert_eq!(request.wire(), [0, 0, 1, 0, 0, 1]);
    assert_eq!(request.path(), path);
    assert_eq!(
        request.held(),
        6 + path.len(),
        "요청이 질의와 경로보다 많이 쥡니다"
    );

    for path in [
        &b"/dns-query"[..],
        b"/dns-query?name=x",
        b"/dns-query?dns=A==",
    ] {
        assert!(
            matches!(get(path, b""), Extracted::Bad),
            "{}",
            String::from_utf8_lossy(path)
        );
    }
    assert!(
        matches!(get(b"/dns-query?dns=AAABAAAB", b"body"), Extracted::Bad),
        "GET 에 본문이 붙었습니다"
    );
}

fn assert_bad_request(buf: &[u8]) {
    let mut dec = Fields::default();
    assert!(matches!(
        extract_dns_request(&mut dec, usize::MAX, 0, buf),
        Extracted::Bad
    ));
}

#[test]
/// The HTTP/1.1 and HTTP/2 paths answer 415 and 405 too; transports of one server must give the
/// same answer. A repeated content-type stays 400, since it lets front and back ends read the
/// same bytes differently.
fn request_rejections_carry_the_matching_status() {
    let dns = b"\x12\x34dns";
    let build = |headers: &[(&[u8], &[u8])]| {
        let mut buf = Vec::new();
        encode_frame(&mut buf, FRAME_HEADERS, &encoded_headers(headers));
        encode_frame(&mut buf, FRAME_DATA, dns);
        buf
    };
    let status = |buf: &[u8]| match extract_dns_request(&mut Fields::default(), usize::MAX, 0, buf)
    {
        Extracted::Done(_) => "200".into(),
        Extracted::Bad => "400".into(),
        other => outcome(other),
    };

    let base: [(&[u8], &[u8]); 5] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
    ];
    assert_eq!(status(&build(&base)), "200");

    let mut wrong_type = base;
    wrong_type[4] = (b"content-type", b"text/plain");
    assert_eq!(status(&build(&wrong_type)), "415", "다룰 수 없는 형식");

    assert_eq!(
        status(&build(&base[..4])),
        "415",
        "형식을 아예 밝히지 않은 것도 이쪽이 받는 형식이 아닙니다"
    );

    let mut other_method = base;
    other_method[0] = (b":method", b"PUT");
    assert_eq!(
        status(&build(&other_method)),
        "405",
        "이 자원이 받지 않는 메서드"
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
        status(&build(&duplicate_type)),
        "400",
        "겹친 헤더는 형식 문제가 아니라 요청이 어긋난 것입니다"
    );
}

#[test]
/// Bad frame order is a connection error; the others reject only that request.
fn request_rejects_bad_frame_order_duplicate_pseudo_and_length_mismatch() {
    let mut data_first = Vec::new();
    encode_frame(&mut data_first, FRAME_DATA, b"dns");
    let mut settings = Vec::new();
    encode_frame(&mut settings, FRAME_SETTINGS, b"");
    for buf in [data_first, settings] {
        assert!(matches!(
            extract_dns_request(&mut Fields::default(), usize::MAX, 0, &buf),
            Extracted::Fatal(H3Error::FrameUnexpected)
        ));
    }

    let duplicate_method: [(&[u8], &[u8]); 7] = [
        (b":method", b"POST"),
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", b"3"),
    ];
    let mut duplicate = Vec::new();
    encode_frame(
        &mut duplicate,
        FRAME_HEADERS,
        &encoded_headers(&duplicate_method),
    );
    encode_frame(&mut duplicate, FRAME_DATA, b"dns");
    assert_bad_request(&duplicate);

    let headers: [(&[u8], &[u8]); 6] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", b"4"),
    ];
    let mut mismatched = Vec::new();
    let section = encoded_headers(&headers);
    encode_frame(&mut mismatched, FRAME_HEADERS, &section);
    encode_frame(&mut mismatched, FRAME_DATA, b"dns");
    assert_bad_request(&mismatched);

    let mut repeated_headers = Vec::new();
    encode_frame(&mut repeated_headers, FRAME_HEADERS, &section);
    encode_frame(&mut repeated_headers, FRAME_HEADERS, &section);
    assert_bad_request(&repeated_headers);
}

#[test]
fn request_rejects_invalid_field_syntax_and_authority_conflicts() {
    let valid: [(&[u8], &[u8]); 6] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", b"3"),
    ];
    for (name, value) in [
        (&b"bad\0name"[..], &b"value"[..]),
        (&b"x-test"[..], &b"bad\rvalue"[..]),
        (&b"x-test"[..], &b" leading"[..]),
        (&b"connection"[..], &b"close"[..]),
        (&b"te"[..], &b"gzip"[..]),
        (&b"host"[..], &b"other.test"[..]),
    ] {
        let mut headers = valid.to_vec();
        headers.push((name, value));
        let mut buf = Vec::new();
        encode_frame(&mut buf, FRAME_HEADERS, &encoded_headers(&headers));
        encode_frame(&mut buf, FRAME_DATA, b"dns");
        assert_bad_request(&buf);
    }

    let mut signed_length = valid;
    signed_length[5].1 = b"+3";
    let mut buf = Vec::new();
    encode_frame(&mut buf, FRAME_HEADERS, &encoded_headers(&signed_length));
    encode_frame(&mut buf, FRAME_DATA, b"dns");
    assert_bad_request(&buf);

    let mut matching_host = valid.to_vec();
    matching_host.push((b"host", b"dns.test"));
    let mut buf = Vec::new();
    encode_frame(&mut buf, FRAME_HEADERS, &encoded_headers(&matching_host));
    encode_frame(&mut buf, FRAME_DATA, b"dns");
    let mut dec = Fields::default();
    assert!(matches!(
        extract_dns_request(&mut dec, usize::MAX, 0, &buf),
        Extracted::Done(request) if request.wire() == b"dns"
    ));
}

#[test]
fn response_rejects_bad_order_duplicate_status_and_invalid_metadata() {
    let mut data_first = Vec::new();
    encode_frame(&mut data_first, FRAME_DATA, b"dns");
    let mut settings = Vec::new();
    encode_frame(&mut settings, FRAME_SETTINGS, b"");
    for buf in [data_first, settings] {
        assert!(matches!(
            extract_dns_response(&mut Fields::default(), buf),
            Extracted::Fatal(H3Error::FrameUnexpected)
        ));
    }

    for headers in [
        vec![
            (b":status".as_slice(), b"200".as_slice()),
            (b":status", b"400"),
        ],
        vec![
            (b":status".as_slice(), b"200".as_slice()),
            (b"content-type", b"application/dns-message"),
            (b"content-length", b"4"),
        ],
        vec![
            (b":status".as_slice(), b"404".as_slice()),
            (b"content-type", b"text/html"),
            (b"content-length", b"4"),
        ],
    ] {
        let mut buf = Vec::new();
        encode_frame(&mut buf, FRAME_HEADERS, &encoded_headers(&headers));
        encode_frame(&mut buf, FRAME_DATA, b"dns");
        let mut dec = Fields::default();
        assert!(matches!(
            extract_dns_response(&mut dec, buf),
            Extracted::Bad
        ));
    }
}

#[test]
fn response_rejects_invalid_field_syntax() {
    let valid: [(&[u8], &[u8]); 3] = [
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
        (b"content-length", b"3"),
    ];
    for (name, value) in [
        (&b"bad\0name"[..], &b"value"[..]),
        (&b"x-test"[..], &b"bad\nvalue"[..]),
        (&b"x-test"[..], &b"trailing\t"[..]),
        (&b"connection"[..], &b"close"[..]),
        (&b"te"[..], &b"trailers"[..]),
    ] {
        let mut headers = valid.to_vec();
        headers.push((name, value));
        let mut buf = Vec::new();
        encode_frame(&mut buf, FRAME_HEADERS, &encoded_headers(&headers));
        encode_frame(&mut buf, FRAME_DATA, b"dns");
        let mut dec = Fields::default();
        assert!(matches!(
            extract_dns_response(&mut dec, buf),
            Extracted::Bad
        ));
    }

    let mut signed_length = valid;
    signed_length[2].1 = b"+3";
    let mut buf = Vec::new();
    encode_frame(&mut buf, FRAME_HEADERS, &encoded_headers(&signed_length));
    encode_frame(&mut buf, FRAME_DATA, b"dns");
    let mut dec = Fields::default();
    assert!(matches!(
        extract_dns_response(&mut dec, buf),
        Extracted::Bad
    ));
}

#[test]
/// content-type and the DNS body limit are DoH rules, not HTTP message format. Treating them as
/// malformed would close the whole connection with H3_MESSAGE_ERROR on one 404 text/html.
fn answers_without_a_dns_message_are_not_malformed() {
    fn answer(headers: &[(&[u8], &[u8])], body: &[u8]) -> H3Response {
        match extract_dns_response(
            &mut Fields::default(),
            message(&encoded_headers(headers), &[(FRAME_DATA, body)]),
        ) {
            Extracted::Done(response) => response,
            other => panic!("형식이 온전한 응답을 거부했습니다: {}", outcome(other)),
        }
    }
    let dns: &[u8] = b"\x12\x34dns";
    let page = vec![b'x'; MAX_DNS_MESSAGE + 1];
    let page_length = page.len().to_string();

    assert_eq!(
        answer(
            &[(b":status", b"404"), (b"content-type", b"text/html")],
            b"<html>not found</html>"
        ),
        H3Response::NotDns(404)
    );
    assert_eq!(
        answer(
            &[
                (b":status", b"404"),
                (b"content-type", b"text/html"),
                (b"content-length", page_length.as_bytes()),
            ],
            &page
        ),
        H3Response::NotDns(404),
        "DNS 가 아닌 본문에는 DNS 메시지 상한을 걸지 않습니다"
    );
    assert_eq!(
        answer(&[(b":status", b"503")], b""),
        H3Response::NotDns(503)
    );
    assert_eq!(
        answer(
            &[(b":status", b"200"), (b"content-type", b"text/html")],
            b"<html>portal</html>"
        ),
        H3Response::NotDns(200)
    );
    assert_eq!(
        answer(&[(b":status", b"200")], dns),
        H3Response::NotDns(200)
    );
    assert_eq!(
        answer(
            &[
                (b":status", b"200"),
                (b"content-type", b"application/dns-message"),
                (b"content-type", b"application/dns-message"),
            ],
            dns
        ),
        H3Response::NotDns(200),
        "겹친 content-type 은 본문 형식을 정하지 못합니다"
    );
    assert_eq!(
        answer(
            &[
                (b":status", b"200"),
                (b"content-type", b"application/dns-message"),
                (b"content-length", page_length.as_bytes()),
            ],
            &page
        ),
        H3Response::NotDns(200),
        "DNS 메시지 상한을 넘는 본문은 DNS 메시지가 아닙니다"
    );
    assert_eq!(
        answer(
            &[
                (b":status", b"200"),
                (b"content-type", b"Application/DNS-Message"),
            ],
            dns
        ),
        fresh(dns)
    );
    // RFC 8484 has a DoH client take the Age off the TTLs, so the answer carries it up. Of
    // several, the largest counts.
    assert_eq!(
        answer(
            &[
                (b":status", b"200"),
                (b"content-type", b"application/dns-message"),
                (b"age", b"250"),
                (b"age", b"30"),
            ],
            dns
        ),
        H3Response::Dns {
            body: dns.to_vec(),
            age: 250
        }
    );
}

#[test]
/// Bad message content rejects only that message, but RFC 9114 and RFC 9204 make bad frame
/// layout and undecodable headers connection errors.
fn message_stream_frame_errors_close_the_connection() {
    let headers = encoded_headers(&[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.example"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
    ]);
    let request_with = |frame_type: u64| {
        let mut buf = Vec::new();
        encode_frame(&mut buf, FRAME_HEADERS, &headers);
        encode_frame(&mut buf, frame_type, &[0]);
        buf
    };
    let fatal = |buf: &[u8], role: Role| match role {
        Role::Server => match extract_dns_request(&mut Fields::default(), usize::MAX, 0, buf) {
            Extracted::Fatal(error) => Some(error),
            _ => None,
        },
        Role::Client => match extract_dns_response(&mut Fields::default(), buf.to_vec()) {
            Extracted::Fatal(error) => Some(error),
            _ => None,
        },
    };

    for frame_type in [
        FRAME_SETTINGS,
        FRAME_CANCEL_PUSH,
        FRAME_GOAWAY,
        FRAME_MAX_PUSH_ID,
        0x02,
        0x06,
        0x08,
        0x09,
    ] {
        for role in [Role::Server, Role::Client] {
            assert_eq!(
                fatal(&request_with(frame_type), role),
                Some(H3Error::FrameUnexpected),
                "메시지 스트림의 프레임 0x{frame_type:x} ({role:?})"
            );
        }
    }
    assert_eq!(
        fatal(&request_with(FRAME_PUSH_PROMISE), Role::Server),
        Some(H3Error::FrameUnexpected),
        "클라이언트는 PUSH_PROMISE 를 보낼 수 없습니다"
    );
    assert_eq!(
        fatal(&request_with(FRAME_PUSH_PROMISE), Role::Client),
        Some(H3Error::IdError),
        "허락하지 않은 푸시입니다"
    );

    let mut data_first = Vec::new();
    encode_frame(&mut data_first, FRAME_DATA, b"dns");
    encode_frame(&mut data_first, FRAME_HEADERS, &headers);
    let mut truncated = Vec::new();
    encode_frame(&mut truncated, FRAME_HEADERS, &headers);
    truncated.pop();
    let mut undecodable = Vec::new();
    encode_frame(&mut undecodable, FRAME_HEADERS, &[0x00, 0x00, 0xff]);
    for role in [Role::Server, Role::Client] {
        assert_eq!(fatal(&data_first, role), Some(H3Error::FrameUnexpected));
        assert_eq!(fatal(&truncated, role), Some(H3Error::FrameError));
        assert_eq!(
            fatal(&undecodable, role),
            Some(H3Error::DecompressionFailed)
        );
    }
}

fn outcome<T>(extracted: Extracted<T>) -> String {
    match extracted {
        Extracted::Done(_) => "done".into(),
        Extracted::Bad => "bad".into(),
        Extracted::Fatal(error) => format!("{error:?}"),
        Extracted::Refused(status) => String::from_utf8_lossy(status).into_owned(),
        Extracted::Unpaid => "unpaid".into(),
    }
}

fn message(head: &[u8], rest: &[(u64, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    encode_frame(&mut buf, FRAME_HEADERS, head);
    for (frame_type, payload) in rest {
        encode_frame(&mut buf, *frame_type, payload);
    }
    buf
}

#[test]
/// RFC 9114 allows one trailer section at the end and 1xx interim responses before the final
/// one; rejecting them breaks conforming peers.
fn trailers_and_interim_responses_are_accepted() {
    let dns: &[u8] = b"\x12\x34dns";
    let trailer = encoded_headers(&[(b"x-checksum", b"abc")]);

    let request = message(
        &post_head(dns.len()),
        &[(FRAME_DATA, dns), (FRAME_HEADERS, &trailer)],
    );
    assert!(matches!(
        extract_dns_request(&mut Fields::default(), usize::MAX, 0, &request),
        Extracted::Done(request) if request.wire() == dns
    ));

    let response = message(
        &encoded_headers(&[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")]),
        &[
            (
                FRAME_HEADERS,
                &encoded_headers(&[
                    (b":status", b"200"),
                    (b"content-type", b"application/dns-message"),
                ]),
            ),
            (FRAME_DATA, dns),
            (FRAME_HEADERS, &trailer),
        ],
    );
    assert!(matches!(
        extract_dns_response(&mut Fields::default(), response),
        Extracted::Done(H3Response::Dns { body, .. }) if body == dns
    ));
}

#[test]
/// HEADERS or DATA after trailers is a frame layout error and closes the connection.
/// Pseudo-headers or connection-specific fields in trailers, a 101, a body after an interim
/// response, and a response with no final head are message errors only.
fn trailer_and_interim_violations_are_rejected() {
    let dns: &[u8] = b"\x12\x34dns";
    let request_head = post_head(dns.len());
    let final_head = encoded_headers(&[
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
    ]);
    let interim_head = encoded_headers(&[(b":status", b"103")]);
    let trailer = encoded_headers(&[(b"x-checksum", b"abc")]);
    let pseudo_trailer = encoded_headers(&[(b":path", b"/other")]);
    let te_trailer = encoded_headers(&[(b"te", b"trailers")]);
    let connection_trailer = encoded_headers(&[(b"connection", b"close")]);
    let request = |rest: &[(u64, &[u8])]| {
        outcome(extract_dns_request(
            &mut Fields::default(),
            usize::MAX,
            0,
            &message(&request_head, rest),
        ))
    };
    let response = |head: &[u8], rest: &[(u64, &[u8])]| {
        outcome(extract_dns_response(
            &mut Fields::default(),
            message(head, rest),
        ))
    };

    for rest in [
        [
            (FRAME_DATA, dns),
            (FRAME_HEADERS, &trailer[..]),
            (FRAME_DATA, dns),
        ],
        [
            (FRAME_DATA, dns),
            (FRAME_HEADERS, &trailer[..]),
            (FRAME_HEADERS, &trailer[..]),
        ],
    ] {
        assert_eq!(request(&rest), "FrameUnexpected", "요청 트레일러 뒤 프레임");
        assert_eq!(
            response(&final_head, &rest),
            "FrameUnexpected",
            "응답 트레일러 뒤 프레임"
        );
    }
    for bad_trailer in [&pseudo_trailer, &te_trailer, &connection_trailer] {
        let rest = [(FRAME_DATA, dns), (FRAME_HEADERS, &bad_trailer[..])];
        assert_eq!(request(&rest), "bad", "요청 트레일러 내용");
        assert_eq!(response(&final_head, &rest), "bad", "응답 트레일러 내용");
    }

    let switching = encoded_headers(&[(b":status", b"101")]);
    assert_eq!(
        response(
            &switching,
            &[(FRAME_HEADERS, &final_head), (FRAME_DATA, dns)]
        ),
        "bad",
        "HTTP/3 에는 101 응답이 없습니다"
    );
    assert_eq!(
        response(
            &interim_head,
            &[(FRAME_DATA, dns), (FRAME_HEADERS, &final_head)]
        ),
        "bad",
        "중간 응답에는 본문이 없습니다"
    );
    assert_eq!(
        response(&interim_head, &[]),
        "bad",
        "최종 응답 없이 끝난 응답입니다"
    );
}

#[test]
/// Interim responses are skipped and an incomplete last frame is ignored. The status is unknown
/// when the final headers are missing; format errors match those of a complete response.
fn oversized_response_reports_its_final_status() {
    let status = |received: Vec<u8>| oversized_response_status(&mut Fields::default(), &received);
    let unfinished = |mut received: Vec<u8>| {
        received.pop();
        received
    };
    let interim = encoded_headers(&[(b":status", b"103")]);
    let not_found = encoded_headers(&[(b":status", b"404"), (b"content-type", b"text/html")]);
    let dns = encoded_headers(&[
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
    ]);

    assert_eq!(
        status(unfinished(message(
            &interim,
            &[(FRAME_HEADERS, &not_found), (FRAME_DATA, b"page")]
        ))),
        Ok(Some(404))
    );
    assert_eq!(
        status(unfinished(message(&dns, &[(FRAME_DATA, b"\x12\x34dns")]))),
        Ok(Some(200))
    );
    assert_eq!(
        status(unfinished(message(&not_found, &[]))),
        Ok(None),
        "덜 온 최종 응답 헤더"
    );
    assert_eq!(
        status(message(&interim, &[])),
        Ok(None),
        "중간 응답뿐인 앞부분"
    );
    assert_eq!(
        status(message(&interim, &[(FRAME_DATA, b"page")])),
        Err(H3Error::Message),
        "중간 응답 뒤의 본문"
    );
    let mut data_first = Vec::new();
    encode_frame(&mut data_first, FRAME_DATA, b"page");
    assert_eq!(
        status(data_first),
        Err(H3Error::FrameUnexpected),
        "헤더보다 앞선 본문"
    );
}

#[test]
/// A worker writes the head and the answer behind it, so the two must make the response the
/// message encoder makes, and read back as the same answer with the freshness it was given.
fn an_answer_after_its_head_is_the_whole_response() {
    let headers: [(&[u8], &[u8]); 3] = [
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
        (b"cache-control", b"private, max-age=60"),
    ];
    // The DATA frame's length takes one, two and four bytes.
    for dns in [&b"\x12\x34"[..], &[0x5a; 300], &[0xa5; 20_000]] {
        let mut response = Vec::new();
        answer_head(&mut response, dns.len(), 60);
        response.extend_from_slice(dns);
        assert_eq!(
            response,
            encode_message(&headers, dns),
            "본문 {} 바이트",
            dns.len()
        );
        let Extracted::Done(H3Response::Dns { body, age }) =
            extract_dns_response(&mut Fields::default(), response)
        else {
            panic!("본문 {} 바이트 응답을 읽지 못했습니다", dns.len());
        };
        assert_eq!((body.as_slice(), age), (dns, 0));
    }
}

#[test]
/// The body is taken in the buffer the response arrived in, whatever frames it is split over and
/// whatever frames lie between.
fn a_body_in_pieces_is_taken_in_place() {
    let dns: &[u8] = b"\x12\x34 an answer in three pieces";
    let trailer = encoded_headers(&[(b"x-checksum", b"abc")]);
    let response = message(
        &encoded_headers(&[(b":status", b"103")]),
        &[
            (
                FRAME_HEADERS,
                &encoded_headers(&[
                    (b":status", b"200"),
                    (b"content-type", b"application/dns-message"),
                ]),
            ),
            (FRAME_DATA, &dns[..5]),
            (0x21, b"reserved"),
            (FRAME_DATA, &dns[5..]),
            (FRAME_DATA, b""),
            (FRAME_HEADERS, &trailer),
        ],
    );
    let arrived = response.as_ptr();
    let Extracted::Done(H3Response::Dns { body, .. }) =
        extract_dns_response(&mut Fields::default(), response)
    else {
        panic!("나뉜 본문을 읽지 못했습니다");
    };
    assert_eq!(body, dns);
    assert_eq!(body.as_ptr(), arrived, "본문을 새 버퍼에 옮겼습니다");
}
