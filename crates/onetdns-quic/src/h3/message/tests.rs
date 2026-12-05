use super::*;
use crate::h3::control::QPACK_CAPACITY;
use crate::h3::encode_frame;
use crate::h3::testing::encoded_headers;

#[test]
fn extract_post_request() {
    let dns = b"\x12\x34 fake dns query";
    let mut buf = Vec::new();
    encode_frame(
        &mut buf,
        FRAME_HEADERS,
        &qpack::doh_post_request_headers("h", "/dns-query", dns.len()),
    );
    encode_frame(&mut buf, FRAME_DATA, dns);
    let mut dec = qpack::Decoder::new(4096);
    match extract_dns_request(&mut dec, 0, &buf) {
        Extracted::Done(q) => assert_eq!(q.wire, dns),
        _ => panic!("정적 요청 추출 실패"),
    }
}

#[test]
fn grease_before_headers_is_ignored() {
    /// A reserved type that must be ignored.
    const GREASE_FRAME: u64 = 0x21;
    let dns = b"\x12\x34dns";

    let mut request = Vec::new();
    encode_frame(&mut request, GREASE_FRAME, b"GREASE is the word");
    encode_frame(
        &mut request,
        FRAME_HEADERS,
        &qpack::doh_post_request_headers("h", "/dns-query", dns.len()),
    );
    encode_frame(&mut request, FRAME_DATA, dns);
    let mut request_decoder = qpack::Decoder::new(4096);
    assert!(matches!(
        extract_dns_request(&mut request_decoder, 0, &request),
        Extracted::Done(request) if request.wire == dns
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
    let mut response_decoder = qpack::Decoder::new(4096);
    assert!(matches!(
        extract_dns_response(&mut response_decoder, 0, &response),
        Extracted::Done(H3Response::Dns(body)) if body == dns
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
        extract_dns_request(&mut qpack::Decoder::new(4096), 0, &buf)
    };
    let path = b"/dns-query/kids?ct&dns=AAABAAAB";
    let Extracted::Done(request) = get(path, b"") else {
        panic!("dns 매개변수로 온 질의를 받지 않았습니다");
    };
    assert_eq!(request.wire, [0, 0, 1, 0, 0, 1]);
    assert_eq!(request.path, path);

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
    let mut dec = qpack::Decoder::new(4096);
    assert!(matches!(
        extract_dns_request(&mut dec, 0, buf),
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
    let status = |buf: &[u8]| match extract_dns_request(&mut qpack::Decoder::new(4096), 0, buf) {
        Extracted::Refused(code) => String::from_utf8_lossy(code).into_owned(),
        Extracted::Done(_) => "200".into(),
        Extracted::Bad => "400".into(),
        Extracted::Blocked => "blocked".into(),
        Extracted::Fatal(error) => format!("{error:?}"),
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
            extract_dns_request(&mut qpack::Decoder::new(4096), 0, &buf),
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
    let mut dec = qpack::Decoder::new(4096);
    assert!(matches!(
        extract_dns_request(&mut dec, 0, &buf),
        Extracted::Done(request) if request.wire == b"dns"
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
            extract_dns_response(&mut qpack::Decoder::new(4096), 0, &buf),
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
        let mut dec = qpack::Decoder::new(4096);
        assert!(matches!(
            extract_dns_response(&mut dec, 0, &buf),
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
        let mut dec = qpack::Decoder::new(4096);
        assert!(matches!(
            extract_dns_response(&mut dec, 0, &buf),
            Extracted::Bad
        ));
    }

    let mut signed_length = valid;
    signed_length[2].1 = b"+3";
    let mut buf = Vec::new();
    encode_frame(&mut buf, FRAME_HEADERS, &encoded_headers(&signed_length));
    encode_frame(&mut buf, FRAME_DATA, b"dns");
    let mut dec = qpack::Decoder::new(4096);
    assert!(matches!(
        extract_dns_response(&mut dec, 0, &buf),
        Extracted::Bad
    ));
}

#[test]
/// content-type and the DNS body limit are DoH rules, not HTTP message format. Treating them as
/// malformed would close the whole connection with H3_MESSAGE_ERROR on one 404 text/html.
fn answers_without_a_dns_message_are_not_malformed() {
    fn answer(headers: &[(&[u8], &[u8])], body: &[u8]) -> H3Response {
        match extract_dns_response(
            &mut qpack::Decoder::new(4096),
            0,
            &message(&encoded_headers(headers), &[(FRAME_DATA, body)]),
        ) {
            Extracted::Done(response) => response,
            other => panic!("형식이 온전한 응답을 거부했습니다: {}", outcome(other)),
        }
    }
    let dns: &[u8] = b"\x12\x34dns";
    let page = vec![b'x'; MAX_DNS_BODY + 1];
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
        H3Response::Dns(dns.to_vec())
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
        Role::Server => match extract_dns_request(&mut qpack::Decoder::new(4096), 0, buf) {
            Extracted::Fatal(error) => Some(error),
            _ => None,
        },
        Role::Client => match extract_dns_response(&mut qpack::Decoder::new(4096), 0, buf) {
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
        Extracted::Blocked => "blocked".into(),
        Extracted::Bad => "bad".into(),
        Extracted::Fatal(error) => format!("{error:?}"),
        Extracted::Refused(status) => String::from_utf8_lossy(status).into_owned(),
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
        &qpack::doh_post_request_headers("h", "/dns-query", dns.len()),
        &[(FRAME_DATA, dns), (FRAME_HEADERS, &trailer)],
    );
    assert!(matches!(
        extract_dns_request(&mut qpack::Decoder::new(4096), 0, &request),
        Extracted::Done(request) if request.wire == dns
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
        extract_dns_response(&mut qpack::Decoder::new(4096), 0, &response),
        Extracted::Done(H3Response::Dns(body)) if body == dns
    ));
}

#[test]
/// HEADERS or DATA after trailers is a frame layout error and closes the connection.
/// Pseudo-headers or connection-specific fields in trailers, a 101, a body after an interim
/// response, and a response with no final head are message errors only.
fn trailer_and_interim_violations_are_rejected() {
    let dns: &[u8] = b"\x12\x34dns";
    let request_head = qpack::doh_post_request_headers("h", "/dns-query", dns.len());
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
            &mut qpack::Decoder::new(4096),
            0,
            &message(&request_head, rest),
        ))
    };
    let response = |head: &[u8], rest: &[(u64, &[u8])]| {
        outcome(extract_dns_response(
            &mut qpack::Decoder::new(4096),
            0,
            &message(head, rest),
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
/// when the final headers are missing or wait on the table; format errors match those of a
/// complete response.
fn oversized_response_reports_its_final_status() {
    let status =
        |received: Vec<u8>| oversized_response_status(&mut qpack::Decoder::new(4096), 0, received);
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

    let mut encoder = qpack::Encoder::new();
    encoder.set_peer_max_capacity(QPACK_CAPACITY as usize);
    let page_head: [(&[u8], &[u8]); 2] = [(b":status", b"404"), (b"x-page", b"1")];
    let _ = encoder.encode_field_section(&page_head);
    // Fakes an acknowledgment so the encoder references an entry the decoder has not received.
    encoder.on_decoder_stream(&[0x01]).unwrap();
    let (blocked_head, _) = encoder.encode_field_section(&page_head);
    assert_eq!(
        status(message(&blocked_head, &[(FRAME_DATA, b"page")])),
        Ok(None),
        "테이블을 기다리는 최종 응답 헤더"
    );
}

/// The header section decodes at once; only the trailer section waits on the table. Returns the
/// decoder, the message, and the table update the trailer waits for.
fn message_with_blocked_trailer(head: &[(&[u8], &[u8])]) -> (qpack::Decoder, Vec<u8>, Vec<u8>) {
    let mut encoder = qpack::Encoder::new();
    encoder.set_peer_max_capacity(QPACK_CAPACITY as usize);
    let mut decoder = qpack::Decoder::new(QPACK_CAPACITY as usize);

    // The header section must reference a dynamic entry to produce its own acknowledgment.
    let (_, inserts) = encoder.encode_field_section(&[(b"x-head", b"1")]);
    decoder.on_encoder_stream(&inserts).unwrap();
    encoder
        .on_decoder_stream(&decoder.take_decoder_stream())
        .unwrap();
    let mut head = head.to_vec();
    head.push((b"x-head", b"1"));
    let (head_section, inserts) = encoder.encode_field_section(&head);
    decoder.on_encoder_stream(&inserts).unwrap();
    encoder
        .on_decoder_stream(&decoder.take_decoder_stream())
        .unwrap();

    // Fakes an acknowledgment so the encoder references an entry the decoder has not received.
    let trailer: [(&[u8], &[u8]); 1] = [(b"x-trailer", b"t")];
    let (_, pending_inserts) = encoder.encode_field_section(&trailer);
    encoder.on_decoder_stream(&[0x01]).unwrap();
    let (trailer_section, _) = encoder.encode_field_section(&trailer);

    let bytes = message(
        &head_section,
        &[
            (FRAME_DATA, b"\x12\x34dns"),
            (FRAME_HEADERS, &trailer_section),
        ],
    );
    (decoder, bytes, pending_inserts)
}

#[test]
/// Decoding the header section and retrying after the wait would acknowledge it twice; RFC 9204
/// makes an acknowledgment for a stream with no unacknowledged sections
/// QPACK_DECODER_STREAM_ERROR.
fn blocked_trailer_holds_every_section_acknowledgment() {
    let request_head: [(&[u8], &[u8]); 5] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/dns-query"),
        (b"content-type", b"application/dns-message"),
    ];
    let response_head: [(&[u8], &[u8]); 2] = [
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
    ];
    for (role, head) in [
        (Role::Server, &request_head[..]),
        (Role::Client, &response_head[..]),
    ] {
        let (mut decoder, bytes, pending_inserts) = message_with_blocked_trailer(head);
        let extract = |decoder: &mut qpack::Decoder| match role {
            Role::Server => outcome(extract_dns_request(decoder, 0, &bytes)),
            Role::Client => outcome(extract_dns_response(decoder, 0, &bytes)),
        };
        assert_eq!(extract(&mut decoder), "blocked", "{role:?}");
        assert!(
            decoder.take_decoder_stream().is_empty(),
            "기다리는 동안 확인 지시를 내보냈습니다 ({role:?})"
        );

        decoder.on_encoder_stream(&pending_inserts).unwrap();
        assert_eq!(
            decoder.take_decoder_stream(),
            vec![0x01],
            "항목 수 증가 지시"
        );
        assert_eq!(extract(&mut decoder), "done", "{role:?}");
        assert_eq!(
            decoder.take_decoder_stream(),
            vec![0x80, 0x80],
            "두 구역에 확인 지시가 하나씩 나가야 합니다 ({role:?})"
        );
    }
}
