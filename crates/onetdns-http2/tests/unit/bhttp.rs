use super::*;

fn hex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn fields(lines: &[(&str, &str)]) -> Fields {
    lines
        .iter()
        .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
        .collect()
}

// RFC 9292 figure 8.
const KNOWN_LENGTH_REQUEST: &str = "
        00034745 54056874 74707300 0a2f6865 6c6c6f2e 74787440 6c0a7573 65722d61
        67656e74 34637572 6c2f372e 31362e33 206c6962 6375726c 2f372e31 362e3320
        4f70656e 53534c2f 302e392e 376c207a 6c69622f 312e322e 3304686f 73740f77
        77772e65 78616d70 6c652e63 6f6d0f61 63636570 742d6c61 6e677561 67650665
        6e2c206d 690000";

// RFC 9292 figure 9.
const INDETERMINATE_REQUEST: &str = "
        02034745 54056874 74707300 0a2f6865 6c6c6f2e 7478740a 75736572 2d616765
        6e743463 75726c2f 372e3136 2e33206c 69626375 726c2f37 2e31362e 33204f70
        656e5353 4c2f302e 392e376c 207a6c69 622f312e 322e3304 686f7374 0f777777
        2e657861 6d706c65 2e636f6d 0f616363 6570742d 6c616e67 75616765 06656e2c
        206d6900 00000000 00000000 00000000";

// RFC 9292 figure 11.
const INFORMATIONAL_RESPONSE: &str = "
        03406607 72756e6e 696e670a 22736c65 65702031 35220040 67046c69 6e6b233c
        2f737479 6c652e63 73733e3b 2072656c 3d707265 6c6f6164 3b206173 3d737479
        6c65046c 696e6b24 3c2f7363 72697074 2e6a733e 3b207265 6c3d7072 656c6f61
        643b2061 733d7363 72697074 0040c804 64617465 1d4d6f6e 2c203237 204a756c
        20323030 39203132 3a32383a 35332047 4d540673 65727665 72064170 61636865
        0d6c6173 742d6d6f 64696669 65641d57 65642c20 3232204a 756c2032 30303920
        31393a31 353a3536 20474d54 04657461 67142233 34616133 38372d64 2d313536
        38656230 30220d61 63636570 742d7261 6e676573 05627974 65730e63 6f6e7465
        6e742d6c 656e6774 68023531 04766172 790f4163 63657074 2d456e63 6f64696e
        670c636f 6e74656e 742d7479 70650a74 6578742f 706c6169 6e003348 656c6c6f
        20576f72 6c642120 4d792063 6f6e7465 6e742069 6e636c75 64657320 61207472
        61696c69 6e672043 524c462e 0d0a0000";

// RFC 9292 figure 13.
const TRAILER_RESPONSE: &str = "
        0140c800 1d546869 7320636f 6e74656e 7420636f 6e746169 6e732043 524c462e
        0d0a0d07 74726169 6c657204 74657874";

fn hello_request() -> Message<'static> {
    Message {
        control: Control::Request {
            method: b"GET",
            scheme: b"https",
            authority: b"",
            path: b"/hello.txt",
        },
        fields: fields(&[
            (
                "user-agent",
                "curl/7.16.3 libcurl/7.16.3 OpenSSL/0.9.7l zlib/1.2.3",
            ),
            ("host", "www.example.com"),
            ("accept-language", "en, mi"),
        ]),
        content: Cow::default(),
    }
}

#[test]
fn requests_decode_from_both_framings_of_the_rfc_example() {
    let known = hex(KNOWN_LENGTH_REQUEST);
    assert_eq!(Message::decode(&known), Ok(hello_request()));
    assert_eq!(
        hello_request().encode(1, Vec::with_capacity),
        known,
        "the encoder writes figure 8 byte for byte"
    );
    assert_eq!(
        Message::decode(&known[..known.len() - 2]),
        Ok(hello_request()),
        "empty content and trailers may be truncated"
    );
    assert_eq!(
        Message::decode(&hex(INDETERMINATE_REQUEST)),
        Ok(hello_request())
    );
}

#[test]
fn responses_decode_past_informational_responses_and_trailers() {
    let bytes = hex(INFORMATIONAL_RESPONSE);
    let response = Message::decode(&bytes).unwrap();
    assert_eq!(response.control, Control::Response(200));
    assert_eq!(response.fields.iter().len(), 8);
    assert_eq!(
        response.fields.iter().next(),
        Some((&b"date"[..], &b"Mon, 27 Jul 2009 12:28:53 GMT"[..]))
    );
    assert_eq!(
        response.fields.last(),
        Some((&b"content-type"[..], &b"text/plain"[..]))
    );
    assert_eq!(
        *response.content,
        *b"Hello World! My content includes a trailing CRLF.\r\n"
    );

    let bytes = hex(TRAILER_RESPONSE);
    let response = Message::decode(&bytes).unwrap();
    assert_eq!(response.control, Control::Response(200));
    assert!(response.fields.is_empty());
    assert_eq!(*response.content, *b"This content contains CRLF.\r\n");
}

#[test]
/// RFC 9458's example request ends right after its control data.
fn a_message_may_end_after_its_control_data() {
    let bytes = hex("00034745540568747470730b6578616d706c652e636f6d012f");
    let request = Message::decode(&bytes).unwrap();
    assert_eq!(
        request.control,
        Control::Request {
            method: b"GET",
            scheme: b"https",
            authority: b"example.com",
            path: b"/",
        }
    );
    assert!(request.fields.is_empty() && request.content.is_empty());
    assert_eq!(
        Message::decode(&hex("0140c8")).unwrap().control,
        Control::Response(200)
    );
}

#[test]
fn invalid_messages_are_rejected() {
    let known = hex(KNOWN_LENGTH_REQUEST);
    let with = |tail: &[u8]| [known.as_slice(), tail].concat();
    let request_with_fields = |section: &[u8]| {
        let mut out = hex("00 03474554 056874747073 00 012f");
        put_prefixed(&mut out, section);
        out
    };
    let response_with_trailers = |section: &[u8]| {
        let mut out = hex("01 40c8 00 00");
        put_prefixed(&mut out, section);
        out
    };
    for (label, bytes) in [
        ("framing indicator 4", hex("04")),
        ("truncated control data", hex("000347")),
        ("nonzero padding", with(&[0, 1])),
        (
            "content longer than the message",
            hex("00 00 00 00 00 00 05 01"),
        ),
        (
            "a length near 2^62",
            hex("00 00 00 00 00 00 ffffffffffffffff 00"),
        ),
        ("empty field name", request_with_fields(&hex("00 00"))),
        (
            "space in a field name",
            request_with_fields(b"\x03a b\x01x"),
        ),
        ("CR in a field value", request_with_fields(b"\x01a\x03x\ry")),
        (
            "leading space in a value",
            request_with_fields(b"\x01a\x02 y"),
        ),
        (
            "control data as a field",
            request_with_fields(b"\x05:path\x01/"),
        ),
        (
            "pseudo-field after a regular one",
            request_with_fields(b"\x01a\x01b\x09:protocol\x01x"),
        ),
        (
            "pseudo-field in trailers",
            response_with_trailers(b"\x09:protocol\x01x"),
        ),
        (
            "unterminated indeterminate section",
            hex("02 03474554 056874747073 00 012f 04686f7374 0161"),
        ),
        ("only an informational response", hex("01 4066")),
        ("status 99", hex("01 4063")),
        ("status 600", hex("01 4258")),
        (
            "field section shorter than its lines",
            request_with_fields(b"\x04host"),
        ),
    ] {
        assert_eq!(Message::decode(&bytes), Err(Malformed), "{label}");
    }
}

#[test]
fn extension_pseudo_fields_and_uppercase_names_are_valid() {
    let mut out = hex("00 03474554 056874747073 00 012f");
    put_prefixed(&mut out, b"\x09:protocol\x01x\x04Host\x01y");
    let message = Message::decode(&out).unwrap();
    assert_eq!(message.fields, fields(&[(":protocol", "x"), ("Host", "y")]));
}

#[test]
fn doh_fields_are_read_in_place() {
    let request = |lines: usize| {
        let mut out = hex("00 04504f5354 056874747073 00 0a2f646e732d7175657279");
        let mut section = b"\x0ccontent-type\x17application/dns-message".to_vec();
        section.extend(b"\x01a\x01b".repeat(lines));
        put_prefixed(&mut out, &section);
        put_prefixed(&mut out, b"query");
        out
    };
    let peak = |lines| {
        let request = request(lines);
        onetdns_core::test_alloc::peak(|| doh_query(&request, "/dns-query"))
    };
    assert_eq!(
        doh_query(&request(10_000), "/dns-query"),
        Ok(b"query".to_vec())
    );
    assert_eq!(peak(10_000), peak(0));
}

#[test]
fn varints_take_every_length_the_format_allows() {
    for value in [0, 63, 64, 16_383, 16_384, 1 << 29, (1 << 30) - 1, 1 << 30] {
        let mut out = Vec::new();
        put_varint(&mut out, value);
        let mut reader = Reader::new(&out);
        assert_eq!(reader.varint(), Ok(value));
        assert!(reader.rest.is_empty());
    }
    assert_eq!(
        Reader::new(&hex("4025")).varint(),
        Ok(37),
        "a value need not use the shortest encoding"
    );
}

fn doh_request(method: &str, path: &str, lines: &[(&str, &str)], content: &[u8]) -> Vec<u8> {
    Message {
        control: Control::Request {
            method: method.as_bytes(),
            scheme: b"https",
            authority: b"dns.test",
            path: path.as_bytes(),
        },
        fields: fields(lines),
        content: content.into(),
    }
    .encode(1, Vec::with_capacity)
}

const DNS: (&str, &str) = ("content-type", "application/dns-message");

#[test]
fn doh_requests_carry_their_query_by_post_or_get() {
    assert_eq!(
        doh_query(
            &doh_request("POST", "/dns-query", &[DNS], b"query"),
            "/dns-query"
        ),
        Ok(b"query".to_vec())
    );
    assert_eq!(
        doh_query(
            &doh_request(
                "POST",
                "/dns-query",
                &[DNS, ("Content-Length", "5")],
                b"query"
            ),
            "/dns-query"
        ),
        Ok(b"query".to_vec())
    );
    assert_eq!(
        doh_query(
            &doh_request("GET", "/dns-query?dns=AAAB", &[], b""),
            "/dns-query"
        ),
        Ok(vec![0, 0, 1])
    );
}

#[test]
fn doh_requests_get_the_status_the_doh_listener_would_give() {
    let query = |method: &str, path: &str, fields: &[(&str, &str)], content: &[u8]| {
        doh_query(&doh_request(method, path, fields, content), "/dns-query")
    };
    assert_eq!(query("POST", "/dns-query/laptop", &[DNS], b"q"), Err("404"));
    assert_eq!(query("POST", "/other", &[DNS], b"q"), Err("404"));
    for kind in ["text/plain", "application/oblivious-dns-message"] {
        let fields = [("content-type", kind)];
        let refused = query("POST", "/dns-query", &fields, b"q");
        assert_eq!(refused, Err("415"), "{kind}");
    }
    assert_eq!(query("POST", "/dns-query", &[], b"q"), Err("415"));
    assert_eq!(query("PUT", "/dns-query", &[DNS], b"q"), Err("405"));
    assert_eq!(
        query(
            "POST",
            "/dns-query",
            &[DNS, ("expect", "100-continue")],
            b"q"
        ),
        Err("417")
    );
    assert_eq!(query("POST", "/dns-query", &[DNS, DNS], b"q"), Err("400"));
    let expected = [("expect", "100-continue"), DNS, DNS];
    assert_eq!(query("POST", "/dns-query", &expected, b"q"), Err("417"));
    for lengths in [["4", "4"], ["+1", "1"], ["1", "2"], ["2", "1"]] {
        let [first, second] = lengths.map(|length| ("content-length", length));
        let refused = query("POST", "/dns-query", &[DNS, first, second], b"q");
        assert_eq!(refused, Err("400"), "{lengths:?}");
    }
    let repeated = [DNS, ("content-length", "1"), ("content-length", "1")];
    assert!(query("POST", "/dns-query", &repeated, b"q").is_ok());
    assert_eq!(query("POST", "/dns-query", &[DNS], b""), Err("400"));
    assert_eq!(query("GET", "/dns-query?dns=AAAB", &[], b"q"), Err("400"));
    assert_eq!(query("GET", "/dns-query", &[], b""), Err("400"));

    let secure = doh_request("POST", "/dns-query", &[DNS], b"q");
    let mut http = Message::decode(&secure).unwrap();
    if let Control::Request { scheme, .. } = &mut http.control {
        *scheme = b"http";
    }
    let http = http.encode(1, Vec::with_capacity);
    assert_eq!(doh_query(&http, "/dns-query"), Err("400"));
    assert_eq!(doh_query(b"\x04", "/dns-query"), Err("400"));
    assert_eq!(doh_query(&hex("0140c8"), "/dns-query"), Err("400"));
}

const BLOCK: u16 = 468;

fn response_to(answer: Result<(&[u8], u32), &'static str>) -> Vec<u8> {
    doh_response(answer, BLOCK, Vec::with_capacity)
}

#[test]
fn doh_responses_are_padded_binary_http() {
    let bytes = response_to(Ok((b"answer", 60)));
    assert_eq!(bytes.len(), usize::from(BLOCK));
    let response = Message::decode(&bytes).unwrap();
    assert_eq!(response.control, Control::Response(200));
    assert_eq!(
        response.fields,
        fields(&[DNS, ("cache-control", "private, max-age=60")])
    );
    assert_eq!(*response.content, *b"answer");

    let long = response_to(Ok((&[1; 1000], 0)));
    assert_eq!(long.len() % usize::from(BLOCK), 0);

    let refused = response_to(Err("405"));
    assert_eq!(refused.len(), usize::from(BLOCK));
    let refused = Message::decode(&refused).unwrap();
    assert_eq!(refused.control, Control::Response(405));
    assert_eq!(refused.fields, fields(&[("allow", ALLOWED_METHODS)]));
    let too_long = response_to(Ok((&vec![0; MAX_DNS_MESSAGE + 1], 0)));
    assert_eq!(too_long.len(), usize::from(BLOCK));
    assert_eq!(
        Message::decode(&too_long).unwrap().control,
        Control::Response(502)
    );
}

#[test]
fn a_doh_response_is_one_buffer_of_its_padded_length() {
    for len in [0, 6, 64, 1000, 20_000] {
        let answer = vec![1; len];
        let padded = response_to(Ok((&answer, 60))).len();
        let peak = onetdns_core::test_alloc::peak(|| response_to(Ok((&answer, 60))));
        assert_eq!(peak, padded, "{len} 바이트 답");
    }
}

#[test]
fn a_message_goes_on_a_buffer_that_already_holds_something() {
    let alone = response_to(Ok((b"answer", 60)));
    let after = doh_response(Ok((b"answer", 60)), BLOCK, |len| {
        assert_eq!(len, alone.len());
        b"head".to_vec()
    });
    assert_eq!(after, [b"head", &alone[..]].concat());
}
