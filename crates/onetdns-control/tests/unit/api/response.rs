use super::*;

fn ok(body: Vec<u8>) -> Response {
    Response::new("200 OK", "text/plain", Body::Owned(body))
}

#[test]
fn a_response_goes_out_in_pieces_and_whole() {
    let mut head = Vec::new();
    ok(Vec::new()).write_head(&mut head);
    let fits = MAX_DNS_WIRE_LEN - (head.len() + 4);
    for len in [0, 1, fits, fits + 1, 3 * MAX_DNS_WIRE_LEN + 7] {
        let body: Vec<u8> = (0..len).map(|at| at as u8).collect();
        let mut response = ok(body.clone());
        let mut sent = Vec::new();
        let mut pieces = 0;
        loop {
            let mut piece = Vec::new();
            let more = response.write(&mut piece);
            assert!(!piece.is_empty() && piece.len() <= MAX_DNS_WIRE_LEN);
            sent.extend_from_slice(&piece);
            pieces += 1;
            if !more {
                break;
            }
        }
        assert_eq!(pieces, sent.len().div_ceil(MAX_DNS_WIRE_LEN));
        let length = format!("\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n");
        let (head, rest) = sent.split_at(sent.len() - len);
        let head = std::str::from_utf8(head).unwrap();
        assert!(
            head.starts_with("HTTP/1.1 200 OK\r\n") && head.ends_with(&length),
            "{head}"
        );
        assert!(rest == body, "조각을 이으면 본문과 다릅니다");
    }
}

#[test]
fn every_overload_answer_says_when_to_ask_again() {
    let retry = |status| {
        let (_, fields, _) = Response::text(status, "").into_parts();
        let retry = fields.into_iter().find(|(name, _)| name == "retry-after");
        retry.map(|(_, value)| value)
    };
    assert_eq!(retry("503 Service Unavailable").as_deref(), Some("1"));
    assert_eq!(retry("500 Internal Server Error"), None);
}

#[test]
fn text_responses_declare_utf8() {
    let declared = |ctype| {
        let response = Response::new("200 OK", ctype, Body::Fixed(&[]));
        let (code, mut fields, _) = response.into_parts();
        assert_eq!((code, fields[0].0.as_ref()), ("200", "content-type"));
        fields.swap_remove(0).1
    };
    assert_eq!(declared("text/plain"), "text/plain; charset=utf-8");
    assert_eq!(
        declared("text/plain; version=0.0.4"),
        "text/plain; version=0.0.4; charset=utf-8"
    );
    assert_eq!(
        declared("text/html; Charset=UTF-8"),
        "text/html; Charset=UTF-8",
        "이미 밝혔으면 덧붙이지 않습니다"
    );
    assert_eq!(
        declared("application/json"),
        "application/json",
        "JSON은 규격상 UTF-8이라 붙이지 않습니다"
    );
}
