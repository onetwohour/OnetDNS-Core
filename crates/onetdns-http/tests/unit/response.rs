use super::*;
use onetdns_core::memory::Budget;
use std::io::{BufReader, Cursor};

const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

fn read(stream: impl BufRead + 'static) -> Result<Resp, HttpError> {
    let budget = Arc::new(Budget::new(usize::MAX));
    Resp::read(Box::new(stream), None, Share::new(budget))
}

fn body(raw: &[u8]) -> Result<Buffer, HttpError> {
    read(Cursor::new(raw.to_vec()))?.into_bytes()
}

#[test]
fn status_and_header_parsing() {
    let raw =
        b"HTTP/1.1 404 Not Found\r\nX-Foo: bar\r\nConnection: close\r\nX-Foo: baz\r\n\r\nnope";
    let r = Resp::parsed(raw);
    assert_eq!(r.status, 404);
    assert_eq!(r.header("x-foo"), Some("bar"));
    assert_eq!(r.header("CONNECTION"), Some("close"));
    assert_eq!(r.header("missing"), None);
    assert_eq!(*r.into_text().unwrap(), "nope");
}

#[test]
fn a_status_is_three_digits_from_100_to_599() {
    let read = |code: &str| parse_status(format!("HTTP/1.1 {code} OK").as_bytes()).ok();
    for code in 0..=999 {
        let expected = (100..=599).contains(&code).then_some(code);
        assert_eq!(read(&format!("{code:03}")), expected);
    }
    for code in ["", "20", "0200", "+20", "2x0"] {
        assert_eq!(read(code), None, "{code:?}");
    }
}

#[test]
fn rejects_ambiguous_or_malformed_framing() {
    for raw in [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n".as_slice(),
        b"HTTP/2 200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\n Folded: x\r\n\r\n".as_slice(),
        b"HTTP/1.1\t200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\nX-Test: value\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\rX-Test: value\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Test: ok\x01bad\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: +0\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
            .as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokX".as_slice(),
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 103 Early Hints\r\nContent-Length: 2\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"
            .as_slice(),
        b"\r\nHTTP/1.1 200 OK\r\n\r\n".as_slice(),
    ] {
        assert!(body(raw).is_err(), "{}", raw.escape_ascii());
    }
    for chunks in [
        b" 2\r\nok\r\n0\r\n\r\n".as_slice(),
        b"2\r\nokAB2\r\nok\r\n0\r\n\r\n".as_slice(),
        b"2\nok\r\n0\r\n\r\n".as_slice(),
        b"2;a b\r\nok\r\n0\r\n\r\n".as_slice(),
        b"\r\nok\r\n0\r\n\r\n".as_slice(),
        b"10000000000000000\r\nok\r\n0\r\n\r\n".as_slice(),
    ] {
        let raw = [CHUNKED, chunks].concat();
        assert!(body(&raw).is_err(), "{}", chunks.escape_ascii());
    }
}

#[test]
fn a_body_cut_short_is_an_error() {
    for (raw, body_text) in [
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec(), "hello"),
        ([CHUNKED, b"4\r\nWiki\r\n0\r\n"].concat(), "Wiki"),
        (b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(), "ok"),
    ] {
        assert_eq!(body(&raw).unwrap()[..], *body_text.as_bytes());
        for end in 0..raw.len() {
            let cut = &raw[..end];
            assert!(body(cut).is_err(), "{}", cut.escape_ascii());
        }
    }
}

#[test]
fn a_response_arriving_a_byte_at_a_time_parses() {
    let mut raw = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(20);
    raw.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n");
    raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n");
    for i in 0..1000 {
        raw.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-T: v\r\n\r\n");
    let response = read(BufReader::with_capacity(1, Cursor::new(raw))).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.header("x-999"), Some("v"));
    let interim = response.header("link");
    assert_eq!(interim, None, "중간 응답의 헤더를 남겼습니다");
    assert_eq!(*response.into_text().unwrap(), "Wikipedia");
}

#[test]
fn only_what_is_kept_takes_memory() {
    let budget = Arc::new(Budget::new(4096));
    let read = |raw: &[u8]| {
        let stream = Box::new(Cursor::new(raw.to_vec()));
        Resp::read(stream, None, Share::new(budget.clone()))
    };
    let long = [CHUNKED, &b"1;e=1\r\nx\r\n".repeat(8192), b"0\r\n\r\n"].concat();
    let taken = io::copy(&mut read(&long).unwrap().body, &mut io::sink());
    assert_eq!(taken.unwrap(), 8192);
    let kept = read(&long).unwrap().into_bytes();
    assert!(matches!(kept, Err(HttpError::NoRoom)), "{kept:?}");
    let mut head = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
    head.resize(8192, b'v');
    assert!(matches!(read(&head), Err(HttpError::NoRoom)));

    let json = |text: &str| read(&[b"HTTP/1.1 200 OK\r\n\r\n", text.as_bytes()].concat());
    let body = json("{\"a\":[1,2]}").unwrap().into_bytes().unwrap();
    let text = budget.used();
    let parsed = json_of(&body).unwrap();
    let bound = json::memory_bound("{\"a\":[1,2]}");
    assert_eq!(budget.used(), text + bound);
    assert_eq!(parsed.to_string(), "{\"a\":[1,2]}");
    drop(parsed);
    assert_eq!(budget.used(), text);
    drop(body);
    let long = json(&format!("[{}]", "{},".repeat(1000))).unwrap();
    let long = long.into_bytes().unwrap();
    assert!(matches!(json_of(&long), Err(HttpError::NoRoom)));
    drop(long);
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_long_array_takes_no_more_than_its_largest_element() {
    let budget = Arc::new(Budget::new(4096));
    let elements = |text: &str| {
        let raw = format!("HTTP/1.1 200 OK\r\n\r\n{text}");
        let stream = Box::new(Cursor::new(raw.into_bytes()));
        let mut elements = Vec::new();
        Resp::read(stream, None, Share::new(budget.clone()))?
            .for_each_json(|element| elements.push(element.to_string()))?;
        Ok::<_, HttpError>(elements)
    };
    for text in [
        "[]",
        " [ ]",
        "[1]",
        r#"[{"a":"]},[\\\"\\"}, [[],{}] ,"\\\\",-1.5e3 , "x,y",null]"#,
    ] {
        let whole = json::parse(text).unwrap();
        let whole: Vec<_> = whole
            .as_array()
            .unwrap()
            .iter()
            .map(Json::to_string)
            .collect();
        assert_eq!(elements(text).unwrap(), whole, "{text}");
    }
    for text in [
        "",
        "{}",
        "1",
        "[",
        "[1",
        "[1,]",
        "[,1]",
        "[,]",
        "[1 2]",
        "[1}",
        "[\"a]",
        "[{\"a\":1]",
    ] {
        assert!(elements(text).is_err(), "{text}");
    }
    let long = format!("[{}{{}}]", "{},".repeat(1000));
    assert_eq!(elements(&long).unwrap().len(), 1001);
    let wide = format!("[[{}1]]", "1,".repeat(1000));
    assert!(matches!(elements(&wide), Err(HttpError::NoRoom)));
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_304_has_no_body() {
    let raw = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 123\r\n\r\n";
    assert!(body(raw).unwrap().is_empty());
}

#[test]
fn malformed_bytes_never_panic() {
    use onetdns_core::fuzz::{havoc, Rng};

    let seed = b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n13;e=1\r\n{\"kvs\":[],\"more\":0}\r\n0\r\nX-T: v\r\n\r\n";
    let mut rng = Rng::new(0xE7CD_0000_0000_0003);
    for index in 0..20_000u32 {
        let bytes = if index % 3 == 0 {
            rng.rand_bytes(300)
        } else {
            havoc(&mut rng, seed)
        };
        let read_at_once = 1 + rng.below(64);
        let response = || {
            let bytes = Cursor::new(bytes.clone());
            read(BufReader::with_capacity(read_at_once, bytes))
        };
        if let (Ok(whole), Ok(listed)) = (response(), response()) {
            let _ = whole.into_bytes().map(|body| json_of(&body).is_ok());
            let _ = listed.for_each_json(|_| {});
        }
    }
}
