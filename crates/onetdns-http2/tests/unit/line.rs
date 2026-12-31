use super::*;
use crate::hpack;

fn kind(name: &str, value: &str) -> Kind {
    Line::new(name.as_bytes(), value.as_bytes()).kind
}

#[test]
fn a_line_is_judged_by_its_name_and_value() {
    for (name, value, expected) in [
        (":method", "GET", Kind::Method(Method::Get)),
        (":method", "POST", Kind::Method(Method::Post)),
        (":method", "get", Kind::Method(Method::Other)),
        (":scheme", "https", Kind::Scheme { https: true }),
        (":scheme", "http", Kind::Scheme { https: false }),
        (":authority", "dns.test", Kind::Authority),
        (":path", "/", Kind::Path),
        (":status", "200", Kind::Status),
        (":protocol", "websocket", Kind::Malformed),
        (":", "", Kind::Malformed),
        ("", "value", Kind::Malformed),
        ("Accept", "*/*", Kind::Malformed),
        ("x y", "", Kind::Malformed),
        ("x-\0", "", Kind::Malformed),
        ("accept", "*/*", Kind::Other),
        ("accept", "", Kind::Other),
        ("accept", " */*", Kind::Malformed),
        ("accept", "*/*\t", Kind::Malformed),
        ("accept", "a\rb", Kind::Malformed),
        ("accept", "a\nb", Kind::Malformed),
        (":path", "/\0", Kind::Malformed),
        ("host", "dns.test", Kind::Host),
        ("content-length", "3", Kind::ContentLength),
        (
            "content-type",
            "Application/DNS-Message",
            Kind::ContentType(Media::Dns),
        ),
        ("content-type", "text/html", Kind::ContentType(Media::Other)),
        ("te", "trailers", Kind::Te { trailers: true }),
        ("te", "gzip", Kind::Te { trailers: false }),
        ("age", "0", Kind::Age),
        ("connection", "close", Kind::Connection),
        ("proxy-connection", "close", Kind::Connection),
        ("keep-alive", "", Kind::Connection),
        ("transfer-encoding", "chunked", Kind::Connection),
        ("upgrade", "h2c", Kind::Connection),
    ] {
        assert_eq!(kind(name, value), expected, "{name:?}: {value:?}");
    }
}

#[test]
fn only_regular_fields_of_every_version_may_trail() {
    for (name, value, may) in [
        ("x-checksum", "abc", true),
        ("host", "dns.test", true),
        ("content-length", "3", true),
        ("content-type", "text/html", true),
        ("age", "1", true),
        ("te", "trailers", false),
        ("connection", "close", false),
        (":status", "200", false),
        (":path", "/", false),
        ("bad name", "", false),
    ] {
        assert_eq!(kind(name, value).may_trail(), may, "{name:?}");
    }
}

#[test]
fn the_static_table_is_judged_as_what_a_peer_sends() {
    let mut decoder = hpack::Decoder::new(0);
    for index in 1..=61 {
        let read = decoder.decode(&[0x80 | index], &mut Vec::new(), |line| {
            assert_eq!(line, Line::new(line.name, line.value));
        });
        assert_eq!(read, Some(()));
    }
}

#[test]
fn a_text_is_borrowed_unless_it_was_coded() {
    let mut coded = Vec::new();
    huffman::encode(&mut coded, b"www.example.com");
    let mut scratch = b"stale".to_vec();
    let host = Coded::Huffman(&coded);
    for (named, name) in [
        (Named::known(b"host", &mut scratch), "host"),
        (Named::copied(b"via", &mut Vec::new()), "via"),
        (
            Named::coded(Coded::Plain(b"x-name"), &mut Vec::new()).unwrap(),
            "x-name",
        ),
        (
            Named::coded(host, &mut Vec::new()).unwrap(),
            "www.example.com",
        ),
    ] {
        let line = named.with(host).unwrap();
        assert_eq!(line, Line::new(name.as_bytes(), b"www.example.com"));
    }
    assert!(Named::coded(Coded::Huffman(&[0]), &mut scratch).is_none());
    let named = Named::known(b"host", &mut scratch);
    assert!(named.with(Coded::Huffman(&[0])).is_none());
}
