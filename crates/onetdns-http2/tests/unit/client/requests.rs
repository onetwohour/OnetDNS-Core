use super::*;
use crate::hpack::Decoder;
use crate::Fields;

const DNS: (&str, &str) = ("dns.test", "/dns-query");

const KNOWN: usize = 6 + 2 + 3;

struct Link {
    requests: Requests,
    server: Decoder,
}

impl Link {
    fn new() -> Self {
        Self {
            requests: Requests::default(),
            server: Decoder::new(4096),
        }
    }

    fn ask(&mut self, payload: Payload, (authority, path): (&str, &str)) -> usize {
        let mut out = b"before".to_vec();
        let asked = &mut self.requests;
        assert!(asked.encode(&mut out, payload, authority, path, Some(40)));
        let head = out.strip_prefix(b"before").unwrap();
        let fields = payload.request_fields(authority, path, Some("40"));
        let expected = fields.map(|(name, value)| (name.as_bytes(), value.as_bytes()));
        let expected = expected.collect::<Fields>();
        assert_eq!(self.server.decoded(head).unwrap(), expected);
        head.len()
    }
}

#[test]
fn a_request_like_the_last_one_is_a_few_bytes() {
    let mut link = Link::new();
    let first = link.ask(Payload::Dns, DNS);
    assert_eq!(link.ask(Payload::Dns, DNS), KNOWN);
    let other_path = link.ask(Payload::Dns, ("dns.test", "/dns-query/laptop"));
    assert!((KNOWN + 1..first).contains(&other_path), "{other_path}");
    assert_eq!(link.ask(Payload::Dns, DNS), KNOWN);
    for (payload, server) in [
        (Payload::Odoh, DNS),
        (Payload::Ohttp, DNS),
        (Payload::Ohttp, ("other.test", "/gateway")),
        (Payload::Dns, DNS),
    ] {
        assert!(link.ask(payload, server) > KNOWN, "{payload:?}");
        assert_eq!(link.ask(payload, server), KNOWN, "{payload:?}");
    }
}

#[test]
fn the_servers_table_is_filled_only_as_far_as_it_allows() {
    let mut link = Link::new();
    let first = link.ask(Payload::Dns, DNS);
    let size = link.requests.added.as_ref().unwrap().size as u32;
    let unadded = first + 2;
    link.requests.limit(size);
    assert_eq!(link.ask(Payload::Dns, DNS), KNOWN + Allowance::MAX_UPDATE);
    link.requests.limit(size - 1);
    assert!(link.ask(Payload::Dns, DNS) > unadded);
    assert_eq!(link.ask(Payload::Dns, DNS), unadded);
    link.requests.limit(4096);
    assert_eq!(link.ask(Payload::Dns, DNS), unadded);
}

#[test]
fn a_head_that_needs_two_frames_leaves_the_connection_as_it_was() {
    let mut link = Link::new();
    link.ask(Payload::Dns, DNS);
    link.requests.limit(1000);
    let long = "\\".repeat(DEFAULT_MAX_FRAME);
    let mut out = b"before".to_vec();
    let requests = &mut link.requests;
    assert!(!requests.encode(&mut out, Payload::Dns, "dns.test", &long, Some(40)));
    assert_eq!(out, b"before");
    assert_eq!(link.ask(Payload::Dns, DNS), KNOWN + Allowance::MAX_UPDATE);
}

#[test]
fn a_request_without_content_names_no_type() {
    let mut out = Vec::new();
    let mut requests = Requests::default();
    assert!(requests.encode(&mut out, Payload::KeyConfigs, "dns.test", "/keys", None));
    let lines: [(&[u8], &[u8]); 4] = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/keys"),
    ];
    let read = Decoder::new(4096).decoded(&out).unwrap();
    assert_eq!(read, lines.into_iter().collect());
}
