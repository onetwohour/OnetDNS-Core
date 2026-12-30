use super::*;
use std::cell::Cell;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use onetdns_core::pace::MESSAGE_DEADLINE;
use onetdns_core::test_sockets::deadline_accept;

use crate::server::testing::{answer, base64url_encode, h1_request};
use crate::server::{DohAnswer, Request, TestServer, Web, MAX_DNS_MESSAGE};

fn run_h1(get: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        TestServer::new("/dns-query", |q, _id| {
            let mut r = q.to_vec();
            r.reverse();
            answer(r)
        })
        .h1(&mut s)
        .ok();
    });

    let query = vec![0xABu8, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00];
    let raw = if get {
        let b64 = base64url_encode(&query);
        format!("GET /dns-query?dns={b64} HTTP/1.1\r\nHost: dns.test\r\nAccept: application/dns-message\r\n\r\n")
            .into_bytes()
    } else {
        let mut v = format!(
            "POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            query.len()
        )
        .into_bytes();
        v.extend_from_slice(&query);
        v
    };
    let resp = h1_request(addr, &raw);
    let split = find_sub(&resp, b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&resp[..split]).unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "200 응답: {head}");
    let body = &resp[split + 4..];
    let mut expected = query.clone();
    expected.reverse();
    assert_eq!(body, &expected[..]);
    drop(server);
}

#[test]
fn doh_h1_post_roundtrip() {
    run_h1(false);
}

#[test]
fn doh_h1_get_roundtrip() {
    run_h1(true);
}

#[test]
fn doh_h1_rejects_bad_path() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        TestServer::new("/dns-query", |_q, _id| answer(vec![1, 2, 3]))
            .h1(&mut s)
            .ok();
    });
    let resp = h1_request(addr, b"GET /wrong HTTP/1.1\r\nHost: x\r\n\r\n");
    let head = std::str::from_utf8(&resp).unwrap();
    assert!(head.starts_with("HTTP/1.1 404"), "404: {head}");
    drop(server);
}

#[test]
/// A client given only the server's host name asks at `/`.
fn doh_h1_answers_at_the_root() {
    let status = h1_status(
        b"POST / HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns"
            .to_vec(),
    );
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
}

fn h1_status(raw: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        TestServer::new("/dns-query", |query, _| answer(query.to_vec()))
            .h1(&mut stream)
            .ok();
    });
    let response = h1_request(addr, &raw);
    server.join().unwrap();
    String::from_utf8(response).unwrap()
}

#[test]
/// RFC 9110 requires Allow on a 405; without it the client cannot know which method to retry
/// with.
fn method_not_allowed_lists_the_methods_we_take() {
    let put = b"PUT /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns";
    let response = h1_status(put.to_vec());
    assert!(response.starts_with("HTTP/1.1 405"), "{response:?}");
    assert!(
        response.to_ascii_lowercase().contains("allow: get, post"),
        "405 에 Allow 가 없습니다: {response:?}"
    );
}

#[test]
/// Accepting one would let a single request be read as two.
fn doh_h1_rejects_malformed_or_ambiguous_requests() {
    let no_type = b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Length: 3\r\n\r\ndns";
    let status = h1_status(no_type.to_vec());
    assert!(status.starts_with("HTTP/1.1 415"), "{status:?}");

    let bad_line = b"POST /dns-query HTTP/1.1 extra\r\nHost: dns.test\r\n\r\n";
    assert!(h1_status(bad_line.to_vec()).starts_with("HTTP/1.1 400"));

    let malformed_header = b"GET /dns-query?dns=ZG5z HTTP/1.1\r\nHost dns.test\r\n\r\n";
    assert!(h1_status(malformed_header.to_vec()).starts_with("HTTP/1.1 400"));

    let get_body =
        b"GET /dns-query?dns=ZG5z HTTP/1.1\r\nHost: dns.test\r\nContent-Length: 1\r\n\r\nx";
    assert!(h1_status(get_body.to_vec()).starts_with("HTTP/1.1 400"));

    let past_the_end =
        b"GET /dns-query?dns=ZG5z HTTP/1.1\r\nHost: dns.test\r\n\r\nGET / HTTP/1.1\r\n";
    assert!(h1_status(past_the_end.to_vec()).starts_with("HTTP/1.1 400"));

    let no_query = b"GET /dns-query HTTP/1.1\r\nHost: dns.test\r\n\r\n";
    assert!(h1_status(no_query.to_vec()).starts_with("HTTP/1.1 400"));

    let signed_length = b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: +3\r\n\r\ndns";
    assert!(h1_status(signed_length.to_vec()).starts_with("HTTP/1.1 400"));

    let control_in_value =
        b"GET /dns-query?dns=ZG5z HTTP/1.1\r\nHost: dns.test\r\nX-Test: a\0b\r\n\r\n";
    assert!(h1_status(control_in_value.to_vec()).starts_with("HTTP/1.1 400"));
}

#[test]
/// RFC 8484 has DoH clients read status codes like any HTTP client. A 5xx means a server fault:
/// the client resends to the same server, and server error metrics fill with request errors. An
/// unreadable body is a request error.
fn doh_body_rejections_are_client_errors_not_server_errors() {
    /// Sends one request and returns only the status line.
    fn status_for(reply: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            TestServer::new("/dns-query", move |_q, _id| Err(reply))
                .h1(&mut s)
                .ok();
        });
        let raw = b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns";
        let resp = String::from_utf8_lossy(&h1_request(addr, raw)).to_string();
        server.join().unwrap();
        resp.lines().next().unwrap_or_default().to_string()
    }

    assert!(
        status_for("400").contains(" 400 "),
        "읽지 못한 본문은 요청 잘못이므로 4xx 여야 합니다: {}",
        status_for("400")
    );
    assert!(
        status_for("403").contains(" 403 "),
        "신원이 어긋난 것은 403 이어야 합니다: {}",
        status_for("403")
    );
    assert!(
        status_for("502").contains(" 502 "),
        "답을 만들지 못한 것만 5xx 입니다: {}",
        status_for("502")
    );
}

#[test]
/// A 5xx instead would make the client resend the query; no status line may go out.
fn withheld_answers_end_the_connection_without_a_response() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        TestServer::new("/dns-query", |_, _| Ok(None)).h1(&mut stream)
    });
    let raw = b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns";
    let response = h1_request(addr, raw);
    assert!(
        matches!(server.join().unwrap(), Ok(None)),
        "답하지 않기로 한 것을 HTTP/1.1 연결 오류로 끝냈습니다"
    );
    assert!(
        response.is_empty(),
        "답하지 않기로 한 요청에 HTTP/1.1 응답을 보냈습니다: {}",
        String::from_utf8_lossy(&response)
    );
}

#[test]
/// RFC 8484 requires explicit freshness no longer than the minimum TTL of the answer section.
fn doh_responses_declare_their_freshness() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        TestServer::new("/dns-query", |_q, _id| {
            Ok(Some(DohAnswer {
                body: vec![1, 2, 3],
                max_age: 137,
            }))
        })
        .h1(&mut s)
        .ok();
    });
    let raw = b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns";
    let resp = String::from_utf8_lossy(&h1_request(addr, raw)).to_ascii_lowercase();
    server.join().unwrap();
    assert!(
        resp.contains("cache-control: private, max-age=137"),
        "HTTP/1.1 응답이 공유 캐시를 막고 신선도를 알려야 합니다: {resp}"
    );
}

/// A peer whose whole request has arrived, handed out `per_read` bytes at a time. What the server
/// writes is kept, and how many writes it took.
struct Peer {
    request: Vec<u8>,
    read: usize,
    per_read: usize,
    response: Vec<u8>,
    writes: usize,
}

impl Read for Peer {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let rest = &self.request[self.read..];
        let n = rest.len().min(buf.len()).min(self.per_read);
        buf[..n].copy_from_slice(&rest[..n]);
        self.read += n;
        Ok(n)
    }
}

impl Write for Peer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.response.extend_from_slice(buf);
        self.writes += 1;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The server's response to `request` arriving `per_read` bytes at a time.
fn respond_to(request: &[u8], per_read: usize) -> String {
    String::from_utf8(answered(request, per_read).response).unwrap()
}

fn answered(request: &[u8], per_read: usize) -> Peer {
    let mut peer = Peer {
        request: request.to_vec(),
        read: 0,
        per_read,
        response: Vec::new(),
        writes: 0,
    };
    TestServer::new("/dns-query", |query, _| answer(query.to_vec()))
        .h1(&mut peer)
        .ok();
    peer
}

/// A request answered with a DNS message, and one refused without a body.
const ANSWERED_AND_REFUSED: [&[u8]; 2] = [
    b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns",
    b"DELETE /dns-query HTTP/1.1\r\nHost: dns.test\r\n\r\n",
];

#[test]
/// A TLS stream seals each write in records of its own.
fn a_response_is_one_write() {
    for request in ANSWERED_AND_REFUSED {
        let peer = answered(request, usize::MAX);
        assert_eq!(
            peer.writes,
            1,
            "{}",
            String::from_utf8_lossy(&peer.response)
        );
    }
}

#[test]
fn a_response_says_how_long_its_body_is() {
    for request in ANSWERED_AND_REFUSED {
        let response = answered(request, usize::MAX).response;
        let end = find_sub(&response, b"\r\n\r\n").expect("응답 머리의 끝");
        let head = std::str::from_utf8(&response[..end]).unwrap();
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .expect("Content-Length");
        assert_eq!(
            length.parse::<usize>(),
            Ok(response.len() - end - 4),
            "{head}"
        );
    }
}

#[test]
fn a_response_is_one_buffer_of_its_size() {
    let mut answer = Vec::new();
    write_dns(&mut answer, b"answer", 300);
    let peak = onetdns_core::test_alloc::peak(|| write_dns(&mut Vec::new(), b"answer", 300));
    assert_eq!(peak, answer.len(), "DNS 답");

    let mut refusal = Vec::new();
    write_status(&mut refusal, STATUS_METHOD_NOT_ALLOWED);
    let peak = onetdns_core::test_alloc::peak(|| {
        write_status(&mut Vec::new(), STATUS_METHOD_NOT_ALLOWED);
    });
    assert_eq!(peak, refusal.len(), "405");
}

#[test]
/// Each of these heads is malformed or could be read another way by a front end, so it is refused
/// rather than guessed at.
fn heads_that_could_be_read_two_ways_are_refused() {
    let refused: [(&str, &[u8]); 14] = [
        (
            "Transfer-Encoding",
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked",
        ),
        ("Host 중복", b"GET / HTTP/1.1\r\nHost: a\r\nHost: b"),
        ("Host 없음", b"GET / HTTP/1.1\r\nAccept: */*"),
        ("빈 Host", b"GET / HTTP/1.1\r\nHost: \t"),
        (
            "Content-Length 중복",
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nContent-Length: 3",
        ),
        (
            "Content-Type 중복",
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Type: a\r\nContent-Type: a",
        ),
        (
            "부호가 붙은 길이",
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +3",
        ),
        (
            "usize 를 넘는 길이",
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999999",
        ),
        ("CR 없는 LF", b"GET / HTTP/1.1\nHost: a"),
        ("HTTP/1.0", b"GET / HTTP/1.0\r\nHost: a"),
        ("절대 형식 대상", b"GET http://a/ HTTP/1.1\r\nHost: a"),
        ("요청 줄의 남는 토큰", b"GET / HTTP/1.1 x\r\nHost: a"),
        ("이름과 콜론 사이의 공백", b"GET / HTTP/1.1\r\nHost : a"),
        ("값의 제어 문자", b"GET / HTTP/1.1\r\nHost: a\x7fb"),
    ];
    for (label, head) in refused {
        assert!(
            H1Head::parse(head).is_none(),
            "{label}: 거절해야 할 헤더를 받았습니다"
        );
    }

    let head = H1Head::parse(
        b"POST /dns-query?x HTTP/1.1\r\nhost:\tdns.test \r\nCONTENT-LENGTH: 3\r\nContent-Type: application/dns-message",
    )
    .expect("정상 헤더를 거절했습니다");
    assert_eq!(head.method, b"POST");
    assert_eq!(head.target, b"/dns-query?x");
    assert_eq!(head.content_length, Some(3));
    assert!(
        head.content_type == Some(Media::Dns),
        "Content-Type 을 DNS 메시지로 읽어야 합니다"
    );
}

#[test]
/// The body is read by Content-Length alone. A POST without one, or longer than any DNS message,
/// is refused before its body is read, and bytes past the declared length are refused rather than
/// read as the start of another request.
fn post_bodies_are_read_by_their_declared_length() {
    let post = |length: &str, body: &str| {
        format!(
            "POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\n{length}\r\n{body}"
        )
        .into_bytes()
    };
    let too_long = format!("Content-Length: {}\r\n", MAX_DNS_MESSAGE + 1);
    let past_budget = format!(
        "POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: message/ohttp-req\r\nContent-Length: {}\r\n\r\n",
        Holder::DohRequests.bytes() + 1
    );
    for (label, request, status) in [
        ("길이 없음", post("", "dns"), "411"),
        ("DNS 메시지보다 긴 본문", post(&too_long, ""), "413"),
        ("DoH 요청 예산보다 긴 본문", past_budget.into_bytes(), "413"),
        (
            "선언보다 긴 본문",
            post("Content-Length: 2\r\n", "dns"),
            "400",
        ),
        (
            "선언과 같은 본문",
            post("Content-Length: 3\r\n", "dns"),
            "200",
        ),
    ] {
        let response = respond_to(&request, usize::MAX);
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{label}: {status} 이어야 합니다: {response:?}"
        );
    }
}

#[test]
/// Only new bytes are searched for the blank line that ends the head, so it must still be found when
/// reads split it.
fn a_head_split_across_reads_is_found() {
    let request =
        b"GET /dns-query?dns=AAABAAABAAAAAAAAA2NvbQAAAQAB HTTP/1.1\r\nHost: dns.test\r\n\r\n";
    for per_read in [1, 2, 3, 5, usize::MAX] {
        let response = respond_to(request, per_read);
        assert!(
            response.starts_with("HTTP/1.1 200 "),
            "{per_read}바이트씩 읽어도 헤더 끝을 찾아야 합니다: {response:?}"
        );
        let response = respond_to(ANSWERED_AND_REFUSED[0], per_read);
        assert!(
            response.ends_with("\r\n\r\ndns"),
            "{per_read}: {response:?}"
        );
    }
}

/// Answers every request later, while it has `room`.
struct Later {
    room: bool,
    oblivious: bool,
    asked: usize,
    /// Every head it reads makes the connection look for a web server.
    read: Cell<bool>,
}

impl Site for Later {
    fn doh_path(&self) -> &str {
        "/dns-query"
    }

    fn web(&self) -> Option<&dyn Web> {
        self.read.set(true);
        None
    }

    fn oblivious(&self) -> bool {
        self.oblivious
    }

    fn relays(&self, _: &[u8]) -> bool {
        false
    }

    fn ask(&mut self, _: u32, request: Request<'_>) -> Reply<'_> {
        if !self.room {
            return Reply::Full;
        }
        self.asked += 1;
        match request {
            Request::Dns { query, .. } => {
                assert_eq!(query, b"dns");
                Reply::LaterDns
            }
            Request::Errand(errand) => {
                assert!(errand.held() >= "/.well-known/odohconfigs".len());
                Reply::LaterHttp
            }
            Request::Web(_) => Reply::LaterHttp,
        }
    }
}

impl Later {
    fn new() -> Self {
        Self {
            room: true,
            oblivious: true,
            asked: 0,
            read: Cell::new(false),
        }
    }
}

#[test]
fn a_query_without_room_is_asked_again_and_answered_later() {
    let (mut h1, now) = (H1::default(), Instant::now());
    let mut site = Later::new();
    site.room = false;
    let mut out = Vec::new();
    let post = ANSWERED_AND_REFUSED[0];
    let begun = &post[..post.len() - 1];
    assert_eq!(h1.receive(begun, &mut site, now, &mut out), Need::Input);
    assert!(h1.deadline().is_some());
    assert_eq!(h1.receive(post, &mut site, now, &mut out), Need::Room);
    assert_eq!(h1.deadline(), None, "서버를 기다리는 요청입니다");
    site.room = true;
    assert_eq!(h1.receive(post, &mut site, now, &mut out), Need::End);
    assert_eq!((site.asked, out.len()), (1, 0));
    h1.answer(b"answer", |_| 7, &mut out);
    let response = String::from_utf8(out).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.contains("max-age=7\r\n"), "{response}");
    assert!(response.ends_with("\r\n\r\nanswer"), "{response}");
}

#[test]
fn a_head_is_read_once_while_its_body_comes() {
    let (mut h1, mut site) = (H1::default(), Later::new());
    let post = ANSWERED_AND_REFUSED[0];
    for (left, need, read) in [
        (2, Need::Input, true),
        (1, Need::Input, false),
        (0, Need::End, true),
    ] {
        let input = &post[..post.len() - left];
        let received = h1.receive(input, &mut site, Instant::now(), &mut Vec::new());
        assert_eq!(
            (received, site.read.take()),
            (need, read),
            "{left}바이트 남음"
        );
    }
}

#[test]
fn an_errand_is_answered_as_it_comes() {
    let mut h1 = H1::default();
    let mut site = Later::new();
    let get = b"GET /.well-known/odohconfigs HTTP/1.1\r\nHost: dns.test\r\n\r\n";
    let mut out = Vec::new();
    let need = h1.receive(get, &mut site, Instant::now(), &mut out);
    assert_eq!((need, site.asked), (Need::End, 1));
    h1.answer(b"HTTP/1.1 404 Not Found\r\n\r\n", |_| 7, &mut out);
    assert_eq!(out, b"HTTP/1.1 404 Not Found\r\n\r\n");

    let mut plain = Later::new();
    plain.oblivious = false;
    out.clear();
    H1::default().receive(get, &mut plain, Instant::now(), &mut out);
    assert!(out.starts_with(b"HTTP/1.1 404 "));
    assert_eq!(plain.asked, 0, "맡을 서비스가 없는 요청을 넘겼습니다");
}

#[test]
/// Bytes earn time, so a request that trickles in ends, and a head alone starts the clock.
fn a_request_must_arrive_at_the_pace_of_a_dns_message() {
    let (mut h1, start) = (H1::default(), Instant::now());
    let mut site = Later::new();
    let mut out = Vec::new();
    let mut receive = |h1: &mut H1, input: &[u8], now| {
        assert_eq!(h1.receive(input, &mut site, now, &mut out), Need::Input);
        h1.deadline().map(|by| by - start)
    };
    assert_eq!(receive(&mut h1, b"", start), None);
    let head = b"GET / HTTP/1.1\r\nHost: ";
    assert_eq!(receive(&mut h1, &head[..4], start), Some(MESSAGE_DEADLINE));
    let later = start + MESSAGE_DEADLINE / 2;
    let earned = MESSAGE_DEADLINE * (head.len() - 4) as u32 / MAX_DNS_MESSAGE as u32;
    assert_eq!(
        receive(&mut h1, head, later),
        Some(MESSAGE_DEADLINE + earned)
    );
}
