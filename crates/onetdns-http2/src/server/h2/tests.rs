use super::*;
use std::net::{TcpListener, TcpStream};
use std::thread;

use onetdns_core::test_sockets::{deadline_accept, deadline_connect};

use crate::frame;
use crate::hpack;
use crate::server::testing::{
    answer, answered_on, barrier, base64url_encode, doh_post_header_block, fixed_web, get_block,
    h2_connect, h2_connect_with, h2_exchange_on, initial_window, open_stream, resets,
    response_headers, spawn_shared,
};
use crate::wire::read_frame;

fn h2_client_doh(addr: std::net::SocketAddr, dns_query: &[u8], use_get: bool) -> Vec<u8> {
    let mut c = deadline_connect(addr);
    c.write_all(frame::PREFACE).unwrap();

    send_frame(&mut c, frame_type::SETTINGS, 0, 0, &[]).unwrap();

    let path_str;
    let headers: Vec<(&str, &str)> = if use_get {
        let b64 = base64url_encode(dns_query);
        path_str = format!("/dns-query?dns={b64}");
        vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "dns.test"),
            (":path", &path_str),
            ("accept", "application/dns-message"),
        ]
    } else {
        vec![
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "dns.test"),
            (":path", "/dns-query"),
            ("content-type", "application/dns-message"),
        ]
    };
    let block = hpack::encode_response(&headers);
    let end = if use_get {
        flags::END_HEADERS | flags::END_STREAM
    } else {
        flags::END_HEADERS
    };
    send_frame(&mut c, frame_type::HEADERS, end, 1, &block).unwrap();
    if !use_get {
        send_frame(&mut c, frame_type::DATA, flags::END_STREAM, 1, dns_query).unwrap();
    }

    let mut body = Vec::new();
    let mut got_status_ok = false;
    let mut dec = Decoder::new(4096);
    loop {
        let (h, payload) = match read_frame(&mut c) {
            Ok(v) => v,
            Err(_) => break,
        };
        match h.frame_type {
            frame_type::HEADERS => {
                let blk = strip_headers(&payload, h.flags).unwrap();
                let hs = dec.decoded(blk).unwrap();
                if hs.get(b":status") == Some(b"200") {
                    got_status_ok = true;
                }
                if h.has_flag(flags::END_STREAM) {
                    break;
                }
            }
            frame_type::DATA => {
                body.extend_from_slice(strip_padding(&payload, h.flags).unwrap());
                if h.has_flag(flags::END_STREAM) {
                    break;
                }
            }
            frame_type::SETTINGS if !h.has_flag(flags::ACK) => {
                send_frame(&mut c, frame_type::SETTINGS, flags::ACK, 0, &[]).unwrap();
            }
            _ => {}
        }
    }
    assert!(got_status_ok, "200 응답 기대");
    body
}

fn run(use_get: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        serve_doh(&mut s, "/dns-query", |q, _token| {
            let mut r = q.to_vec();
            r.reverse();
            answer(r)
        })
        .ok();
    });

    let query = vec![0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00];
    let resp = h2_client_doh(addr, &query, use_get);
    let mut expected = query.clone();
    expected.reverse();
    assert_eq!(resp, expected);
    drop(server);
}

#[test]
fn doh_post_roundtrip() {
    run(false);
}

#[test]
fn doh_get_roundtrip() {
    run(true);
}

#[test]
/// Only servers may push. The SETTINGS say so and give the limits the client is held to.
fn server_rejects_client_push_promise() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh(&mut stream, "/dns-query", |query, _| answer(query.to_vec()))
    });

    let mut client = deadline_connect(addr);
    client.write_all(frame::PREFACE).unwrap();
    send_frame(&mut client, frame_type::SETTINGS, 0, 0, &[]).unwrap();
    send_frame(
        &mut client,
        frame_type::PUSH_PROMISE,
        flags::END_HEADERS,
        1,
        &[0, 0, 0, 2],
    )
    .unwrap();
    let (initial, payload) = read_frame(&mut client).unwrap();
    assert_eq!(initial.frame_type, frame_type::SETTINGS);
    let announced: Vec<(u16, u32)> = payload
        .chunks(6)
        .map(|s| {
            (
                u16::from_be_bytes([s[0], s[1]]),
                u32::from_be_bytes([s[2], s[3], s[4], s[5]]),
            )
        })
        .collect();
    assert_eq!(
        announced,
        [
            (settings::MAX_CONCURRENT_STREAMS, MAX_H2_STREAMS as u32),
            (
                settings::MAX_HEADER_LIST_SIZE,
                MAX_DECODED_HEADER_LIST as u32
            ),
            (settings::ENABLE_PUSH, 0),
        ]
    );
    let (ack, _) = read_frame(&mut client).unwrap();
    assert_eq!(ack.frame_type, frame_type::SETTINGS);
    assert!(ack.has_flag(flags::ACK));
    drop(client);

    assert!(matches!(server.join().unwrap(), Err(H2Error::Protocol)));
}

#[test]
fn server_requires_client_settings_as_first_frame() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh(&mut stream, "/dns-query", |query, _| answer(query.to_vec()))
    });

    let mut client = deadline_connect(addr);
    client.write_all(frame::PREFACE).unwrap();
    send_frame(&mut client, frame_type::PING, 0, 0, &[0; 8]).unwrap();
    let (initial, _) = read_frame(&mut client).unwrap();
    assert_eq!(initial.frame_type, frame_type::SETTINGS);
    drop(client);

    assert!(matches!(server.join().unwrap(), Err(H2Error::Protocol)));
}

#[test]
fn deadline_reset_ignores_control_only_traffic() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let resets = Arc::new(AtomicUsize::new(0));
    let server_resets = resets.clone();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh_with_deadline_reset(
            &mut stream,
            "/dns-query",
            |query, _| answer(query.to_vec()),
            |_| {
                server_resets.fetch_add(1, Ordering::Relaxed);
            },
            &std::sync::atomic::AtomicBool::new(false),
            None,
            None,
        )
    });

    let mut client = deadline_connect(addr);
    client.write_all(frame::PREFACE).unwrap();
    send_frame(&mut client, frame_type::SETTINGS, 0, 0, &[]).unwrap();
    send_frame(&mut client, frame_type::PING, 0, 0, &[7; 8]).unwrap();
    send_frame(&mut client, frame_type::GOAWAY, 0, 0, &[0; 8]).unwrap();

    assert!(server.join().unwrap().is_ok());
    assert_eq!(resets.load(Ordering::Relaxed), 1);
}

/// Frames the server sends until it closes the connection.
fn frames_until_close(client: &mut TcpStream) -> Vec<(frame::FrameHeader, Vec<u8>)> {
    let mut frames = Vec::new();
    while let Ok(frame) = read_frame(client) {
        frames.push(frame);
    }
    frames
}

/// The last stream each GOAWAY named, in order.
fn goaway_last_streams(frames: &[(frame::FrameHeader, Vec<u8>)]) -> Vec<u32> {
    frames
        .iter()
        .filter(|(h, payload)| {
            h.frame_type == frame_type::GOAWAY
                && payload[4..8] == error_code::NO_ERROR.to_be_bytes()
        })
        .map(|(_, payload)| u32::from_be_bytes(payload[..4].try_into().unwrap()))
        .collect()
}

/// Reads up to the server's drain PING, which follows its first GOAWAY.
fn frames_until_drain_ping(client: &mut TcpStream) -> Vec<(frame::FrameHeader, Vec<u8>)> {
    let mut frames = Vec::new();
    loop {
        let frame = read_frame(client).expect("the server closed before its drain PING");
        let done = frame.0.frame_type == frame_type::PING
            && !frame.0.has_flag(flags::ACK)
            && frame.1 == DRAIN_PING;
        frames.push(frame);
        if done {
            return frames;
        }
    }
}

#[test]
/// Streams the client opened before it acknowledged the drain PING are answered, including one
/// open when draining starts. One opened after is refused, so the client knows it was not
/// processed. The refused stream's header block continues in a second frame, which must not
/// break the connection.
fn draining_announces_goaway_and_finishes_streams_it_took() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let draining = Arc::new(AtomicBool::new(false));
    let server_draining = draining.clone();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh_with_deadline_reset(
            &mut stream,
            "/dns-query",
            |query, _| answer(query.to_vec()),
            |_| {},
            &server_draining,
            None,
            None,
        )
    });

    let mut client = h2_connect(addr);
    assert_eq!(h2_exchange_on(&mut client, 1, b"first"), b"first");
    send_frame(
        &mut client,
        frame_type::HEADERS,
        flags::END_HEADERS,
        3,
        &doh_post_header_block(),
    )
    .unwrap();
    draining.store(true, Ordering::Release);
    // Moves the server past a frame boundary, where it sees `draining`.
    send_frame(&mut client, frame_type::PING, 0, 0, &[1; 8]).unwrap();
    send_frame(
        &mut client,
        frame_type::HEADERS,
        flags::END_HEADERS,
        5,
        &doh_post_header_block(),
    )
    .unwrap();
    send_frame(
        &mut client,
        frame_type::DATA,
        flags::END_STREAM,
        5,
        b"in flight",
    )
    .unwrap();
    let mut frames = frames_until_drain_ping(&mut client);
    assert_eq!(goaway_last_streams(&frames), [MAX_STREAM_ID]);
    send_frame(&mut client, frame_type::PING, flags::ACK, 0, &DRAIN_PING).unwrap();
    let block = doh_post_header_block();
    send_frame(&mut client, frame_type::HEADERS, 0, 7, &block[..2]).unwrap();
    send_frame(
        &mut client,
        frame_type::CONTINUATION,
        flags::END_HEADERS,
        7,
        &block[2..],
    )
    .unwrap();
    send_frame(
        &mut client,
        frame_type::DATA,
        flags::END_STREAM,
        3,
        b"second",
    )
    .unwrap();

    frames.extend(frames_until_close(&mut client));
    assert!(server.join().unwrap().is_ok());
    assert_eq!(goaway_last_streams(&frames), [MAX_STREAM_ID, 5]);
    assert!(frames
        .iter()
        .any(|(h, payload)| h.frame_type == frame_type::RST_STREAM
            && h.stream_id == 7
            && *payload == error_code::REFUSED_STREAM.to_be_bytes()));
    assert_eq!(answered_on(&frames, 5), b"in flight");
    assert_eq!(answered_on(&frames, 3), b"second");
}

#[test]
/// A connection accepted just before the listener stopped gets its first request answered:
/// the client sent it before it could read any GOAWAY.
fn a_connection_accepted_while_draining_answers_its_first_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh_with_deadline_reset(
            &mut stream,
            "/dns-query",
            |query, _| answer(query.to_vec()),
            |_| {},
            &std::sync::atomic::AtomicBool::new(true),
            None,
            None,
        )
    });

    let mut client = h2_connect(addr);
    assert_eq!(h2_exchange_on(&mut client, 1, b"late"), b"late");
    send_frame(&mut client, frame_type::PING, flags::ACK, 0, &DRAIN_PING).unwrap();
    let frames = frames_until_close(&mut client);
    assert!(server.join().unwrap().is_ok());
    assert_eq!(goaway_last_streams(&frames).last(), Some(&1));
}

#[test]
/// An idle connection that times out while draining says GOAWAY before it closes.
fn idle_connection_ends_with_goaway_while_draining() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let draining = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server_draining = draining.clone();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        stream
            .set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .unwrap();
        serve_doh_with_deadline_reset(
            &mut stream,
            "/dns-query",
            |query, _| answer(query.to_vec()),
            |_| {},
            &server_draining,
            None,
            None,
        )
    });

    let mut client = h2_connect(addr);
    assert_eq!(h2_exchange_on(&mut client, 1, b"only"), b"only");
    draining.store(true, std::sync::atomic::Ordering::Release);
    let frames = frames_until_close(&mut client);
    assert!(server.join().unwrap().is_ok());
    assert_eq!(goaway_last_streams(&frames).last(), Some(&1));
}

#[test]
/// Past the limit the block is not decoded, so the connection must end; otherwise the peer can
/// postpone END_HEADERS forever and fill memory.
fn continuation_flood_ends_the_connection_at_the_header_block_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh(&mut stream, "/dns-query", |query, _| answer(query.to_vec()))
    });

    let mut client = h2_connect(addr);
    send_frame(
        &mut client,
        frame_type::HEADERS,
        0,
        1,
        &doh_post_header_block(),
    )
    .unwrap();

    let chunk = vec![0u8; 4096];
    let mut sent = 0usize;
    let mut goaway = None;
    while sent <= MAX_H2_HEADER_BLOCK * 2 {
        if send_frame(&mut client, frame_type::CONTINUATION, 0, 1, &chunk).is_err() {
            break;
        }
        sent += chunk.len();
        client
            .set_read_timeout(Some(std::time::Duration::from_millis(50)))
            .unwrap();
        if let Ok((h, payload)) = read_frame(&mut client) {
            if h.frame_type == frame_type::GOAWAY {
                goaway = Some(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
                break;
            }
        }
    }
    assert_eq!(
        goaway,
        Some(error_code::COMPRESSION_ERROR),
        "헤더 상한을 넘겨도 연결을 끊지 않았습니다. {sent}바이트를 버퍼에 쌓았습니다"
    );
    assert!(
        server.join().unwrap().is_err(),
        "풀지 않은 헤더 블록 뒤에도 연결을 이어 갔습니다"
    );
}

#[test]
/// A reset stream that kept its budget would refuse normal queries after enough cycles.
/// Requests finish synchronously in the frame loop, so the cycles add no work either.
fn rapid_reset_cycles_do_not_leak_the_stream_budget() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh(&mut stream, "/dns-query", |query, _| answer(query.to_vec()))
    });

    let mut client = h2_connect(addr);
    let block = doh_post_header_block();
    let cycles = MAX_H2_STREAMS as u32 * 8;
    for index in 0..cycles {
        let sid = index * 2 + 1;
        send_frame(
            &mut client,
            frame_type::HEADERS,
            flags::END_HEADERS,
            sid,
            &block,
        )
        .unwrap();
        send_frame(
            &mut client,
            frame_type::RST_STREAM,
            0,
            sid,
            &error_code::CANCEL.to_be_bytes(),
        )
        .unwrap();
    }

    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let query = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01";
    let echoed = h2_exchange_on(&mut client, cycles * 2 + 1, query);
    assert_eq!(
        echoed, query,
        "{cycles}번 열고 끊은 뒤 정상 질의가 처리되지 않았습니다"
    );
    drop(client);
    let _ = server.join().unwrap();
}

const QUERY: &[u8] = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01";

fn spawn_server<H>(
    handler: H,
) -> (
    std::net::SocketAddr,
    thread::JoinHandle<Result<(), H2Error>>,
)
where
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh(&mut stream, "/dns-query", handler)
    });
    (addr, server)
}

/// Plays a client's bytes from a script and keeps each write the server makes apart.
struct Scripted {
    input: std::io::Cursor<Vec<u8>>,
    writes: Vec<Vec<u8>>,
}

impl Scripted {
    /// A client that sends its preface, an empty SETTINGS and a POST of `query` on stream 1.
    fn post(query: &[u8]) -> Self {
        let mut input = frame::PREFACE.to_vec();
        frame::write_frame(&mut input, frame_type::SETTINGS, 0, 0, &[]);
        let block = doh_post_header_block();
        frame::write_frame(
            &mut input,
            frame_type::HEADERS,
            flags::END_HEADERS,
            1,
            &block,
        );
        frame::write_frame(&mut input, frame_type::DATA, flags::END_STREAM, 1, query);
        Self {
            input: std::io::Cursor::new(input),
            writes: Vec::new(),
        }
    }

    /// The frame types in each write.
    fn frame_types(&self) -> Vec<Vec<u8>> {
        self.writes
            .iter()
            .map(|write| {
                let mut types = Vec::new();
                let mut rest = write.as_slice();
                while let Some(h) = frame::FrameHeader::parse(rest) {
                    types.push(h.frame_type);
                    rest = &rest[frame::FRAME_HEADER_LEN + h.length as usize..];
                }
                types
            })
            .collect()
    }
}

impl Read for Scripted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Scripted {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.writes.push(data.to_vec());
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
/// Each write is a TLS record and a system call, so what the server has to say goes out together
/// before it next reads. A request that ends on its first DATA frame needs no window back: its
/// stream takes no more, and the connection's credit returns once half the window is spent.
fn frames_go_out_together_before_the_next_read() {
    let mut stream = Scripted::post(b"query");
    serve_doh(&mut stream, "/dns-query", |query, _| answer(query.to_vec())).unwrap();
    assert_eq!(
        stream.frame_types(),
        [
            vec![frame_type::SETTINGS],
            vec![frame_type::SETTINGS],
            vec![frame_type::HEADERS, frame_type::DATA],
        ]
    );
}

#[test]
fn opening_and_answering_a_request_move_the_deadline() {
    let mut stream = Scripted::post(b"query");
    let mut resets = 0;
    serve_doh_with_deadline_reset(
        &mut stream,
        "/dns-query",
        |query, _| answer(query.to_vec()),
        |_| resets += 1,
        &std::sync::atomic::AtomicBool::new(false),
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        resets, 3,
        "연결을 열 때, 스트림을 열 때, 답할 때마다 데드라인을 옮겨야 합니다"
    );
}

/// Sends `len` body bytes without ending the stream.
fn send_body(client: &mut TcpStream, sid: u32, len: usize) {
    let chunk = vec![0u8; DEFAULT_MAX_FRAME];
    let mut left = len;
    while left > 0 {
        let n = left.min(chunk.len());
        send_frame(client, frame_type::DATA, 0, sid, &chunk[..n]).unwrap();
        left -= n;
    }
}

#[test]
/// DATA after the request's END_STREAM resets the stream. Its answer, still waiting for window,
/// must go with it: sending DATA on a stream this side reset breaks RFC 9113, and the waiting
/// answer would keep its place in the stream and response budgets.
fn stream_reset_for_late_data_drops_its_pending_answer() {
    let (addr, server) = spawn_server(|query, _| answer(query.to_vec()));
    let mut client = h2_connect_with(addr, &initial_window(0));
    open_stream(&mut client, 1, &doh_post_header_block());
    send_frame(&mut client, frame_type::DATA, flags::END_STREAM, 1, QUERY).unwrap();
    send_frame(&mut client, frame_type::DATA, 0, 1, b"late").unwrap();
    send_frame(
        &mut client,
        frame_type::WINDOW_UPDATE,
        0,
        1,
        &1024u32.to_be_bytes(),
    )
    .unwrap();

    let frames = barrier(&mut client);
    assert!(
        frames
            .iter()
            .any(|(h, _)| h.frame_type == frame_type::HEADERS && h.stream_id == 1),
        "대조군이 무효입니다. 요청에 응답 헤더를 보내지 않았습니다"
    );
    assert_eq!(
        resets(&frames),
        vec![(1, error_code::STREAM_CLOSED)],
        "END_STREAM 뒤에 DATA 를 받은 스트림을 STREAM_CLOSED 로 끊지 않았습니다"
    );
    assert!(
        !frames
            .iter()
            .any(|(h, _)| h.frame_type == frame_type::DATA && h.stream_id == 1),
        "끊은 스트림에 기다리던 답을 보냈습니다"
    );
    drop(client);
    let _ = server.join().unwrap();
}

#[test]
/// The next stream gets the buffers of the last one closed, and must get them empty.
fn a_reset_streams_partial_body_does_not_reach_the_next_request() {
    let (addr, server) = spawn_server(|query, _| answer(query.to_vec()));
    let mut client = h2_connect(addr);
    open_stream(&mut client, 1, &doh_post_header_block());
    send_frame(&mut client, frame_type::DATA, 0, 1, b"stale").unwrap();
    send_frame(
        &mut client,
        frame_type::RST_STREAM,
        0,
        1,
        &error_code::CANCEL.to_be_bytes(),
    )
    .unwrap();
    assert_eq!(
        h2_exchange_on(&mut client, 3, QUERY),
        QUERY,
        "끊긴 스트림의 본문이 다음 요청에 섞였습니다"
    );
    drop(client);
    let _ = server.join().unwrap();
}

#[test]
/// RFC 9113 lets a request end on a trailer block, whole or continued, and the requests after it
/// still need the HPACK table in step.
fn a_request_that_ends_on_trailers_is_answered() {
    let (addr, server) = spawn_server(|query, _| answer(query.to_vec()));
    let mut client = h2_connect(addr);
    let trailers = hpack::encode_response(&[("x-checksum", "done")]);
    open_stream(&mut client, 1, &doh_post_header_block());
    send_frame(&mut client, frame_type::DATA, 0, 1, QUERY).unwrap();
    let whole = flags::END_HEADERS | flags::END_STREAM;
    send_frame(&mut client, frame_type::HEADERS, whole, 1, &trailers).unwrap();
    open_stream(&mut client, 3, &doh_post_header_block());
    send_frame(&mut client, frame_type::DATA, 0, 3, QUERY).unwrap();
    let (first, rest) = trailers.split_at(1);
    send_frame(
        &mut client,
        frame_type::HEADERS,
        flags::END_STREAM,
        3,
        first,
    )
    .unwrap();
    send_frame(
        &mut client,
        frame_type::CONTINUATION,
        flags::END_HEADERS,
        3,
        rest,
    )
    .unwrap();
    let frames = barrier(&mut client);
    assert_eq!(
        answered_on(&frames, 1),
        QUERY,
        "트레일러로 끝난 요청에 답하지 않았습니다"
    );
    assert_eq!(
        answered_on(&frames, 3),
        QUERY,
        "이어진 트레일러로 끝난 요청에 답하지 않았습니다"
    );
    assert_eq!(h2_exchange_on(&mut client, 5, QUERY), QUERY);
    drop(client);
    let _ = server.join().unwrap();
}

#[test]
/// Trailers may not carry pseudo-headers or connection-specific fields (RFC 9113). Such a request
/// is malformed and gets the 400 a malformed head gets, and its decoded block keeps the HPACK table
/// in step for the requests after it.
fn a_request_with_malformed_trailers_is_answered_400() {
    let (addr, server) = spawn_server(|query, _| answer(query.to_vec()));
    let mut client = h2_connect(addr);
    let whole = flags::END_HEADERS | flags::END_STREAM;
    open_stream(&mut client, 1, &doh_post_header_block());
    send_frame(&mut client, frame_type::DATA, 0, 1, QUERY).unwrap();
    let trailers = hpack::encode_response(&[(":path", "/dns-query")]);
    send_frame(&mut client, frame_type::HEADERS, whole, 1, &trailers).unwrap();
    open_stream(&mut client, 3, &doh_post_header_block());
    send_frame(&mut client, frame_type::DATA, 0, 3, QUERY).unwrap();
    let trailers = hpack::encode_response(&[("connection", "close")]);
    let (first, rest) = trailers.split_at(1);
    send_frame(
        &mut client,
        frame_type::HEADERS,
        flags::END_STREAM,
        3,
        first,
    )
    .unwrap();
    let end = flags::END_HEADERS;
    send_frame(&mut client, frame_type::CONTINUATION, end, 3, rest).unwrap();
    let frames = barrier(&mut client);
    for sid in [1, 3] {
        assert!(
            response_headers(&frames, sid)
                .iter()
                .any(|(name, value)| name == b":status" && value == b"400"),
            "잘못된 트레일러로 끝난 {sid}번 요청에 400 으로 답하지 않았습니다"
        );
        assert!(
            answered_on(&frames, sid).is_empty(),
            "{sid}번 질의에 답했습니다"
        );
    }
    assert_eq!(h2_exchange_on(&mut client, 5, QUERY), QUERY);
    drop(client);
    let _ = server.join().unwrap();
}

#[test]
/// A refused stream may already have DATA and trailers on the way. RFC 9113 has frames the client
/// sent before it read the RST_STREAM ignored; resetting the stream again for each only adds
/// frames.
fn frames_sent_before_a_reset_arrived_are_ignored() {
    let (addr, server) = spawn_server(|query, _| answer(query.to_vec()));
    let mut client = h2_connect(addr);
    let block = doh_post_header_block();
    let refused = 2 * MAX_H2_STREAMS as u32 + 1;
    for sid in (1..=refused).step_by(2) {
        open_stream(&mut client, sid, &block);
    }
    send_frame(&mut client, frame_type::DATA, 0, refused, QUERY).unwrap();
    let trailers = hpack::encode_response(&[("x-checksum", "done")]);
    let whole = flags::END_HEADERS | flags::END_STREAM;
    send_frame(&mut client, frame_type::HEADERS, whole, refused, &trailers).unwrap();
    let frames = barrier(&mut client);
    assert_eq!(
        resets(&frames),
        vec![(refused, error_code::REFUSED_STREAM)],
        "거절한 스트림에 늦게 온 프레임마다 스트림을 다시 끊었습니다"
    );
    drop(client);
    let _ = server.join().unwrap();
}

/// A handler that answers each query with itself.
type Echo = fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>;

/// A connection run frame by frame, without the frame loop's reads and flushes.
fn driven() -> Connection<'static, Echo> {
    let echo: Echo = |query, _| answer(query.to_vec());
    Connection::new("/dns-query", echo, None, None, None)
}

/// Hands `conn` one frame and returns the frames it wrote: type, stream, payload.
fn drive(
    conn: &mut Connection<'_, Echo>,
    kind: u8,
    flags: u8,
    sid: u32,
    payload: &[u8],
) -> Vec<(u8, u32, Vec<u8>)> {
    let mut out = Vec::new();
    let h = FrameHeader {
        length: payload.len() as u32,
        frame_type: kind,
        flags,
        stream_id: sid,
    };
    assert!(conn.frame(&mut out, h, payload).unwrap().is_continue());
    let mut frames = Vec::new();
    let mut rest = out.as_slice();
    while let Some(h) = FrameHeader::parse(rest) {
        let end = frame::FRAME_HEADER_LEN + h.length as usize;
        let payload = rest[frame::FRAME_HEADER_LEN..end].to_vec();
        frames.push((h.frame_type, h.stream_id, payload));
        rest = &rest[end..];
    }
    frames
}

/// The WINDOW_UPDATE frames among `frames`: stream and increment.
fn window_updates(frames: &[(u8, u32, Vec<u8>)]) -> Vec<(u32, u32)> {
    frames
        .iter()
        .filter(|(kind, ..)| *kind == frame_type::WINDOW_UPDATE)
        .map(|(_, sid, payload)| (*sid, u32::from_be_bytes(payload[..4].try_into().unwrap())))
        .collect()
}

#[test]
/// The client cannot have sent frames on more streams reset before it read their RST_STREAM than
/// it may have open at once, so that many are remembered, and no more memory is kept.
fn reset_streams_are_remembered_up_to_the_stream_limit() {
    let mut conn = driven();
    let ended = flags::END_HEADERS | flags::END_STREAM;
    let block = doh_post_header_block();
    let closed = error_code::STREAM_CLOSED.to_be_bytes().to_vec();
    // Two more than are remembered, so the first two are forgotten.
    let streams: Vec<u32> = (0..MAX_H2_STREAMS as u32 + 2).map(|i| 2 * i + 1).collect();
    for &sid in &streams {
        // An empty POST is answered 400, and DATA after its END_STREAM resets the stream.
        drive(&mut conn, frame_type::HEADERS, ended, sid, &block);
        let frames = drive(&mut conn, frame_type::DATA, 0, sid, b"late");
        assert_eq!(frames, [(frame_type::RST_STREAM, sid, closed.clone())]);
    }
    let capacity = conn.resets.ids.capacity();
    assert_eq!(
        capacity, MAX_H2_STREAMS,
        "끊은 스트림 {capacity}개 자리를 둡니다"
    );
    for &sid in &streams[2..] {
        assert!(
            drive(&mut conn, frame_type::DATA, 0, sid, b"late").is_empty(),
            "기억하는 {sid}번 스트림에 늦게 온 DATA 에 스트림을 다시 끊었습니다"
        );
    }
    for &sid in &streams[..2] {
        assert_eq!(
            drive(&mut conn, frame_type::DATA, 0, sid, b"late").len(),
            1,
            "가장 오래전에 끊은 {sid}번 스트림을 잊지 않았습니다"
        );
    }
}

#[test]
/// A trailer block on a stream that has ended is a closed stream's frame, as DATA is.
fn trailers_on_an_ended_stream_reset_it() {
    let mut conn = driven();
    let ended = flags::END_HEADERS | flags::END_STREAM;
    drive(
        &mut conn,
        frame_type::HEADERS,
        ended,
        1,
        &doh_post_header_block(),
    );
    let trailers = hpack::encode_response(&[("x-checksum", "done")]);
    let code = error_code::STREAM_CLOSED.to_be_bytes().to_vec();
    assert_eq!(
        drive(&mut conn, frame_type::HEADERS, ended, 1, &trailers),
        [(frame_type::RST_STREAM, 1, code)]
    );
}

#[test]
/// A stream still sending gets its credit back with each DATA frame, and one that has ended needs
/// none. The connection's comes back in one WINDOW_UPDATE once half its window is spent.
fn receive_credit_comes_back_when_the_client_needs_it() {
    let mut conn = driven();
    let block = doh_post_header_block();
    drive(
        &mut conn,
        frame_type::HEADERS,
        flags::END_HEADERS,
        1,
        &block,
    );
    let frame = vec![0; DEFAULT_MAX_FRAME];
    let full = DEFAULT_MAX_FRAME as u32;
    let sent = drive(&mut conn, frame_type::DATA, 0, 1, &frame);
    assert_eq!(window_updates(&sent), [(1, full)]);
    let sent = drive(&mut conn, frame_type::DATA, 0, 1, &frame);
    assert_eq!(window_updates(&sent), [(0, 2 * full), (1, full)]);
    let sent = drive(&mut conn, frame_type::DATA, flags::END_STREAM, 1, QUERY);
    assert!(
        window_updates(&sent).is_empty(),
        "{:?}",
        window_updates(&sent)
    );
}

#[test]
/// The connection keeps the header and body bytes its streams buffer as sums instead of adding them
/// up on every frame, so the sums must follow each way a stream leaves.
fn buffered_sums_follow_the_streams() {
    let mut conn = driven();
    let block = doh_post_header_block();
    let check = |conn: &Connection<'_, Echo>| {
        let streams = conn.streams.values();
        let headers: usize = streams.clone().map(|st| st.headers.list_size()).sum();
        let bodies: usize = streams.map(|st| st.body.len()).sum();
        let sums = (conn.buffered_headers, conn.buffered_requests);
        assert_eq!(sums, (headers, bodies), "합계가 스트림과 어긋났습니다");
    };
    for sid in [1, 3, 5, 7] {
        drive(
            &mut conn,
            frame_type::HEADERS,
            flags::END_HEADERS,
            sid,
            &block,
        );
        drive(&mut conn, frame_type::DATA, 0, sid, b"part");
        check(&conn);
    }
    let cancel = error_code::CANCEL.to_be_bytes();
    drive(&mut conn, frame_type::RST_STREAM, 0, 1, &cancel);
    check(&conn);
    drive(&mut conn, frame_type::DATA, flags::END_STREAM, 3, QUERY);
    check(&conn);
    let malformed = hpack::encode_response(&[("connection", "close")]);
    let whole = flags::END_HEADERS | flags::END_STREAM;
    drive(&mut conn, frame_type::HEADERS, whole, 5, &malformed);
    check(&conn);
    // Past the body limit on the fourth frame.
    for _ in 0..4 {
        drive(&mut conn, frame_type::DATA, 0, 7, &[0; DEFAULT_MAX_FRAME]);
        check(&conn);
    }
    assert!(
        conn.streams.is_empty(),
        "대조군이 무효입니다. 스트림이 남았습니다"
    );
}

#[test]
fn data_on_a_stream_never_opened_ends_the_connection() {
    for sid in [1, 2] {
        let (addr, server) = spawn_server(|query, _| answer(query.to_vec()));
        let mut client = h2_connect(addr);
        send_frame(&mut client, frame_type::DATA, flags::END_STREAM, sid, QUERY).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        while read_frame(&mut client).is_ok() {}
        drop(client);
        assert!(
            server.join().unwrap().is_err(),
            "열리지 않은 스트림 {sid} 의 DATA 를 연결 오류로 다루지 않았습니다"
        );
    }
}

#[test]
fn stream_cap_refuses_until_a_stream_closes() {
    let (addr, server) = spawn_server(|query, _| answer(query.to_vec()));
    let mut client = h2_connect(addr);
    let block = doh_post_header_block();
    let over = MAX_H2_STREAMS as u32 * 2 + 1;
    for sid in (1..=over).step_by(2) {
        open_stream(&mut client, sid, &block);
    }
    assert_eq!(
        resets(&barrier(&mut client)),
        vec![(over, error_code::REFUSED_STREAM)],
        "동시 스트림 상한을 넘은 스트림 하나만 거절해야 합니다"
    );

    send_frame(
        &mut client,
        frame_type::RST_STREAM,
        0,
        1,
        &error_code::CANCEL.to_be_bytes(),
    )
    .unwrap();
    assert_eq!(
        h2_exchange_on(&mut client, over + 2, QUERY),
        QUERY,
        "클라이언트가 끊은 스트림의 자리가 돌아오지 않았습니다"
    );
    drop(client);
    let _ = server.join().unwrap();
}

#[test]
/// An answer waiting for window keeps its stream slot until it is sent.
fn answers_waiting_for_window_hold_their_stream_slots() {
    let (addr, server) = spawn_server(|query, _| answer(query.to_vec()));
    let mut client = h2_connect_with(addr, &initial_window(0));
    let block = doh_post_header_block();
    let over = MAX_H2_STREAMS as u32 * 2 + 1;
    for sid in (1..over).step_by(2) {
        open_stream(&mut client, sid, &block);
        send_frame(&mut client, frame_type::DATA, flags::END_STREAM, sid, QUERY).unwrap();
    }
    open_stream(&mut client, over, &block);
    let frames = barrier(&mut client);
    assert!(
        !frames.iter().any(|(h, _)| h.frame_type == frame_type::DATA),
        "대조군이 무효입니다. 창이 0인데 답을 보냈습니다"
    );
    assert_eq!(
        resets(&frames),
        vec![(over, error_code::REFUSED_STREAM)],
        "창을 기다리는 답이 스트림 자리를 차지하지 않았습니다"
    );

    let opened = initial_window(INITIAL_WINDOW as u32);
    send_frame(&mut client, frame_type::SETTINGS, 0, 0, &opened).unwrap();
    assert_eq!(
        h2_exchange_on(&mut client, over + 2, QUERY),
        QUERY,
        "보낸 답의 스트림 자리가 돌아오지 않았습니다"
    );
    drop(client);
    let _ = server.join().unwrap();
}

#[test]
/// Answers waiting for window are bounded in bytes as well, and sending them returns the bytes. The
/// query over the bound was answered, so its stream is cancelled, not refused.
fn answers_waiting_for_window_are_bounded_in_bytes() {
    let (addr, server) = spawn_server(|_, _| answer(vec![0x5a; MAX_H2_RESPONSE]));
    let mut client = h2_connect_with(addr, &initial_window(0));
    let block = doh_post_header_block();
    let fit = (MAX_H2_BUFFERED_RESPONSES / MAX_H2_RESPONSE) as u32;
    let over = fit * 2 + 1;
    for sid in (1..=over).step_by(2) {
        open_stream(&mut client, sid, &block);
        send_frame(&mut client, frame_type::DATA, flags::END_STREAM, sid, QUERY).unwrap();
    }
    assert_eq!(
        resets(&barrier(&mut client)),
        vec![(over, error_code::CANCEL)],
        "창을 기다리는 답의 바이트 상한을 넘은 스트림을 끊지 않았습니다"
    );

    let opened = initial_window(INITIAL_WINDOW as u32);
    send_frame(&mut client, frame_type::SETTINGS, 0, 0, &opened).unwrap();
    let all_answers = MAX_H2_RESPONSE as u32 * (fit + 1);
    send_frame(
        &mut client,
        frame_type::WINDOW_UPDATE,
        0,
        0,
        &all_answers.to_be_bytes(),
    )
    .unwrap();
    assert_eq!(
        h2_exchange_on(&mut client, over + 2, QUERY).len(),
        MAX_H2_RESPONSE,
        "보낸 답의 바이트가 돌아오지 않았습니다"
    );
    drop(client);
    let _ = server.join().unwrap();
}

#[test]
/// A request body is cut past MAX_H2_BODY, and the bodies of all open streams past
/// MAX_H2_BUFFERED_REQUESTS. A stream cut early would draw a second reset from its next DATA
/// frame, so the exact reset lists also pin the boundaries.
fn request_bodies_are_bounded_per_stream_and_per_connection() {
    let (addr, server) = spawn_server(|query, _| answer(query.to_vec()));
    let mut client = h2_connect(addr);
    let block = doh_post_header_block();
    open_stream(&mut client, 1, &block);
    send_body(&mut client, 1, MAX_H2_BODY + 1);
    assert_eq!(
        resets(&barrier(&mut client)),
        vec![(1, error_code::CANCEL)],
        "본문 상한을 넘은 스트림을 끊지 않았습니다"
    );

    let fit = (MAX_H2_BUFFERED_REQUESTS / MAX_H2_BODY) as u32;
    let first = 3;
    let over = first + fit * 2;
    for sid in (first..over).step_by(2) {
        open_stream(&mut client, sid, &block);
        send_body(&mut client, sid, MAX_H2_BODY);
    }
    open_stream(&mut client, over, &block);
    send_body(&mut client, over, 1);
    assert_eq!(
        resets(&barrier(&mut client)),
        vec![(over, error_code::CANCEL)],
        "연결 전체의 본문 상한을 넘은 스트림을 끊지 않았습니다"
    );

    send_frame(
        &mut client,
        frame_type::RST_STREAM,
        0,
        first,
        &error_code::CANCEL.to_be_bytes(),
    )
    .unwrap();
    open_stream(&mut client, over + 2, &block);
    send_body(&mut client, over + 2, MAX_H2_BODY);
    assert_eq!(
        resets(&barrier(&mut client)),
        vec![],
        "클라이언트가 끊은 스트림의 본문 몫이 돌아오지 않았습니다"
    );
    drop(client);
    let _ = server.join().unwrap();
}

/// A request header block that decodes to nearly MAX_H2_HEADER_BLOCK but stays small on the
/// wire, by repeating one dynamic table entry. `insert` adds the entry first.
fn bulky_header_block(insert: bool) -> Vec<u8> {
    const NAME: &[u8] = b"x-pad";
    const VALUE_LEN: usize = 4000;
    let mut block = doh_post_header_block();
    let mut copies = 8;
    if insert {
        block.push(0x40);
        hpack::encode_int(&mut block, NAME.len() as u64, 7, 0);
        block.extend_from_slice(NAME);
        hpack::encode_int(&mut block, VALUE_LEN as u64, 7, 0);
        block.resize(block.len() + VALUE_LEN, b'a');
        copies -= 1;
    }
    // Index 62 is the newest dynamic table entry.
    block.extend(std::iter::repeat_n(0xbe, copies));
    block
}

#[test]
fn buffered_header_lists_are_connection_bounded() {
    let (addr, server) = spawn_server(|query, _| answer(query.to_vec()));
    let mut client = h2_connect(addr);
    let per_stream = Decoder::new(4096)
        .decoded(&bulky_header_block(true))
        .unwrap()
        .list_size();
    assert!(
        per_stream <= MAX_H2_HEADER_BLOCK,
        "대조군이 무효입니다. 스트림 하나의 헤더가 이미 상한을 넘습니다"
    );
    let fit = (MAX_H2_BUFFERED_HEADERS / per_stream) as u32;
    let over = fit * 2 + 1;
    open_stream(&mut client, 1, &bulky_header_block(true));
    for sid in (3..=over).step_by(2) {
        open_stream(&mut client, sid, &bulky_header_block(false));
    }
    assert_eq!(
        resets(&barrier(&mut client)),
        vec![(over, error_code::CANCEL)],
        "연결 전체의 헤더 상한을 넘은 스트림을 끊지 않았습니다"
    );

    send_frame(
        &mut client,
        frame_type::RST_STREAM,
        0,
        1,
        &error_code::CANCEL.to_be_bytes(),
    )
    .unwrap();
    open_stream(&mut client, over + 2, &bulky_header_block(false));
    assert_eq!(
        resets(&barrier(&mut client)),
        vec![],
        "클라이언트가 끊은 스트림의 헤더 몫이 돌아오지 않았습니다"
    );
    drop(client);
    let _ = server.join().unwrap();
}

/// A connection whose handler never answers, for driving its response queue directly.
fn idle_connection(
) -> Connection<'static, impl Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>> {
    Connection::new(
        "/dns-query",
        |_: &[u8], _: Option<&str>| Ok(None),
        None,
        None,
        None,
    )
}

#[test]
/// A request error keeps its 4xx on HTTP/2 as on HTTP/1.1; a 5xx would make the client resend.
fn doh_body_rejections_are_client_errors_not_server_errors() {
    let mut output = Vec::new();
    idle_connection()
        .queue_response(
            &mut output,
            1,
            AppResponse::Status(STATUS_BAD_REQUEST),
            false,
            true,
        )
        .unwrap();
    let mut wire = std::io::Cursor::new(output);
    let (frame_header, payload) = read_frame(&mut wire).unwrap();
    let block = strip_headers(&payload, frame_header.flags).unwrap();
    let decoded = Decoder::new(4096).decoded(block).unwrap();
    assert_eq!(
        decoded.get(b":status"),
        Some(b"400".as_slice()),
        "HTTP/2 경로가 다른 상태를 냈습니다"
    );
}

#[test]
/// A response without a body is whole once its HEADERS go out. If its request is still arriving,
/// RST_STREAM NO_ERROR then stops it (RFC 9113); a request that ended is left alone.
fn a_bodiless_response_stops_a_request_still_arriving() {
    for request_open in [true, false] {
        for response in [
            AppResponse::Status(STATUS_BAD_REQUEST),
            relayed(b"HTTP/1.1 413 Payload Too Large\r\n\r\n"),
        ] {
            let mut output = Vec::new();
            idle_connection()
                .queue_response(&mut output, 1, response, request_open, true)
                .unwrap();
            let mut wire = std::io::Cursor::new(output);
            let mut frames = Vec::new();
            while let Ok((header, payload)) = read_frame(&mut wire) {
                frames.push((header, payload));
            }
            assert_eq!(frames[0].0.frame_type, frame_type::HEADERS);
            assert!(frames[0].0.has_flag(flags::END_STREAM));
            let stopped = frames[1..]
                .iter()
                .map(|(header, payload)| (header.frame_type, header.stream_id, payload.as_slice()))
                .collect::<Vec<_>>();
            let expected: &[_] = if request_open {
                &[(
                    frame_type::RST_STREAM,
                    1,
                    &error_code::NO_ERROR.to_be_bytes()[..],
                )]
            } else {
                &[]
            };
            assert_eq!(stopped, expected, "요청이 아직 오는 중인지: {request_open}");
        }
    }
}

#[test]
/// A 5xx instead would make the client resend the query; no HEADERS may go out.
fn withheld_answers_end_the_connection_without_a_response() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh(&mut stream, "/dns-query", |_, _| Ok(None))
    });
    let mut client = deadline_connect(addr);
    client.write_all(frame::PREFACE).unwrap();
    send_frame(&mut client, frame_type::SETTINGS, 0, 0, &[]).unwrap();
    let path = format!(
        "/dns-query?dns={}",
        base64url_encode(&[0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00])
    );
    let block = hpack::encode_response(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", &path),
        ("accept", "application/dns-message"),
    ]);
    send_frame(
        &mut client,
        frame_type::HEADERS,
        flags::END_HEADERS | flags::END_STREAM,
        1,
        &block,
    )
    .unwrap();
    let mut frames = Vec::new();
    while let Ok((frame_header, _)) = read_frame(&mut client) {
        frames.push(frame_header.frame_type);
    }
    assert!(
        matches!(server.join().unwrap(), Ok(())),
        "답하지 않기로 한 것을 HTTP/2 연결 오류로 끝냈습니다"
    );
    assert!(
        frames.iter().all(|kind| *kind == frame_type::SETTINGS),
        "답하지 않기로 한 요청에 HTTP/2 프레임을 보냈습니다: {frames:?}"
    );
}

#[test]
/// RFC 8484 requires explicit freshness no longer than the minimum TTL of the answer section.
fn doh_responses_declare_their_freshness() {
    let mut conn = idle_connection();
    for (max_age, cache_control) in [
        (42, "private, max-age=42"),
        (u32::MAX, "private, max-age=4294967295"),
    ] {
        let mut output = Vec::new();
        conn.queue_response(
            &mut output,
            1,
            AppResponse::Dns(DohAnswer {
                body: vec![1, 2, 3],
                max_age,
            }),
            false,
            true,
        )
        .unwrap();
        let mut wire = std::io::Cursor::new(output);
        let (frame_header, payload) = read_frame(&mut wire).unwrap();
        assert_eq!(frame_header.frame_type, frame_type::HEADERS);
        let block = strip_headers(&payload, frame_header.flags).unwrap();
        let expected: [(&[u8], &[u8]); 4] = [
            (b":status", b"200"),
            (b"content-type", b"application/dns-message"),
            (b"cache-control", cache_control.as_bytes()),
            (b"content-length", b"3"),
        ];
        assert_eq!(
            Decoder::new(4096).decoded(block).unwrap(),
            expected.into_iter().collect(),
            "HTTP/2 응답이 공유 캐시를 막고 신선도와 길이를 알려야 합니다"
        );
    }
}

#[test]
/// Uncounted pending responses would make the limit meaningless.
fn pending_responses_consume_concurrent_stream_budget() {
    let streams = HashMap::new();
    let pending = (0..MAX_H2_STREAMS)
        .map(|index| {
            (
                (index as u32) * 2 + 1,
                PendingBody {
                    body: vec![0],
                    offset: 0,
                    request_open: false,
                },
            )
        })
        .collect();
    assert_eq!(concurrent_streams(&streams, &pending), MAX_H2_STREAMS);
}

#[test]
/// REFUSED_STREAM tells the client nothing was done, so a request the handler acted on gets
/// another code: the client would send it again.
fn pending_response_bytes_are_connection_bounded() {
    for (handled, code) in [
        (true, error_code::CANCEL),
        (false, error_code::REFUSED_STREAM),
    ] {
        let mut conn = idle_connection();
        conn.pending.insert(
            1,
            PendingBody {
                body: vec![0; MAX_H2_BUFFERED_RESPONSES],
                offset: 0,
                request_open: false,
            },
        );
        conn.send_stream_windows.insert(3, INITIAL_WINDOW);
        let mut output = Vec::new();
        let answer = AppResponse::Dns(DohAnswer {
            body: vec![1],
            max_age: 0,
        });
        conn.queue_response(&mut output, 3, answer, false, handled)
            .unwrap();
        assert!(!conn.pending.contains_key(&3));
        assert!(!conn.send_stream_windows.contains_key(&3));

        let mut wire = std::io::Cursor::new(output);
        let (header, payload) = read_frame(&mut wire).unwrap();
        assert_eq!(header.frame_type, frame_type::RST_STREAM);
        assert_eq!(header.stream_id, 3);
        assert_eq!(payload, code.to_be_bytes(), "handled={handled}");
    }
}

#[test]
/// A page larger than the response buffer is sent when nothing else is queued.
fn a_large_page_is_sent_when_it_waits_alone() {
    let body = vec![b'x'; MAX_H2_BUFFERED_RESPONSES * 2];
    let mut response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    response.extend_from_slice(&body);
    let (addr, server) = spawn_shared(fixed_web(response));
    let mut client = h2_connect(addr);
    send_frame(
        &mut client,
        frame_type::HEADERS,
        flags::END_HEADERS | flags::END_STREAM,
        1,
        &get_block("/react-dom.js", &[]),
    )
    .unwrap();
    let frames = barrier(&mut client);
    assert!(resets(&frames).is_empty(), "{:?}", resets(&frames));
    assert!(response_headers(&frames, 1)
        .iter()
        .any(|(name, value)| name == b":status" && value == b"200"));
    assert_eq!(answered_on(&frames, 1).len(), INITIAL_WINDOW as usize);
    drop(client);
    let _ = server.join();
}
