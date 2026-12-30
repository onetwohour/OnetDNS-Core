use super::*;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use onetdns_core::test_sockets::{deadline_accept, deadline_connect};
use onetdns_core::SecretString;

use crate::api::testing::{handle_conn, handle_conn_until, test_state};
use crate::metrics::{channel, PersistOpts, RecorderOpts};

#[test]
/// A dashboard stays open for hours, so each send gets the write limit from when it starts.
fn every_send_has_until_the_write_limit_to_go_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let mut stream = SharedTcp::new(server);
    let mut out = BufWriter::new(&mut stream);
    let limit = Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS);
    ws_write_text(&mut out, "first").unwrap();
    send(&mut out).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let before = Instant::now();
    ws_write_text(&mut out, "second").unwrap();
    send(&mut out).unwrap();
    let deadline = out
        .get_ref()
        .write_deadline()
        .expect("보낸 뒤에 쓰기 기한이 없음");
    assert!(
        deadline >= before + limit && deadline <= Instant::now() + limit,
        "보낼 때마다 쓰기 기한을 새로 정하지 않음"
    );
}

#[test]
/// Control tokens are API-only: they must not become browser credentials, yet API clients
/// still need live subscriptions.
fn a_control_token_authenticates_the_websocket_without_becoming_a_cookie() {
    let st = test_state("adm", "ro");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("test listener address");
    listener
        .set_nonblocking(false)
        .expect("blocking test listener");

    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            for _ in 0..2 {
                match handle_conn(deadline_accept(&listener), &st) {
                    Ok(()) => {}

                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::ConnectionAborted
                        ) => {}
                    Err(e) => panic!("handle test request: {e:?}"),
                }
            }
        });

        let mut auth_client = deadline_connect(addr);
        let auth_request = concat!(
            "GET /v1/auth HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Authorization: Bearer adm\r\n",
            "Connection: close\r\n",
            "\r\n"
        );
        std::io::Write::write_all(&mut auth_client, auth_request.as_bytes())
            .expect("write auth request");
        let mut auth_response = String::new();
        std::io::Read::read_to_string(&mut auth_client, &mut auth_response)
            .expect("read auth response");
        assert!(
            auth_response.starts_with("HTTP/1.1 200 OK"),
            "{auth_response}"
        );
        assert!(
            auth_response.contains("\"authenticated\":true"),
            "API 호출자에게 역할은 알려 줍니다: {auth_response}"
        );
        assert!(
            !auth_response.contains("Set-Cookie:"),
            "제어 토큰은 브라우저 세션으로 바뀌면 안 됩니다: {auth_response}"
        );

        let mut ws_client = TcpStream::connect(addr).expect("connect websocket client");
        ws_client
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("set websocket read timeout");
        let ws_request = concat!(
            "GET /v1/dashboard/ws HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n",
            "Sec-WebSocket-Protocol: onetdns.v1\r\n",
            "Authorization: Bearer adm\r\n",
            "\r\n"
        )
        .to_string();
        std::io::Write::write_all(&mut ws_client, ws_request.as_bytes())
            .expect("write websocket request");

        let mut header = Vec::new();
        let mut byte = [0u8; 1];
        while !header.ends_with(b"\r\n\r\n") {
            std::io::Read::read_exact(&mut ws_client, &mut byte)
                .expect("read websocket response header");
            header.push(byte[0]);
            assert!(header.len() < 8192, "oversized websocket response header");
        }
        let header = String::from_utf8(header).expect("websocket header UTF-8");
        assert!(
            header.starts_with("HTTP/1.1 101 Switching Protocols"),
            "{header}"
        );
        assert!(
            header.contains("Sec-WebSocket-Protocol: onetdns.v1"),
            "{header}"
        );

        std::io::Write::write_all(
            &mut ws_client,
            &[0x88, 0x82, 0x01, 0x02, 0x03, 0x04, 0x02, 0xEA],
        )
        .expect("write websocket close frame");
        drop(ws_client);

        server.join().expect("join test server");
    });
}

/// Sends the upgrade request with the admin token and `protocols`, and reads the 101 response.
fn open_dashboard(addr: SocketAddr, protocols: &str) -> TcpStream {
    let mut ws = TcpStream::connect(addr).expect("connect websocket client");
    ws.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set websocket read timeout");
    ws.write_all(
        format!(
            "GET /v1/dashboard/ws HTTP/1.1\r\n\
             Host: localhost\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: {protocols}\r\n\
             Authorization: Bearer adm\r\n\
             \r\n"
        )
        .as_bytes(),
    )
    .expect("write websocket request");
    let mut header = Vec::new();
    let mut byte = [0u8; 1];
    while !header.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut byte)
            .expect("read websocket response header");
        header.push(byte[0]);
    }
    assert!(header.starts_with(b"HTTP/1.1 101 "));
    ws
}

/// The opcode and payload of the next frame the server sends.
fn next_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .expect("프레임 헤더를 읽지 못했다");
    let len = match head[1] & 0x7f {
        126 => {
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).expect("프레임 길이");
            u16::from_be_bytes(len) as usize
        }
        127 => {
            let mut len = [0u8; 8];
            stream.read_exact(&mut len).expect("프레임 길이");
            u64::from_be_bytes(len) as usize
        }
        len => len as usize,
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).expect("프레임 본문");
    (head[0] & 0x0f, payload)
}

#[test]
/// A write per frame costs a system call, and over TLS a record, for every query event.
fn frames_wait_for_the_send_and_leave_together() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let mut stream = SharedTcp::new(server);
    let mut out = BufWriter::with_capacity(onetdns_tls::MAX_FRAGMENT, &mut stream);
    ws_write_text(&mut out, "first").unwrap();
    ws_write_text(&mut out, "second").unwrap();

    client
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(
        client.read(&mut [0u8; 1]).is_err(),
        "보내기 전에 프레임이 나감"
    );
    send(&mut out).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(next_text_frame(&mut client), "first");
    assert_eq!(next_text_frame(&mut client), "second");
}

/// Sends a text frame as a browser does, masked.
fn send_text_frame(stream: &mut TcpStream, text: &str) {
    let mask = [1, 2, 3, 4];
    let mut frame = vec![0x81, 0x80 | u8::try_from(text.len()).unwrap()];
    frame.extend_from_slice(&mask);
    let masked = text.bytes().zip(mask.iter().cycle());
    frame.extend(masked.map(|(byte, key)| byte ^ key));
    stream.write_all(&frame).expect("write websocket frame");
}

#[test]
/// A wait of one bin from the last send drifts, and then skips one.
fn every_bin_of_the_graph_goes_out_once_it_is_whole() {
    let mut schedule = Schedule::after_replay(Instant::now());
    let mut due = |graph: Option<u64>, seconds: std::ops::Range<u64>| -> Vec<u64> {
        schedule.show_graph(graph.and_then(GraphRange::of));
        seconds
            .flat_map(|second| [second; 10])
            .filter(|second| schedule.history_due(*second).is_some())
            .collect()
    };
    assert_eq!(due(None, 1_003..1_020), []);
    assert_eq!(due(Some(60), 1_003..1_007), [1_003, 1_004, 1_005, 1_006]);
    for range in [300, 604_800] {
        assert_eq!(due(Some(range), 1_003..1_013), [1_003, 1_005, 1_010]);
    }
}

#[test]
fn a_history_request_names_the_graph_or_none() {
    let asked = |text: &str| requested_graph(text.as_bytes());
    assert_eq!(
        asked(r#"{"type":"history","range":3600}"#),
        Some(GraphRange::of(3_600))
    );
    assert_eq!(asked(r#"{"type":"history"}"#), Some(None));
    assert_eq!(asked(r#"{"type":"history","range":61}"#), Some(None));
    assert_eq!(asked(r#"{"type":"other","range":60}"#), None);
    assert_eq!(asked("history"), None);
}

/// The payload of the next text frame the server sends.
fn next_text_frame(stream: &mut TcpStream) -> String {
    loop {
        let (opcode, payload) = next_frame(stream);
        if opcode == 0x1 {
            return String::from_utf8(payload).expect("텍스트 프레임이 UTF-8이 아니다");
        }
    }
}

#[test]
/// The dashboard first gets what it missed as replay, then queries as they come. Reconnecting
/// with the last query it read, it gets only those after.
fn the_dashboard_websocket_replays_then_follows_the_query_log() {
    let mut st = test_state("adm", "ro");
    let (recorder, stats) = channel(8, 100, 0, RecorderOpts::default(), PersistOpts::default());
    st.stats = stats;
    let record = |name: &str| {
        recorder.record(
            onetdns_core::Transport::Do53Udp,
            crate::metrics::Action::Resolved,
            "192.0.2.9".parse().unwrap(),
            Some(&onetdns_proto::Name::from_str(name).unwrap()),
            Some(onetdns_proto::RecordType::A),
            true,
            true,
        );
    };
    record("before.example");
    let deadline = Instant::now() + Duration::from_secs(5);
    while st.stats.recent(1).is_empty() {
        assert!(Instant::now() < deadline, "기록이 최근 로그에 닿지 않았다");
        std::thread::sleep(Duration::from_millis(5));
    }
    let before = st.stats.recent(1).remove(0);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("test listener address");
    let close = |mut ws: TcpStream| {
        ws.write_all(&[0x88, 0x82, 0x01, 0x02, 0x03, 0x04, 0x02, 0xEA])
            .expect("write websocket close frame");
    };

    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let _ = handle_conn(deadline_accept(&listener), &st);
        });
        let mut ws = open_dashboard(addr, "onetdns.v1");
        let hello = next_text_frame(&mut ws);
        assert!(
            hello.contains("\"type\":\"hello\",\"replay_gap\":false"),
            "{hello}"
        );
        let replay = next_text_frame(&mut ws);
        assert!(
            replay.starts_with("{\"type\":\"query\",\"replay\":true,")
                && replay.contains("before.example"),
            "{replay}"
        );
        record("after.example");
        let live = loop {
            let text = next_text_frame(&mut ws);
            if text.starts_with("{\"type\":\"query\"") {
                break text;
            }
        };
        assert!(
            live.starts_with("{\"type\":\"query\",\"event\":") && live.contains("after.example"),
            "{live}"
        );
        send_text_frame(&mut ws, r#"{"type":"history","range":300}"#);
        let history = loop {
            let text = next_text_frame(&mut ws);
            if text.starts_with("{\"type\":\"history\"") {
                break text;
            }
        };
        assert!(history.contains("\"range_secs\":300"), "{history}");
        close(ws);
        server.join().expect("join test server");

        let server = scope.spawn(|| {
            let _ = handle_conn(deadline_accept(&listener), &st);
        });
        let resume = format!("onetdns.v1, resume.{}.{}", before.id, before.ts_ms);
        let mut ws = open_dashboard(addr, &resume);
        let hello = next_text_frame(&mut ws);
        assert!(hello.contains("\"replay_gap\":false"), "{hello}");
        let replay = next_text_frame(&mut ws);
        assert!(
            replay.contains("after.example"),
            "읽은 기록 다음부터 보내지 않았다: {replay}"
        );
        close(ws);
        server.join().expect("join test server");
    });
}

#[test]
/// The dashboard asks for a new sign-in on 1008 and reconnects on any other code.
fn the_server_says_why_it_closes_the_dashboard() {
    let cases: [(fn(&AppState, &AtomicBool), u16, &str); 2] = [
        (
            |st, _| {
                st.auth
                    .replace_tokens(vec![SecretString::from("other")], Vec::new());
            },
            CLOSE_POLICY_VIOLATION,
            "토큰이 바뀌면 1008 로 닫아야 한다",
        ),
        (
            |_, drain| drain.store(true, Ordering::Relaxed),
            CLOSE_GOING_AWAY,
            "서버가 멈추면 1001 로 닫아야 한다",
        ),
    ];
    for (interrupt, code, expectation) in cases {
        let st = test_state("adm", "ro");
        let drain = Arc::new(AtomicBool::new(false));
        let end = ConnectionEnd {
            drain: Some(Arc::clone(&drain)),
            stop: Vec::new(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let addr = listener.local_addr().expect("test listener address");
        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                let _ = handle_conn_until(deadline_accept(&listener), &st, &end);
            });
            let mut ws = open_dashboard(addr, "onetdns.v1");
            next_text_frame(&mut ws);
            interrupt(&st, &drain);
            let deadline = Instant::now() + Duration::from_secs(5);
            let close = loop {
                assert!(Instant::now() < deadline, "{expectation}");
                let (opcode, payload) = next_frame(&mut ws);
                if opcode == 0x8 {
                    break payload;
                }
            };
            assert_eq!(close, code.to_be_bytes(), "{expectation}");
            drop(ws);
            server.join().expect("join test server");
        });
    }
}

#[test]
fn websocket_accept_matches_rfc_example() {
    assert_eq!(
        websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
/// Of several unanswered pings, only the last gets a pong.
fn unanswered_pings_leave_one_pong_for_the_last() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let mut client =
        TcpStream::connect(listener.local_addr().unwrap()).expect("connect test client");
    let (server, _) = listener.accept().expect("accept test connection");
    let reader = DashboardReader::spawn(&SharedTcp::new(server)).expect("spawn reader");

    let mut frames = Vec::new();
    for ping in 0..80u8 {
        // A one-byte payload, masked with zeros.
        frames.extend_from_slice(&[0x89, 0x81, 0, 0, 0, 0, ping]);
    }
    frames.extend_from_slice(&[0x88, 0x80, 1, 2, 3, 4]);
    std::io::Write::write_all(&mut client, &frames).expect("write frames");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !reader.asked.lock_recover().closed {
        assert!(
            Instant::now() < deadline,
            "리더가 Close 를 알리지 않았습니다"
        );
        std::thread::yield_now();
    }
    let asked = std::mem::take(&mut *reader.asked.lock_recover());
    let (ping, len) = asked.ping.expect("ping 이 남지 않았습니다");
    assert_eq!(&ping[..len], &[79], "가장 최근 ping 이 아닌 것에 답합니다");
    assert!(asked.graph.is_none());

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(reader);
        let _ = done_tx.send(());
    });
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("dropping the reader joins its thread");

    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut rest = Vec::new();
    assert_eq!(
        std::io::Read::read_to_end(&mut client, &mut rest).expect("socket is shut down"),
        0
    );
}

#[test]
/// The browser sends nothing for as long as it only watches. On Windows the shutdown in drop
/// leaves the read waiting, so without a read timeout the handler waits on the join until the
/// connection itself times out.
fn dropping_the_dashboard_reader_ends_a_waiting_read() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let _client = TcpStream::connect(listener.local_addr().unwrap()).expect("connect test client");
    let (server, _) = listener.accept().expect("accept test connection");
    let reader = DashboardReader::spawn(&SharedTcp::new(server)).expect("spawn reader");
    std::thread::sleep(Duration::from_millis(100));

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(reader);
        let _ = done_tx.send(());
    });
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("dropping the reader ends its read");
}

/// Hands out one byte per read, and times out before each.
struct Trickle {
    bytes: std::vec::IntoIter<u8>,
    timed_out: bool,
}

impl Read for Trickle {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.timed_out = !self.timed_out;
        if self.timed_out {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let Some(byte) = self.bytes.next() else {
            return Ok(0);
        };
        out[0] = byte;
        Ok(1)
    }
}

#[test]
/// The read gives up each second, so a frame can straddle a timeout anywhere: in its header,
/// its mask or its payload. The frame after it starts clean.
fn frames_straddling_read_timeouts_are_read_whole() {
    let text = br#"{"type":"history","range":3600}"#;
    let mask = [1, 2, 3, 4];
    let mut wire = vec![0x81, 0x80 | text.len() as u8];
    wire.extend_from_slice(&mask);
    wire.extend(
        text.iter()
            .zip(mask.iter().cycle())
            .map(|(byte, key)| byte ^ key),
    );
    wire.extend_from_slice(&[0x89, 0x82, 5, 6, 7, 8, b'h' ^ 5, b'i' ^ 6]);
    let mut trickle = Trickle {
        bytes: wire.into_iter(),
        timed_out: false,
    };

    let mut frames = BrowserFrames::new();
    let mut read = Vec::new();
    while read.len() < 2 {
        match frames.read(&mut trickle) {
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {}
            frame => {
                let (opcode, payload) = frame.expect("a whole frame");
                read.push((opcode, payload.to_vec()));
            }
        }
    }
    assert_eq!(read, [(0x1, text.to_vec()), (0x9, b"hi".to_vec())]);
}

#[test]
/// Nothing the dashboard sends needs more than the 125 bytes of a control frame, so a frame
/// that declares more is refused before any of it is read.
fn browser_frames_end_at_the_control_frame_limit() {
    let mut wire = vec![0x89, 0x80 | 125, 0, 0, 0, 0];
    wire.extend_from_slice(&[b'p'; 125]);
    wire.extend_from_slice(&[0x81, 0x80 | 126, 0, 126]);
    let mut wire = wire.as_slice();

    let mut frames = BrowserFrames::new();
    let (opcode, payload) = frames.read(&mut wire).expect("a 125-byte ping");
    assert_eq!((opcode, payload), (0x9, &[b'p'; 125][..]));
    let refused = frames
        .read(&mut wire)
        .expect_err("a longer frame is refused");
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn websocket_keys_must_encode_sixteen_bytes() {
    assert!(websocket_key_valid("dGhlIHNhbXBsZSBub25jZQ=="));
    for key in [
        "",
        "x",
        "dGhlIHNhbXBsZSBub25jZQ",
        "dGhlIHNhbXBsZSBub25jZR==",
        "dGhlIHNhbXBsZSBub25jZQ=x",
        "dGhlIHNhbXBsZSBub25j-Q==",
        "dGhlIHNhbXBsZSBub25jZSBh",
    ] {
        assert!(!websocket_key_valid(key), "{key}");
    }
}
