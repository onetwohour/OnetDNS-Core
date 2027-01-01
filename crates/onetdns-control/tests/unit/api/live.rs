use super::*;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

use onetdns_core::test_sockets::deadline_connect;
use onetdns_core::test_time::wait_until;
use onetdns_core::SecretString;
use onetdns_runtime::stream::TestQueries;

use crate::action::Action;
use crate::api::serve::ControlServer;
use crate::api::testing::{
    exchange, masked_frame, serve, state_over, test_state, NoQueries, Sample, Served,
};
use crate::api::websocket::{CLOSE, CLOSE_PROTOCOL_ERROR, PING, PONG, TEXT};
use crate::recording::testing::{ask, log, logged_names};
use crate::recording::{channel, PersistOpts, RecorderOpts};

fn open_dashboard(addr: SocketAddr, protocols: &str) -> TcpStream {
    let mut ws = deadline_connect(addr);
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
    .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut byte).expect("업그레이드 응답");
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "{head}"
    );
    assert!(
        head.contains("Sec-WebSocket-Protocol: onetdns.v1\r\n"),
        "{head}"
    );
    ws
}

fn next_frame(ws: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut head = [0u8; 2];
    ws.read_exact(&mut head).expect("프레임 헤더");
    let len = match head[1] & 0x7f {
        126 => {
            let mut len = [0u8; 2];
            ws.read_exact(&mut len).expect("프레임 길이");
            u16::from_be_bytes(len) as usize
        }
        127 => {
            let mut len = [0u8; 8];
            ws.read_exact(&mut len).expect("프레임 길이");
            u64::from_be_bytes(len) as usize
        }
        len => len as usize,
    };
    let mut payload = vec![0u8; len];
    ws.read_exact(&mut payload).expect("프레임 본문");
    (head[0] & 0x0f, payload)
}

fn next_text(ws: &mut TcpStream) -> String {
    let (opcode, payload) = next_frame(ws);
    assert_eq!(opcode, TEXT, "{payload:?}");
    String::from_utf8(payload).expect("텍스트 프레임이 UTF-8이 아닙니다")
}

#[track_caller]
fn next_that(ws: &mut TcpStream, wanted: impl Fn(u8, &[u8]) -> bool) -> Vec<u8> {
    let by = Instant::now() + Duration::from_secs(10);
    while Instant::now() < by {
        let (opcode, payload) = next_frame(ws);
        if wanted(opcode, &payload) {
            return payload;
        }
    }
    panic!("기다린 프레임이 오지 않았습니다");
}

#[track_caller]
fn next_of(ws: &mut TcpStream, kind: &str) -> String {
    let start = format!("{{\"type\":\"{kind}\"");
    let message = next_that(ws, |_, payload| payload.starts_with(start.as_bytes()));
    String::from_utf8(message).unwrap()
}

#[track_caller]
fn closing_code(ws: &mut TcpStream) -> u16 {
    let code = next_that(ws, |opcode, _| opcode == CLOSE);
    assert_eq!(
        ws.read(&mut [0]).unwrap(),
        0,
        "닫기 프레임 뒤에 연결이 남았습니다"
    );
    u16::from_be_bytes([code[0], code[1]])
}

#[test]
fn a_control_token_opens_the_stream_without_becoming_a_cookie() {
    let st = test_state("adm", "ro");
    let auth = exchange(
        &st,
        "GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\r\n",
    );
    assert!(auth.starts_with("HTTP/1.1 200 OK"), "{auth}");
    assert!(auth.contains("\"authenticated\":true"), "{auth}");
    assert!(!auth.contains("Set-Cookie:"), "{auth}");

    let served = serve(&st);
    let mut ws = open_dashboard(served.listener.addr(), "onetdns.v1");
    ws.write_all(&masked_frame(CLOSE, &1000u16.to_be_bytes()))
        .unwrap();
    assert_eq!(closing_code(&mut ws), CLOSE_NORMAL);
}

#[test]
fn a_handshake_the_dashboard_does_not_make_is_refused() {
    let st = test_state("adm", "ro");
    let ask = |key: &str, protocols: &str, auth: &str| {
        let request = format!(
            "GET /v1/dashboard/ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: {protocols}\r\nAuthorization: Bearer {auth}\r\n\r\n"
        );
        exchange(&st, &request)
    };
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let broken = ask("short", "onetdns.v1", "adm");
    assert!(broken.starts_with("HTTP/1.1 400 "), "{broken}");
    assert!(broken.contains("sec-websocket-version: 13\r\n"), "{broken}");
    let carried = ask(key, "onetdns.v1, bearer64.YWRt", "adm");
    assert!(carried.starts_with("HTTP/1.1 400 "), "{carried}");
    let stranger = ask(key, "onetdns.v1", "other");
    assert!(stranger.starts_with("HTTP/1.1 401 "), "{stranger}");
    assert_eq!(st.requests.used(), 0);
}

#[test]
fn a_dashboard_gets_what_it_missed_then_follows_the_query_log() {
    let mut st = test_state("adm", "ro");
    let (recorder, stats) = channel(8, 100, 0, RecorderOpts::default(), PersistOpts::default());
    st.stats = stats;
    let record = |name: &str| {
        recorder.record(
            onetdns_core::Transport::Do53Udp,
            Action::Resolved,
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
        assert!(
            Instant::now() < deadline,
            "기록이 최근 로그에 닿지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let before = st.stats.recent(1).remove(0);
    let served = serve(&st);
    let addr = served.listener.addr();

    let mut ws = open_dashboard(addr, "onetdns.v1");
    let hello = next_text(&mut ws);
    assert!(
        hello.contains("\"type\":\"hello\",\"replay_gap\":false"),
        "{hello}"
    );
    let replay = next_text(&mut ws);
    assert!(
        replay.starts_with("{\"type\":\"query\",\"replay\":true,\"event\":")
            && replay.contains("before.example"),
        "{replay}"
    );
    for topic in ["snapshot", "top", "jobs"] {
        let shown = next_text(&mut ws);
        let start = format!("{{\"type\":\"{topic}\",\"data\":");
        assert!(shown.starts_with(&start), "{topic}: {shown}");
    }
    record("after.example");
    let live = next_of(&mut ws, "query");
    assert!(
        live.starts_with("{\"type\":\"query\",\"event\":") && live.contains("after.example"),
        "{live}"
    );
    let ask = masked_frame(TEXT, br#"{"type":"history","range":300}"#);
    ws.write_all(&ask).unwrap();
    let history = next_of(&mut ws, "history");
    assert!(history.contains("\"range_secs\":300"), "{history}");
    drop(ws);

    let resume = format!("onetdns.v1, resume.{}.{}", before.id, before.ts_ms);
    let mut ws = open_dashboard(addr, &resume);
    let hello = next_text(&mut ws);
    assert!(hello.contains("\"replay_gap\":false"), "{hello}");
    let replay = next_text(&mut ws);
    assert!(
        replay.contains("after.example"),
        "읽은 기록 다음부터 보내지 않았습니다: {replay}"
    );
}

#[test]
fn rounds_keep_their_distance_however_fast_queries_come() {
    const ASKED: u32 = 100;
    let mut st = test_state("adm", "ro");
    let (recorder, stats) = channel(8, 100, 0, RecorderOpts::default(), PersistOpts::default());
    st.stats = stats;
    let served = serve(&st);
    let mut ws = open_dashboard(served.listener.addr(), "onetdns.v1");
    next_of(&mut ws, "jobs");
    let started = Instant::now();
    for _ in 0..ASKED {
        ask(&recorder, "asked.example", Action::Resolved, true);
        next_of(&mut ws, "query");
    }
    assert!(started.elapsed() >= ROUND * (ASKED - 2));
}

fn follower(viewer: Weak<Viewer>, st: &AppState) -> Follower {
    Follower {
        viewer,
        subscription: st.stats.subscribe_after(None),
        greeted: false,
        shown: [None; 3],
        graph: Graph::default(),
    }
}

#[test]
fn a_dashboard_gets_all_it_missed_before_the_topics_and_each_of_them_once() {
    const MISSED: usize = 400;
    let mut st = test_state("adm", "ro");
    let (recorder, stats) = channel(
        8,
        MISSED,
        0,
        RecorderOpts::default(),
        PersistOpts::default(),
    );
    st.stats = stats;
    let name = onetdns_proto::Name::from_str(&["a"; 4].map(|label| label.repeat(60)).join("."));
    let name = name.unwrap();
    for _ in 0..MISSED {
        recorder.record(
            onetdns_core::Transport::Do53Udp,
            Action::Resolved,
            "192.0.2.9".parse().unwrap(),
            Some(&name),
            Some(onetdns_proto::RecordType::A),
            true,
            true,
        );
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while st.stats.recent(MISSED).len() < MISSED {
        assert!(Instant::now() < deadline, "기록이 다 모이지 않았습니다");
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut publisher = Publisher::default();
    for topic in &mut publisher.topics {
        topic.renew(&st, 10);
    }
    let mut follower = follower(Weak::new(), &st);
    let mut next = || {
        let (mut out, copied) = (Vec::new(), &mut publisher.copied);
        let written = follower.write(&mut out, &publisher.topics, 10, copied, &st);
        assert_eq!(written, Ok(()));
        let out = String::from_utf8_lossy(&out);
        ["hello", "query", "snapshot"].map(|kind| out.contains(&format!("{{\"type\":\"{kind}\"")))
    };
    assert_eq!(next(), [true, true, false]);
    assert_eq!(next(), [false, true, true]);
    assert_eq!(next(), [false; 3]);
}

#[test]
fn a_dashboard_gets_no_more_until_its_last_message_has_left() {
    let server = ControlServer::new(test_state("adm", "ro"));
    let promise = TestQueries::new(Arc::new(NoQueries)).with(|queries| queries.promise(0, 0));
    let viewer = Arc::new(Viewer {
        promise: promise.unwrap(),
        credentials: Credentials {
            token: "adm".to_string(),
            session: String::new(),
            _paid: Share::new(server.state.requests.clone()),
        },
        ready: AtomicBool::new(true),
        asked: Mutex::new(None),
        publisher: Arc::default(),
    });
    let mut publisher = Publisher::default();
    let followed = follower(Arc::downgrade(&viewer), &server.state);
    publisher.followers.push(followed);
    let mut goes_out = || {
        viewer.show_graph(GraphRange::of(60));
        publisher.round(&server.dashboards);
        viewer.asked.lock_recover().is_none()
    };
    assert!(goes_out());
    assert!(!goes_out(), "나가지 않은 메시지 뒤에 더 보냈습니다");
    viewer.ready.store(true, Ordering::Relaxed);
    assert!(goes_out());
}

#[test]
fn a_round_collects_what_was_asked_since_the_last() {
    let server = ControlServer::new(test_state("adm", "ro"));
    let mut publisher = Publisher::default();
    for asked in 0..2 {
        publisher.round(&server.dashboards);
        assert_eq!(logged_names(&server.state.stats).len(), asked);
        log(&server.state.stats, "asked.example", 1);
    }
}

#[test]
fn a_dashboard_gets_at_once_what_is_new_to_it() {
    let st = test_state("adm", "ro");
    let started = Instant::now();
    for _ in 0..4 {
        let served = serve(&st);
        let mut ws = open_dashboard(served.listener.addr(), "onetdns.v1");
        next_of(&mut ws, "hello");
        let ask = masked_frame(TEXT, br#"{"type":"history","range":60}"#);
        ws.write_all(&ask).unwrap();
        next_of(&mut ws, "history");
        std::thread::sleep(Duration::from_millis(20));
        served.server.retire();
        assert_eq!(closing_code(&mut ws), CLOSE_GOING_AWAY);
    }
    let took = started.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?} 걸렸습니다");
}

#[test]
fn the_publisher_hears_of_each_message_that_has_left() {
    let st = test_state("adm", "ro");
    let served = serve(&st);
    let mut ws = open_dashboard(served.listener.addr(), "onetdns.v1");
    next_of(&mut ws, "hello");
    let by = Instant::now() + Duration::from_secs(5);
    let mut heard = 0;
    while heard < 3 {
        assert!(Instant::now() < by, "{heard}번만 들었습니다");
        st.stats.arrived.wait(&mut heard, by);
    }
}

#[test]
fn dashboards_hear_that_their_publisher_failed() {
    let st = state_over(Sample {
        jobs_list: Box::new(|| panic!("시험이 낸 패닉")),
        ..Sample::default()
    });
    let served = serve(&st);
    let mut ws = open_dashboard(served.listener.addr(), "onetdns.v1");
    assert_eq!(closing_code(&mut ws), CLOSE_INTERNAL_ERROR);
}

#[test]
fn the_server_says_why_it_closes_a_dashboard() {
    let cases: [(fn(&AppState, &mut Served), u16, &str); 3] = [
        (
            |st, _| {
                let other = vec![SecretString::from("other")];
                st.auth.replace_tokens(other, Vec::new());
            },
            CLOSE_POLICY_VIOLATION,
            "토큰이 바뀐 때",
        ),
        (
            |_, served| served.server.retire(),
            CLOSE_GOING_AWAY,
            "다른 서버가 대신할 때",
        ),
        (
            |_, served| served.listener.signal_stop(),
            CLOSE_GOING_AWAY,
            "리스너가 멈출 때",
        ),
    ];
    for (end, code, case) in cases {
        let st = test_state("adm", "ro");
        let mut served = serve(&st);
        let mut ws = open_dashboard(served.listener.addr(), "onetdns.v1");
        next_text(&mut ws);
        end(&st, &mut served);
        assert_eq!(closing_code(&mut ws), code, "{case}");
        served.listener.drain();
        assert!(served.listener.drained(), "{case}");
        let deadline = Instant::now() + Duration::from_secs(5);
        while st.requests.used() > 0 {
            assert!(
                Instant::now() < deadline,
                "{case} 요청의 메모리를 놓지 않았습니다"
            );
            std::thread::yield_now();
        }
    }
}

#[test]
fn a_dashboard_is_answered_frame_by_frame() {
    let served = serve(&test_state("adm", "ro"));
    let mut ws = open_dashboard(served.listener.addr(), "onetdns.v1");
    let ping = masked_frame(PING, b"are you there");
    let (first, rest) = ping.split_at(3);
    ws.write_all(first).unwrap();
    next_of(&mut ws, "snapshot");
    ws.write_all(rest).unwrap();
    let pong = next_that(&mut ws, |opcode, _| opcode == PONG);
    assert_eq!(pong, b"are you there");

    // Unmasked, as only a server sends.
    ws.write_all(&[0x81, 1, b'x']).unwrap();
    assert_eq!(closing_code(&mut ws), CLOSE_PROTOCOL_ERROR);
}

#[test]
fn dashboards_share_a_publisher_that_ends_with_the_last() {
    let served = serve(&test_state("adm", "ro"));
    let addr = served.listener.addr();
    for _ in 0..2 {
        let mut both = [(); 2].map(|()| open_dashboard(addr, "onetdns.v1"));
        for ws in &mut both {
            assert!(next_text(ws).contains("\"type\":\"hello\""));
            next_of(ws, "snapshot");
        }
        assert!(served.server.dashboards.new.lock_recover().is_some());
        let arrived = &served.server.state.stats.arrived;
        assert_eq!(arrived.listeners(), 1);
        drop(both);
        let deadline = Instant::now() + Duration::from_secs(10);
        while served.server.dashboards.new.lock_recover().is_some() {
            assert!(
                Instant::now() < deadline,
                "보는 사람이 없는데 발행 스레드가 남았습니다"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        wait_until(
            "발행 스레드가 끝났는데 질의를 계속 알립니다",
            || arrived.listeners() == 0,
        );
    }
}

#[test]
fn every_bin_of_the_graph_goes_out_once_it_is_whole() {
    let mut shown = Graph::default();
    let mut due = |graph: Option<u64>, seconds: std::ops::Range<u64>| -> Vec<u64> {
        shown.show(graph.and_then(GraphRange::of));
        seconds
            .flat_map(|second| [second; 10])
            .filter(|second| shown.due(*second).is_some())
            .collect()
    };
    assert_eq!(due(None, 1_003..1_020), []);
    assert_eq!(due(Some(60), 1_003..1_007), [1_003, 1_004, 1_005, 1_006]);
    assert_eq!(due(Some(60), 1_006..1_007), [1_006], "다시 물은 때");
    for range in [300, 604_800] {
        assert_eq!(due(Some(range), 1_003..1_013), [1_003, 1_005, 1_010]);
    }
}

#[test]
fn a_topic_is_made_once_a_period() {
    let made = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = made.clone();
    let st = state_over(Sample {
        jobs_list: Box::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
            "[]".to_string()
        }),
        ..Sample::default()
    });
    let mut topic = Topic::new("jobs", 2, |st, out| out.write_str(&st.controls.jobs_list()));
    for (now_sec, times) in [(10, 1), (10, 1), (11, 1), (12, 2), (15, 3), (9, 4)] {
        topic.renew(&st, now_sec);
        assert_eq!(made.load(Ordering::Relaxed), times, "{now_sec}초");
    }
    assert_eq!(&topic.frame[2..], br#"{"type":"jobs","data":[]}"#);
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
