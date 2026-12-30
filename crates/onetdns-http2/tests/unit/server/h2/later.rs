//! Requests the site answers after the frames that brought them, and the time a client has.

use super::*;
use crate::server::web::Web;

/// Takes queries while it has `room`, and answers none itself.
struct Lane {
    room: bool,
    asked: Vec<(u32, Vec<u8>)>,
}

impl Site for Lane {
    fn doh_path(&self) -> &str {
        "/dns-query"
    }

    fn web(&self) -> Option<&dyn Web> {
        None
    }

    fn oblivious(&self) -> bool {
        true
    }

    fn relays(&self, _: &[u8]) -> bool {
        false
    }

    fn ask(&mut self, stream: u32, request: Request<'_>) -> Reply<'_> {
        match request {
            Request::Dns { .. } if !self.room => Reply::Full,
            Request::Dns { query, .. } => {
                self.asked.push((stream, query.to_vec()));
                Reply::LaterDns
            }
            Request::Errand(_) | Request::Web(_) => {
                self.asked.push((stream, Vec::new()));
                Reply::LaterHttp
            }
        }
    }
}

struct Client {
    conn: H2,
    lane: Lane,
    now: Instant,
    unread: Vec<u8>,
    out: Vec<u8>,
}

type Frames = Vec<(u8, u32, Vec<u8>)>;

impl Client {
    fn greeted() -> Self {
        Self::greeted_with(&[])
    }

    fn greeted_with(settings: &[u8]) -> Self {
        let mut client = Self {
            conn: H2::new(PATIENCE),
            lane: Lane {
                room: true,
                asked: Vec::new(),
            },
            now: Instant::now(),
            unread: frame::PREFACE.to_vec(),
            out: Vec::new(),
        };
        client.frame(frame_type::SETTINGS, 0, 0, settings);
        client
    }

    fn send(&mut self, bytes: &[u8]) -> (Frames, Need) {
        self.unread.extend_from_slice(bytes);
        self.out.clear();
        let received = self
            .conn
            .receive(&self.unread, &mut self.lane, self.now, &mut self.out);
        let (used, need) = received.unwrap_or((0, Need::End));
        self.unread.drain(..used);
        (frames_in(&self.out), need)
    }

    fn frame(&mut self, kind: u8, flags: u8, sid: u32, payload: &[u8]) -> (Frames, Need) {
        let mut frame = Vec::new();
        write_frame(&mut frame, kind, flags, sid, payload);
        self.send(&frame)
    }

    fn open(&mut self, sid: u32) -> (Frames, Need) {
        let block = doh_post_header_block();
        self.frame(frame_type::HEADERS, flags::END_HEADERS, sid, &block)
    }

    fn post(&mut self, sid: u32, query: &[u8]) -> (Frames, Need) {
        self.open(sid);
        self.frame(frame_type::DATA, flags::END_STREAM, sid, query)
    }

    fn answer(&mut self, sid: u32, wire: &[u8]) -> (Frames, bool) {
        self.out.clear();
        let on = self.conn.answer(sid, wire, |_| 7, &mut self.out);
        (frames_in(&self.out), on)
    }

    /// How long the client has left.
    fn time_left(&self) -> Option<Duration> {
        self.conn.deadline().map(|by| by - self.now)
    }
}

fn data_on(frames: &Frames, sid: u32) -> Vec<u8> {
    let data = frames
        .iter()
        .filter(|(kind, on, _)| (*kind, *on) == (frame_type::DATA, sid));
    data.flat_map(|(.., payload)| payload.clone()).collect()
}

fn resets_in(frames: &Frames) -> Vec<(u32, u32)> {
    let resets = frames
        .iter()
        .filter(|(kind, ..)| *kind == frame_type::RST_STREAM);
    let code = |payload: &[u8]| u32::from_be_bytes(payload.try_into().unwrap());
    resets
        .map(|(_, sid, payload)| (*sid, code(payload)))
        .collect()
}

fn goaways_in(frames: &Frames) -> Vec<u32> {
    let goaways = frames
        .iter()
        .filter(|(kind, ..)| *kind == frame_type::GOAWAY);
    let last = |payload: &[u8]| u32::from_be_bytes(payload[..4].try_into().unwrap());
    goaways.map(|(.., payload)| last(payload)).collect()
}

#[test]
fn answers_go_out_as_they_come() {
    let mut client = Client::greeted();
    assert_eq!(client.post(1, b"one").1, Need::Input);
    client.post(3, b"three");
    assert_eq!(
        client.lane.asked,
        [(1, b"one".to_vec()), (3, b"three".to_vec())]
    );
    for (sid, wire) in [(3, b"third"), (1, b"first")] {
        let (frames, on) = client.answer(sid, wire);
        assert!(on);
        assert_eq!(data_on(&frames, sid), wire);
        assert_eq!(frames.len(), 2, "{frames:?}");
    }
    assert!(client.answer(1, b"again").0.is_empty());
}

#[test]
fn an_errand_is_answered_in_the_http_it_brings() {
    let mut client = Client::greeted();
    let whole = flags::END_HEADERS | flags::END_STREAM;
    let block = get_block("/.well-known/odohconfigs", &[]);
    client.frame(frame_type::HEADERS, whole, 1, &block);
    assert_eq!(client.lane.asked.len(), 1);
    let (frames, _) = client.answer(1, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    assert_eq!(data_on(&frames, 1), b"ok");
}

#[test]
fn an_empty_answer_ends_only_its_stream() {
    let mut client = Client::greeted();
    client.post(1, QUERY);
    client.post(3, QUERY);
    let (frames, on) = client.answer(1, b"");
    assert_eq!(resets_in(&frames), [(1, error_code::CANCEL)]);
    assert!(on);
    assert_eq!(data_on(&client.answer(3, QUERY).0, 3), QUERY);
}

#[test]
/// Rapid reset: the work a reset leaves behind still counts against the stream limit.
fn a_reset_query_holds_its_place_until_it_is_answered() {
    let mut client = Client::greeted();
    let cancel = error_code::CANCEL.to_be_bytes();
    for index in 0..MAX_H2_STREAMS as u32 {
        client.post(2 * index + 1, QUERY);
        client.frame(frame_type::RST_STREAM, 0, 2 * index + 1, &cancel);
    }
    let over = 2 * MAX_H2_STREAMS as u32 + 1;
    let (frames, _) = client.open(over);
    assert_eq!(resets_in(&frames), [(over, error_code::REFUSED_STREAM)]);
    let (frames, on) = client.answer(1, QUERY);
    assert!(
        on && frames.is_empty(),
        "끊은 스트림에 답했습니다: {frames:?}"
    );
    client.post(over + 2, QUERY);
    assert_eq!(client.lane.asked.last().unwrap().0, over + 2);
}

#[test]
fn a_query_without_room_is_asked_again_before_what_follows_it() {
    let mut client = Client::greeted();
    client.lane.room = false;
    assert_eq!(client.post(1, b"one").1, Need::Room);
    let mut ping = Vec::new();
    write_frame(&mut ping, frame_type::PING, 0, 0, &[1; 8]);
    let (frames, need) = client.send(&ping);
    assert_eq!((frames.len(), need), (0, Need::Room));
    client.lane.room = true;
    let (frames, need) = client.send(&[]);
    assert_eq!(client.lane.asked, [(1, b"one".to_vec())]);
    assert_eq!(frames, [(frame_type::PING, 0, vec![1; 8])]);
    assert_eq!(need, Need::Input);
    assert_eq!(data_on(&client.answer(1, QUERY).0, 1), QUERY);
}

#[test]
fn a_stopped_connection_ends_with_its_last_answer() {
    let mut client = Client::greeted();
    client.post(1, QUERY);
    client.out.clear();
    client.conn.stop(&mut client.out);
    assert_eq!(goaways_in(&frames_in(&client.out)), [MAX_STREAM_ID]);
    let ack = client.frame(frame_type::PING, flags::ACK, 0, &DRAIN_PING);
    assert_eq!((goaways_in(&ack.0), ack.1), (vec![1], Need::Input));
    let (frames, on) = client.answer(1, QUERY);
    assert_eq!(data_on(&frames, 1), QUERY);
    assert!(!on, "마지막 답 뒤에도 연결을 붙들었습니다");
    client.out.clear();
    client.conn.close(&mut client.out);
    client.conn.stop(&mut client.out);
    assert!(client.out.is_empty(), "GOAWAY 를 두 번 보냈습니다");
}

#[test]
fn only_the_acknowledgement_of_the_stop_names_the_last_stream() {
    let mut client = Client::greeted();
    let acknowledge = |client: &mut Client, payload: &[u8; 8]| {
        let (frames, need) = client.frame(frame_type::PING, flags::ACK, 0, payload);
        assert_eq!((frames.len(), need), (0, Need::Input), "{payload:?}");
    };
    acknowledge(&mut client, &DRAIN_PING);
    client.conn.stop(&mut client.out);
    acknowledge(&mut client, b"another!");
}

#[test]
fn a_client_that_leaves_is_still_answered() {
    let mut client = Client::greeted();
    client.post(1, QUERY);
    let (_, need) = client.frame(frame_type::GOAWAY, 0, 0, &[0; 8]);
    assert_eq!(need, Need::End);
    assert_eq!(data_on(&client.answer(1, QUERY).0, 1), QUERY);
}

#[test]
/// The GOAWAY tells the client what it may send elsewhere, and an error has none to tell.
fn an_idle_connection_closes_with_a_goaway() {
    let mut idle = Client::greeted();
    idle.post(1, QUERY);
    idle.answer(1, QUERY);
    let mut broken = Client::greeted();
    assert_eq!(broken.frame(frame_type::PING, 0, 0, &[1]).1, Need::End);
    let mut new = Client::greeted();
    new.conn = H2::new(PATIENCE);
    for (client, last) in [(idle, vec![1]), (broken, vec![]), (new, vec![])] {
        let (mut conn, mut out) = (client.conn, Vec::new());
        conn.close(&mut out);
        assert_eq!(goaways_in(&frames_in(&out)), last);
    }
}

#[test]
fn frames_split_anywhere_are_read_alike() {
    let mut script = frame::PREFACE.to_vec();
    write_frame(&mut script, frame_type::SETTINGS, 0, 0, &[]);
    let block = doh_post_header_block();
    let (first, rest) = block.split_at(3);
    write_frame(&mut script, frame_type::HEADERS, 0, 1, first);
    let end = flags::END_HEADERS;
    write_frame(&mut script, frame_type::CONTINUATION, end, 1, rest);
    write_frame(&mut script, frame_type::DATA, flags::END_STREAM, 1, QUERY);
    let serve = |piece: usize| {
        let mut conn = H2::new(PATIENCE);
        let (mut unread, mut out) = (Vec::new(), Vec::new());
        for bytes in script.chunks(piece) {
            unread.extend_from_slice(bytes);
            let now = Instant::now();
            let (used, need) = conn.receive(&unread, &mut echo(), now, &mut out).unwrap();
            assert_eq!(need, Need::Input);
            unread.drain(..used);
        }
        out
    };
    let whole = serve(script.len());
    assert_eq!(data_on(&frames_in(&whole), 1), QUERY);
    for piece in 1..32 {
        assert_eq!(serve(piece), whole, "{piece}바이트씩");
    }
}

#[test]
fn output_leaves_before_more_frames_are_read() {
    let mut client = Client::greeted_with(&initial_window(MAX_WINDOW as u32));
    client.frame(frame_type::WINDOW_UPDATE, 0, 0, &(1u32 << 30).to_be_bytes());
    let mut conn = client.conn;
    let mut input = Vec::new();
    for sid in [1, 3, 5] {
        let block = get_block("/dns-query?dns=AAAA", &[]);
        let whole = flags::END_HEADERS | flags::END_STREAM;
        write_frame(&mut input, frame_type::HEADERS, whole, sid, &block);
    }
    let mut site = TestServer::new("/dns-query", |_, _| answer(vec![7; MAX_DNS_MESSAGE]));
    let mut used = 0;
    for (round, need) in [Need::Output, Need::Output, Need::Output, Need::Input]
        .into_iter()
        .enumerate()
    {
        let mut out = vec![0; round];
        let now = Instant::now();
        let (took, needs) = conn
            .receive(&input[used..], &mut site, now, &mut out)
            .unwrap();
        used += took;
        assert_eq!((round, needs), (round, need));
    }
    assert_eq!(used, input.len());
}

#[test]
fn a_client_has_time_only_for_what_it_has_begun() {
    let mut client = Client::greeted();
    assert_eq!(client.time_left(), None);
    client.frame(frame_type::PING, 0, 0, &[1; 8]);
    assert_eq!(client.time_left(), None, "PING 이 기한을 만들었습니다");
    client.send(&[0, 0, 8]);
    assert_eq!(client.time_left(), Some(PATIENCE), "프레임 머리");
    client.unread.clear();

    client.open(1);
    client.now += PATIENCE / 2;
    client.frame(frame_type::DATA, 0, 1, &[0; 1024 - FRAME_HEADER_LEN]);
    let earned = PATIENCE * 1024 / MAX_DNS_MESSAGE as u32;
    assert_eq!(client.time_left(), Some(PATIENCE / 2 + earned));
    client.frame(frame_type::DATA, flags::END_STREAM, 1, b"");
    assert_eq!(client.time_left(), None, "답은 서버를 기다립니다");

    client.open(3);
    client.now += PATIENCE / 2;
    let mut last_and_next = Vec::new();
    write_frame(
        &mut last_and_next,
        frame_type::DATA,
        flags::END_STREAM,
        3,
        b"",
    );
    last_and_next.extend_from_slice(&[0, 0, 8]);
    client.send(&last_and_next);
    assert_eq!(client.time_left(), Some(PATIENCE), "다음 요청의 시간입니다");
}

#[test]
fn a_client_has_time_to_open_its_window() {
    let mut client = Client::greeted_with(&initial_window(0));
    client.post(1, QUERY);
    assert_eq!(client.time_left(), None);
    client.answer(1, &[7; 4096]);
    client.now = Instant::now();
    let left = client
        .time_left()
        .expect("창을 기다리는 답에 기한이 없습니다");
    assert!(left > PATIENCE / 2 && left <= PATIENCE, "{left:?}");
    client.now += PATIENCE / 2;
    let before = client.time_left().unwrap();
    let window = 1024u32.to_be_bytes();
    let (frames, _) = client.frame(frame_type::WINDOW_UPDATE, 0, 1, &window);
    assert_eq!(data_on(&frames, 1).len(), 1024);
    let moved = 1024 + FRAME_HEADER_LEN + FRAME_HEADER_LEN + window.len();
    let earned = PATIENCE * moved as u32 / MAX_DNS_MESSAGE as u32;
    assert_eq!(client.time_left(), Some(before + earned));
    client.frame(frame_type::WINDOW_UPDATE, 0, 1, &4096u32.to_be_bytes());
    assert_eq!(client.time_left(), None);
}

#[test]
fn a_connection_stopped_before_its_preface_is_told_after_the_settings() {
    let mut conn = H2::new(PATIENCE);
    let mut out = Vec::new();
    conn.stop(&mut out);
    assert!(out.is_empty(), "SETTINGS 보다 먼저 보냈습니다");
    let now = Instant::now();
    conn.receive(frame::PREFACE, &mut echo(), now, &mut out)
        .unwrap();
    let kinds: Vec<u8> = frames_in(&out).iter().map(|(kind, ..)| *kind).collect();
    let expected = [frame_type::SETTINGS, frame_type::GOAWAY, frame_type::PING];
    assert_eq!(kinds, expected);
}
