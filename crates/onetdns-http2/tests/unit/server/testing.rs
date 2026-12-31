use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use onetdns_core::memory::{Budget, Buffer, Share};
use onetdns_core::test_sockets::{deadline_accept, deadline_connect};

use crate::frame::{self, flags, frame_type, settings};
use crate::hpack::{self, Decoder};
use crate::server::{AppResponse, DohAnswer, TestServer, Web, WebRequest};
use crate::testing::{read_frame, send_frame};
use crate::wire::{strip_headers, strip_padding};
use crate::{Fields, H2Error};

pub(super) fn answer(body: Vec<u8>) -> Result<Option<DohAnswer>, &'static str> {
    Ok(Some(DohAnswer { body, max_age: 0 }))
}

pub(super) fn owned_headers(headers: &[(&[u8], &[u8])]) -> Fields {
    headers.iter().copied().collect()
}

pub(super) fn doh_post_header_block() -> Vec<u8> {
    let kind = ("content-type", "application/dns-message");
    request_block("POST", "/dns-query", &[kind])
}

pub(super) fn h2_connect(addr: std::net::SocketAddr) -> TcpStream {
    h2_connect_with(addr, &[])
}

pub(super) fn initial_window(value: u32) -> Vec<u8> {
    let mut payload = settings::INITIAL_WINDOW_SIZE.to_be_bytes().to_vec();
    payload.extend_from_slice(&value.to_be_bytes());
    payload
}

pub(super) fn h2_connect_with(addr: std::net::SocketAddr, peer_settings: &[u8]) -> TcpStream {
    let mut client = deadline_connect(addr);
    client.write_all(frame::PREFACE).unwrap();
    let mut payload = settings::HEADER_TABLE_SIZE.to_be_bytes().to_vec();
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(peer_settings);
    send_frame(&mut client, frame_type::SETTINGS, 0, 0, &payload).unwrap();
    client
}

pub(super) fn h2_exchange_on(client: &mut TcpStream, sid: u32, query: &[u8]) -> Vec<u8> {
    send_frame(
        client,
        frame_type::HEADERS,
        flags::END_HEADERS,
        sid,
        &doh_post_header_block(),
    )
    .unwrap();
    send_frame(client, frame_type::DATA, flags::END_STREAM, sid, query).unwrap();

    let mut body = Vec::new();
    let mut ok = false;
    let mut dec = Decoder::new(4096);
    loop {
        let Ok((h, payload)) = read_frame(client) else {
            break;
        };
        match h.frame_type {
            frame_type::HEADERS if h.stream_id == sid => {
                let block = strip_headers(&payload, h.flags).unwrap();
                if dec.decoded(block).unwrap().get(b":status") == Some(b"200") {
                    ok = true;
                }
            }
            frame_type::DATA if h.stream_id == sid => {
                body.extend_from_slice(strip_padding(&payload, h.flags).unwrap());
                if h.has_flag(flags::END_STREAM) {
                    break;
                }
            }
            frame_type::SETTINGS if !h.has_flag(flags::ACK) => {
                send_frame(client, frame_type::SETTINGS, flags::ACK, 0, &[]).unwrap();
            }
            _ => {}
        }
    }
    assert!(ok, "스트림 {sid}에서 200 응답 기대");
    body
}

pub(super) fn answered_on(frames: &[(frame::FrameHeader, Vec<u8>)], sid: u32) -> Vec<u8> {
    frames
        .iter()
        .filter(|(h, _)| h.frame_type == frame_type::DATA && h.stream_id == sid)
        .flat_map(|(h, payload)| strip_padding(payload, h.flags).unwrap().to_vec())
        .collect()
}

pub(super) fn open_stream(client: &mut TcpStream, sid: u32, block: &[u8]) {
    send_frame(client, frame_type::HEADERS, flags::END_HEADERS, sid, block).unwrap();
}

pub(super) fn barrier(client: &mut TcpStream) -> Vec<(frame::FrameHeader, Vec<u8>)> {
    const PAYLOAD: &[u8; 8] = b"barrier!";
    send_frame(client, frame_type::PING, 0, 0, PAYLOAD).unwrap();
    let mut frames = Vec::new();
    loop {
        let frame = read_frame(client).expect("the server closed before its PING answer");
        if frame.0.frame_type == frame_type::PING
            && frame.0.has_flag(flags::ACK)
            && frame.1 == PAYLOAD
        {
            return frames;
        }
        frames.push(frame);
    }
}

pub(super) fn resets(frames: &[(frame::FrameHeader, Vec<u8>)]) -> Vec<(u32, u32)> {
    frames
        .iter()
        .filter(|(h, _)| h.frame_type == frame_type::RST_STREAM)
        .map(|(h, payload)| {
            let code = u32::from_be_bytes(payload[..4].try_into().unwrap());
            (h.stream_id, code)
        })
        .collect()
}

pub(super) fn h1_request(addr: std::net::SocketAddr, raw: &[u8]) -> Vec<u8> {
    let mut c = deadline_connect(addr);
    c.write_all(raw).unwrap();
    let mut resp = Vec::new();
    c.read_to_end(&mut resp).unwrap();
    resp
}

pub(super) type Seen = Vec<(Fields, Vec<u8>)>;

pub(super) struct FixedWeb {
    pub(super) seen: Arc<Mutex<Seen>>,
    response: &'static [u8],
    longest: usize,
}

struct FixedRequest {
    seen: Arc<Mutex<Seen>>,
    response: &'static [u8],
    longest: usize,
    headers: Fields,
    body: Buffer,
}

const TOO_LARGE: &[u8] = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 5\r\n\r\nlarge";
const OVERLOADED: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 4\r\n\r\nbusy";

impl FixedWeb {
    pub(super) fn is_idle(&self) -> bool {
        Arc::strong_count(&self.seen) == 1
    }
}

impl Web for FixedWeb {
    fn admit(
        &self,
        headers: &Fields,
        connections: &Arc<Budget>,
    ) -> Result<Box<dyn WebRequest>, AppResponse<'static>> {
        let request = FixedRequest {
            seen: self.seen.clone(),
            response: self.response,
            longest: self.longest,
            headers: headers.clone(),
            body: Buffer::new(Share::new(connections.clone())),
        };
        let held = size_of::<FixedRequest>() + request.headers.retained_bytes();
        if request.body.share().resize(0, held) {
            Ok(Box::new(request))
        } else {
            Err(AppResponse::of_http1(OVERLOADED))
        }
    }
}

impl WebRequest for FixedRequest {
    fn paid(&self) -> usize {
        self.body.share().held()
    }

    fn take(&mut self, more: &[u8]) -> Result<(), AppResponse<'static>> {
        let fits = self.body.len() + more.len() <= self.longest;
        if fits && self.body.extend(more, self.longest) {
            Ok(())
        } else {
            Err(AppResponse::of_http1(TOO_LARGE))
        }
    }

    fn answer(self: Box<Self>) -> AppResponse<'static> {
        let seen = (self.headers, self.body.to_vec());
        self.seen.lock().unwrap().push(seen);
        AppResponse::of_http1(self.response)
    }
}

pub(super) fn fixed_web(response: Vec<u8>) -> Arc<FixedWeb> {
    fixed_web_taking(response, 1 << 20)
}

pub(super) fn fixed_web_taking(response: Vec<u8>, longest: usize) -> Arc<FixedWeb> {
    Arc::new(FixedWeb {
        seen: Arc::default(),
        response: response.leak(),
        longest,
    })
}

pub(super) fn spawn_shared(
    web: Arc<FixedWeb>,
) -> (
    std::net::SocketAddr,
    thread::JoinHandle<Result<(), H2Error>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        TestServer::new("/dns-query", |query: &[u8], _: Option<&str>| {
            answer(query.to_vec())
        })
        .web_by(&*web)
        .h2(&mut stream)
    });
    (addr, server)
}

pub(super) fn get_block(path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    request_block("GET", path, extra)
}

pub(super) fn request_block(method: &str, path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut fields = vec![
        (":method", method),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", path),
    ];
    fields.extend_from_slice(extra);
    hpack::encode_response(&fields)
}

pub(super) fn response_headers(frames: &[(frame::FrameHeader, Vec<u8>)], sid: u32) -> Fields {
    let mut dec = Decoder::new(4096);
    let mut found = Fields::default();
    for (h, payload) in frames {
        if h.frame_type == frame_type::HEADERS {
            let block = dec
                .decoded(strip_headers(payload, h.flags).unwrap())
                .unwrap();
            if h.stream_id == sid {
                found = block;
            }
        }
    }
    found
}
