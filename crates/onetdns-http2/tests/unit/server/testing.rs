//! Clients, servers and frames that the tests of several modules share.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;

use onetdns_core::memory::{Budget, Buffer};
use onetdns_core::test_sockets::{deadline_accept, deadline_connect};

use crate::frame::{self, flags, frame_type, settings};
use crate::hpack::{self, Decoder};
use crate::server::{serve_shared_with_deadline_reset, DohAnswer, Refusal, Web};
use crate::testing::read_frame;
use crate::wire::{send_frame, strip_headers, strip_padding};
use crate::{Fields, H2Error};

pub(super) fn base64url_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.len();
        let b0 = chunk[0] as usize;
        let b1 = if n > 1 { chunk[1] as usize } else { 0 };
        let b2 = if n > 2 { chunk[2] as usize } else { 0 };
        s.push(T[b0 >> 2] as char);
        s.push(T[((b0 & 3) << 4) | (b1 >> 4)] as char);
        if n > 1 {
            s.push(T[((b1 & 15) << 2) | (b2 >> 6)] as char);
        }
        if n > 2 {
            s.push(T[b2 & 63] as char);
        }
    }
    s
}

pub(super) fn answer(body: Vec<u8>) -> Result<Option<DohAnswer>, &'static str> {
    Ok(Some(DohAnswer { body, max_age: 0 }))
}

pub(super) fn owned_headers(headers: &[(&[u8], &[u8])]) -> Fields {
    headers.iter().copied().collect()
}

pub(super) fn doh_post_header_block() -> Vec<u8> {
    hpack::encode_response(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", "/dns-query"),
        ("content-type", "application/dns-message"),
    ])
}

pub(super) fn h2_connect(addr: std::net::SocketAddr) -> TcpStream {
    h2_connect_with(addr, &[])
}

/// A SETTINGS payload that sets the client's initial stream window.
pub(super) fn initial_window(value: u32) -> Vec<u8> {
    let mut payload = settings::INITIAL_WINDOW_SIZE.to_be_bytes().to_vec();
    payload.extend_from_slice(&value.to_be_bytes());
    payload
}

/// `peer_settings` is the payload of the client's first SETTINGS.
pub(super) fn h2_connect_with(addr: std::net::SocketAddr, peer_settings: &[u8]) -> TcpStream {
    let mut client = deadline_connect(addr);
    client.write_all(frame::PREFACE).unwrap();
    send_frame(&mut client, frame_type::SETTINGS, 0, 0, peer_settings).unwrap();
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

/// Sends a PING and returns what the server sent before answering it, which is everything it
/// sent for the frames before the PING.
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

/// The streams the server reset and its error codes, in order.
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

pub(super) struct FixedWeb {
    pub(super) seen: std::sync::Mutex<Vec<Vec<u8>>>,
    pub(super) refused: std::sync::Mutex<Vec<Refusal>>,
    response: Vec<u8>,
    pub(super) requests: Arc<Budget>,
}

// What `FixedWeb` answers when told to refuse a request.
const TOO_LARGE: &[u8] = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 5\r\n\r\nlarge";
const OVERLOADED: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 4\r\n\r\nbusy";

impl Web for FixedWeb {
    fn requests(&self) -> &Arc<Budget> {
        &self.requests
    }

    fn answer(&self, request: Buffer) -> Vec<u8> {
        self.seen.lock().unwrap().push(request.into_parts().0);
        self.response.clone()
    }

    fn refuse(&self, refusal: Refusal) -> Vec<u8> {
        self.refused.lock().unwrap().push(refusal);
        match refusal {
            Refusal::TooLarge(_) => TOO_LARGE,
            Refusal::Overloaded => OVERLOADED,
        }
        .to_vec()
    }
}

pub(super) fn fixed_web(response: Vec<u8>) -> Arc<FixedWeb> {
    fixed_web_holding(response, 1 << 20)
}

/// Its requests may hold `request_bytes` together.
pub(super) fn fixed_web_holding(response: Vec<u8>, request_bytes: usize) -> Arc<FixedWeb> {
    Arc::new(FixedWeb {
        seen: std::sync::Mutex::new(Vec::new()),
        refused: std::sync::Mutex::new(Vec::new()),
        response,
        requests: Arc::new(Budget::new(request_bytes)),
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
        serve_shared_with_deadline_reset(
            &mut stream,
            "/dns-query",
            |query: &[u8], _: Option<&str>| answer(query.to_vec()),
            |_| {},
            &AtomicBool::new(false),
            None,
            None,
            &*web,
        )
    });
    (addr, server)
}

pub(super) fn get_block(path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut fields = vec![
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", path),
    ];
    fields.extend_from_slice(extra);
    hpack::encode_response(&fields)
}

/// The decoded response headers of `sid`.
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
