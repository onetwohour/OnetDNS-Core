//! The HTTP/2 client without I/O. Requests and the frames the server sends go in; the frames to
//! send and each request's response come out. [`H2Client`](super::H2Client) runs one over a
//! blocking stream, a request at a time; a reactor runs one over a socket it polls, with many
//! requests in flight.

use crate::frame::{
    error_code, flags, frame_type, settings, write_frame, FrameHeader, DEFAULT_MAX_FRAME,
    FRAME_HEADER_LEN, PREFACE,
};
use crate::hpack::{encode_field, Decoder};
use crate::server::StackStr;
use crate::wire::{payload_len, strip_headers, strip_padding};
use crate::{
    age_seconds, is_connection_specific_field, valid_header_field, valid_trailer_section, Fields,
    H2Error,
};

/// The largest DNS message.
const MAX_DNS_RESPONSE: usize = u16::MAX as usize;

/// The media type a POST carries, the one a 200 response must carry back, and the body cap. A GET
/// without a response media type takes any.
#[derive(Clone, Copy)]
pub(super) struct Payload {
    request_type: Option<&'static str>,
    response_type: Option<&'static str>,
    max_body: usize,
}

const DNS: Payload = Payload {
    request_type: Some("application/dns-message"),
    response_type: Some("application/dns-message"),
    max_body: MAX_DNS_RESPONSE,
};

pub(super) const OBLIVIOUS: Payload = Payload {
    request_type: Some(crate::server::ODOH_MEDIA_TYPE),
    response_type: Some(crate::server::ODOH_MEDIA_TYPE),
    max_body: crate::server::MAX_ODOH_MESSAGE,
};

pub(super) const OHTTP: Payload = Payload {
    request_type: Some(crate::server::OHTTP_REQUEST_MEDIA_TYPE),
    response_type: Some(crate::server::OHTTP_RESPONSE_MEDIA_TYPE),
    max_body: crate::server::MAX_OHTTP_RESPONSE,
};

/// ObliviousDoHConfigs, a list with a 16-bit length, or Oblivious HTTP key configurations. Targets
/// serve them with differing media types.
pub(super) const KEY_CONFIGS: Payload = Payload {
    request_type: None,
    response_type: None,
    max_body: 2 + u16::MAX as usize,
};

/// Also advertised to the peer in SETTINGS.
const MAX_RESPONSE_HEADERS: usize = 32 * 1024;

/// The flow-control window each side starts with. This side never raises its own, so the server
/// can have no more than this outstanding on the connection.
const INITIAL_WINDOW: u32 = 65_535;

const MAX_WINDOW: i64 = 0x7fff_ffff;

const MAX_STREAM_ID: u32 = 0x7fff_ffff;

/// Streams open before the server's SETTINGS say how many it allows. RFC 9113 recommends a server
/// allow at least this many, so opening no more is never refused for it.
const STREAMS_BEFORE_SETTINGS: u32 = 100;

/// What the header section of a response says about it.
struct ResponseHead {
    status: u16,
    length: Option<usize>,
    /// Seconds an HTTP cache held the response; of several Age fields, the largest.
    age: u32,
}

/// Extracts status, content length and age from response headers. Exactly one :status is allowed;
/// with a duplicate pseudo-header, implementations disagree on which value counts. Interim 1xx and
/// final responses follow the same rules, and HTTP/2 has no 101.
///
/// A 200 must carry one content-type, the request's, and a body within its cap. Other statuses are
/// not read, so neither is checked: rejecting a 404 text/html here would turn a status error into a
/// protocol error.
///
/// `None` means a rule was broken; the caller treats it as a protocol error.
fn response_metadata(headers: &Fields, payload: Payload) -> Option<ResponseHead> {
    let mut status = None;
    let mut content_length = None;
    let mut age = 0;
    let mut content_types = 0usize;
    let mut expected_type = false;
    let mut regular_seen = false;

    if headers.list_size() > MAX_RESPONSE_HEADERS {
        return None;
    }
    for (name, value) in headers.iter() {
        if !valid_header_field(name, value) {
            return None;
        }
        if name.starts_with(b":") {
            if regular_seen || name != b":status" || status.is_some() {
                return None;
            }
            if value.len() != 3 || !value.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let parsed = ((value[0] - b'0') as u16) * 100
                + ((value[1] - b'0') as u16) * 10
                + (value[2] - b'0') as u16;
            if !(100..=599).contains(&parsed) || parsed == 101 {
                return None;
            }
            status = Some(parsed);
            continue;
        }

        regular_seen = true;
        if is_connection_specific_field(name) || name == b"te" {
            return None;
        }
        if name == b"content-length" {
            if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let length = std::str::from_utf8(value).ok()?.parse::<usize>().ok()?;
            if content_length.replace(length).is_some() {
                return None;
            }
        } else if name == b"content-type" {
            content_types += 1;
            expected_type = payload
                .response_type
                .is_none_or(|media_type| value.eq_ignore_ascii_case(media_type.as_bytes()));
        } else if name == b"age" {
            age = age.max(age_seconds(value));
        }
    }

    let status = status?;
    let typed = match payload.response_type {
        Some(_) => content_types == 1 && expected_type,
        None => content_types <= 1,
    };
    if status == 200 && (!typed || content_length.is_some_and(|length| length > payload.max_body)) {
        return None;
    }
    Some(ResponseHead {
        status,
        length: content_length,
        age,
    })
}

/// A body that differs from the announced length is a protocol error.
fn complete_body(body: Vec<u8>, content_length: Option<usize>) -> Result<Vec<u8>, H2Error> {
    if content_length.is_some_and(|length| length != body.len()) {
        return Err(H2Error::Protocol);
    }
    Ok(body)
}

/// How the server answered one request.
#[derive(Debug, PartialEq, Eq)]
pub enum H2Response {
    /// The body of a 200 response, and the seconds an HTTP cache held it (RFC 9111), 0 when no
    /// cache did.
    Body { body: Vec<u8>, age: u32 },
    /// A final status other than 200. Its body is not read.
    Status(u16),
    /// The server reset the stream.
    Reset,
    /// The server processed nothing of the request: it refused the stream, or a GOAWAY left the
    /// stream out. Sending the request again on another connection is safe.
    Refused,
}

/// A request whose response has not ended.
struct Open {
    id: u32,
    payload: Payload,
    phase: Phase,
}

enum Phase {
    /// No final response yet.
    Head,
    /// The final response came with this content-length and age; the body so far.
    Body {
        length: Option<usize>,
        age: u32,
        body: Vec<u8>,
    },
}

/// One HTTP/2 connection to a server, from the client side.
pub struct H2Connection {
    /// Frames for the server, oldest first.
    out: Vec<u8>,
    /// The streams from this ID on have their frames in `out` still. 0 until `output` first hands
    /// `out` over, which until then starts with the connection preface.
    unsent_from: u32,
    dec: Decoder,
    /// The last header block decoded, kept so decoding allocates nothing.
    fields: Fields,
    /// The ID the next stream opens with. Every odd ID below it was opened.
    next_id: u32,
    peer_settings_seen: bool,
    /// The server sent GOAWAY, so no stream opens any more.
    going_away: bool,
    /// How many streams the server lets this side have open.
    max_streams: u32,
    /// What this side may send in DATA: on the connection, and on a stream it opens.
    send_window: i64,
    stream_window: i64,
    /// The requests whose responses have not ended, in stream order.
    open: Vec<Open>,
    /// Connection window the server's DATA took that this side has not returned.
    owed: u32,
    /// PINGs sent. Each carries its count, so an acknowledgement names the one it answers.
    pings: u64,
    /// The last PING has not been acknowledged.
    awaiting_ping: bool,
}

impl Default for H2Connection {
    fn default() -> Self {
        Self::new()
    }
}

impl H2Connection {
    /// Queues the preface and SETTINGS. Server push is disabled: this client does not handle it,
    /// and a push it did not disable is a protocol error that drops the connection. The header list
    /// cap is advertised too, so the server does not send oversized headers.
    pub fn new() -> Self {
        let mut settings_payload = [0u8; 12];
        settings_payload[..2].copy_from_slice(&settings::ENABLE_PUSH.to_be_bytes());
        settings_payload[6..8].copy_from_slice(&settings::MAX_HEADER_LIST_SIZE.to_be_bytes());
        settings_payload[8..].copy_from_slice(&(MAX_RESPONSE_HEADERS as u32).to_be_bytes());
        let mut out = PREFACE.to_vec();
        write_frame(&mut out, frame_type::SETTINGS, 0, 0, &settings_payload);
        H2Connection {
            out,
            unsent_from: 0,
            dec: Decoder::new(4096),
            fields: Fields::default(),
            next_id: 1,
            peer_settings_seen: false,
            going_away: false,
            max_streams: STREAMS_BEFORE_SETTINGS,
            send_window: i64::from(INITIAL_WINDOW),
            stream_window: i64::from(INITIAL_WINDOW),
            open: Vec::new(),
            owed: 0,
            pings: 0,
            awaiting_ping: false,
        }
    }

    /// Whether a request with a body of `len` bytes can open a stream now: the server has not sent
    /// GOAWAY, stream IDs remain, the server's stream limit has room, and the body fits the window
    /// on the connection and on a new stream.
    pub fn can_send(&self, len: usize) -> bool {
        let len = i64::try_from(len).unwrap_or(i64::MAX);
        !self.going_away
            && self.next_id <= MAX_STREAM_ID
            && self.open.len() < usize::try_from(self.max_streams).unwrap_or(usize::MAX)
            && len <= self.send_window
            && len <= self.stream_window
    }

    pub fn is_going_away(&self) -> bool {
        self.going_away
    }

    /// POSTs DNS `query` to `path`, with DNS ID 0 as RFC 8484 asks so caches can share answers.
    /// Returns the stream. `H2Error::Refused` when `can_send` is false.
    pub fn query(&mut self, authority: &str, path: &str, query: &[u8]) -> Result<u32, H2Error> {
        let (stream, body_at) = self.open_stream(authority, path, Some(query), DNS)?;
        if let Some(id) = self.out.get_mut(body_at..body_at + 2) {
            id.fill(0);
        }
        Ok(stream)
    }

    /// POSTs `body`, or GETs without one.
    pub(super) fn request(
        &mut self,
        authority: &str,
        path: &str,
        body: Option<&[u8]>,
        payload: Payload,
    ) -> Result<u32, H2Error> {
        self.open_stream(authority, path, body, payload)
            .map(|(stream, _)| stream)
    }

    /// Queues a request's HEADERS and DATA, after the window owed. Returns the stream and where the
    /// body starts in the output.
    fn open_stream(
        &mut self,
        authority: &str,
        path: &str,
        body: Option<&[u8]>,
        payload: Payload,
    ) -> Result<(u32, usize), H2Error> {
        let len = body.map_or(0, <[u8]>::len);
        if !self.can_send(len) {
            return Err(H2Error::Refused);
        }
        let (id, owed, start) = (self.next_id, self.owed, self.out.len());
        self.return_window();
        let block_at = self.out.len() + FRAME_HEADER_LEN;
        self.out.resize(block_at, 0);
        let method = if body.is_some() { "POST" } else { "GET" };
        let fields = [
            (":method", method),
            (":scheme", "https"),
            (":authority", authority),
            (":path", path),
        ];
        for (name, value) in fields {
            encode_field(&mut self.out, name, value);
        }
        if let Some(media_type) = payload.response_type {
            encode_field(&mut self.out, "accept", media_type);
        }
        if let (Some(media_type), Some(body)) = (payload.request_type, body) {
            encode_field(&mut self.out, "content-type", media_type);
            let length = StackStr::<20>::new(body.len());
            encode_field(&mut self.out, "content-length", length.as_str());
        }
        let block = self.out.len() - block_at;
        // Past one frame the block would need CONTINUATION, which this side does not send.
        if block > DEFAULT_MAX_FRAME {
            self.out.truncate(start);
            self.owed = owed;
            return Err(H2Error::Protocol);
        }
        let end = if body.is_some() { 0 } else { flags::END_STREAM };
        let head = FrameHeader::new(
            frame_type::HEADERS,
            flags::END_HEADERS | end,
            id,
            block as u32,
        );
        self.out[block_at - FRAME_HEADER_LEN..block_at].copy_from_slice(&head.encode());
        let body_at = self.out.len() + FRAME_HEADER_LEN;
        match body {
            None => {}
            Some([]) => write_frame(&mut self.out, frame_type::DATA, flags::END_STREAM, id, &[]),
            Some(body) => {
                let mut chunks = body.chunks(DEFAULT_MAX_FRAME).peekable();
                while let Some(chunk) = chunks.next() {
                    let end = if chunks.peek().is_none() {
                        flags::END_STREAM
                    } else {
                        0
                    };
                    write_frame(&mut self.out, frame_type::DATA, end, id, chunk);
                }
            }
        }
        self.next_id = id + 2;
        self.send_window -= len as i64;
        self.open.push(Open {
            id,
            payload,
            phase: Phase::Head,
        });
        Ok((id, body_at))
    }

    /// Sends a PING, whose acknowledgement shows the server is there. Sent ahead of a request, it
    /// is acknowledged before the server works on the request, however long that takes.
    pub fn ping(&mut self) {
        self.pings = self.pings.wrapping_add(1);
        write_frame(
            &mut self.out,
            frame_type::PING,
            0,
            0,
            &self.pings.to_be_bytes(),
        );
        self.awaiting_ping = true;
    }

    /// Whether the last PING `ping` sent waits for its acknowledgement.
    pub fn awaits_ping(&self) -> bool {
        self.awaiting_ping
    }

    /// Stops waiting on `stream`. A request still in the output is taken out, so the server never
    /// sees it. One sent is reset, so the server stops sending on it, and what the server sent
    /// before the reset reaches it is dropped.
    pub fn cancel(&mut self, stream: u32) {
        let Ok(at) = self.open.binary_search_by_key(&stream, |open| open.id) else {
            return;
        };
        self.open.remove(at);
        if stream >= self.unsent_from {
            self.unqueue(stream);
        } else {
            self.reset(stream);
        }
    }

    /// Takes the frames of `stream`, which `output` has not handed over, out of `out`, and gives
    /// back the window its body took. Skipping its ID is allowed: a later stream opening closes the
    /// idle ones below it.
    fn unqueue(&mut self, stream: u32) {
        let mut at = if self.unsent_from == 0 {
            PREFACE.len()
        } else {
            0
        };
        while let Some(frame) = self.out.get(at..).and_then(FrameHeader::parse) {
            let end = at + FRAME_HEADER_LEN + frame.length as usize;
            if frame.stream_id != stream {
                at = end;
                continue;
            }
            if frame.frame_type == frame_type::DATA {
                self.send_window += i64::from(frame.length);
            }
            self.out.drain(at..end);
        }
    }

    /// The frames to send, oldest first. The caller sends them and clears the buffer; a send that
    /// fails leaves the connection unusable. A request handed over can then only be reset. The
    /// window owed for the server's DATA goes with any frame, and at once while a response is
    /// awaited, which the server may need it to finish. Otherwise it waits for the next request,
    /// the first thing the server would spend it on.
    pub fn output(&mut self) -> &mut Vec<u8> {
        if !self.open.is_empty() || !self.out.is_empty() {
            self.return_window();
        }
        self.unsent_from = self.next_id;
        &mut self.out
    }

    /// Takes each whole frame at the front of `bytes`, as `receive` does, and leaves the part of a
    /// frame still arriving.
    pub fn receive_bytes(
        &mut self,
        bytes: &mut Vec<u8>,
        mut each: impl FnMut(u32, H2Response),
    ) -> Result<(), H2Error> {
        let mut taken = 0;
        let received = loop {
            let Some(header) = bytes.get(taken..).and_then(FrameHeader::parse) else {
                break Ok(());
            };
            let len = match payload_len(&header) {
                Ok(len) => len,
                Err(error) => break Err(error),
            };
            let start = taken + FRAME_HEADER_LEN;
            let Some(payload) = bytes.get(start..start + len) else {
                break Ok(());
            };
            if let Err(error) = self.receive(header, payload, &mut each) {
                break Err(error);
            }
            taken = start + len;
        };
        bytes.drain(..taken);
        received
    }

    /// Takes one frame the server sent, and hands each response it ends to `each` with its stream.
    /// An error means the server broke the protocol and the connection must go.
    pub fn receive(
        &mut self,
        header: FrameHeader,
        payload: &[u8],
        mut each: impl FnMut(u32, H2Response),
    ) -> Result<(), H2Error> {
        if !self.peer_settings_seen {
            if header.frame_type != frame_type::SETTINGS || header.has_flag(flags::ACK) {
                return Err(H2Error::Protocol);
            }
            self.peer_settings_seen = true;
        }
        match header.frame_type {
            frame_type::SETTINGS => self.settings(header, payload),
            frame_type::PING => self.ping_frame(header, payload),
            frame_type::GOAWAY => self.goaway(header, payload, &mut each),
            frame_type::RST_STREAM => self.rst_stream(header, payload, &mut each),
            frame_type::WINDOW_UPDATE => self.window_update(header, payload),
            frame_type::PRIORITY if header.stream_id == 0 || payload.len() != 5 => {
                Err(H2Error::Protocol)
            }
            frame_type::HEADERS => self.headers(header, payload, &mut each),
            frame_type::DATA => self.data(header, payload, &mut each),
            frame_type::PUSH_PROMISE | frame_type::CONTINUATION => Err(H2Error::Protocol),
            _ => Ok(()),
        }
    }

    fn settings(&mut self, header: FrameHeader, payload: &[u8]) -> Result<(), H2Error> {
        if header.stream_id != 0 {
            return Err(H2Error::Protocol);
        }
        if header.has_flag(flags::ACK) {
            return if payload.is_empty() {
                Ok(())
            } else {
                Err(H2Error::Protocol)
            };
        }
        if payload.len() % 6 != 0 {
            return Err(H2Error::Protocol);
        }
        for setting in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([setting[0], setting[1]]);
            let value = u32::from_be_bytes([setting[2], setting[3], setting[4], setting[5]]);
            match id {
                settings::ENABLE_PUSH if value != 0 => return Err(H2Error::Protocol),
                settings::INITIAL_WINDOW_SIZE if i64::from(value) > MAX_WINDOW => {
                    return Err(H2Error::Protocol)
                }
                settings::INITIAL_WINDOW_SIZE => self.stream_window = i64::from(value),
                settings::MAX_FRAME_SIZE if !(16_384..=16_777_215).contains(&value) => {
                    return Err(H2Error::Protocol)
                }
                settings::MAX_CONCURRENT_STREAMS => self.max_streams = value,
                _ => {}
            }
        }
        write_frame(&mut self.out, frame_type::SETTINGS, flags::ACK, 0, &[]);
        Ok(())
    }

    fn ping_frame(&mut self, header: FrameHeader, payload: &[u8]) -> Result<(), H2Error> {
        let Ok(token) = <[u8; 8]>::try_from(payload) else {
            return Err(H2Error::Protocol);
        };
        if header.stream_id != 0 {
            return Err(H2Error::Protocol);
        }
        if !header.has_flag(flags::ACK) {
            write_frame(&mut self.out, frame_type::PING, flags::ACK, 0, &token);
        } else if token == self.pings.to_be_bytes() {
            self.awaiting_ping = false;
        }
        Ok(())
    }

    /// RFC 9113: the server answers the streams up to the one it names and processed none after
    /// it. Either way the connection opens no more.
    fn goaway(
        &mut self,
        header: FrameHeader,
        payload: &[u8],
        each: &mut impl FnMut(u32, H2Response),
    ) -> Result<(), H2Error> {
        let Some(&last) = payload.first_chunk::<4>().filter(|_| payload.len() >= 8) else {
            return Err(H2Error::Protocol);
        };
        if header.stream_id != 0 {
            return Err(H2Error::Protocol);
        }
        let last = u32::from_be_bytes(last) & MAX_STREAM_ID;
        self.going_away = true;
        let answered = self.open.partition_point(|open| open.id <= last);
        for open in self.open.drain(answered..) {
            each(open.id, H2Response::Refused);
        }
        Ok(())
    }

    fn rst_stream(
        &mut self,
        header: FrameHeader,
        payload: &[u8],
        each: &mut impl FnMut(u32, H2Response),
    ) -> Result<(), H2Error> {
        let Ok(code) = <[u8; 4]>::try_from(payload) else {
            return Err(H2Error::Protocol);
        };
        let Some(at) = self.find(header.stream_id)? else {
            return Ok(());
        };
        self.open.remove(at);
        let response = if u32::from_be_bytes(code) == error_code::REFUSED_STREAM {
            H2Response::Refused
        } else {
            H2Response::Reset
        };
        each(header.stream_id, response);
        Ok(())
    }

    /// Only the connection's window matters to this side: each request sends its whole body when it
    /// opens its stream.
    fn window_update(&mut self, header: FrameHeader, payload: &[u8]) -> Result<(), H2Error> {
        let Ok(increment) = <[u8; 4]>::try_from(payload) else {
            return Err(H2Error::Protocol);
        };
        let increment = u32::from_be_bytes(increment) & 0x7fff_ffff;
        if increment == 0 {
            return Err(H2Error::Protocol);
        }
        if header.stream_id != 0 {
            return self.find(header.stream_id).map(drop);
        }
        self.send_window += i64::from(increment);
        if self.send_window > MAX_WINDOW {
            return Err(H2Error::Protocol);
        }
        Ok(())
    }

    fn headers(
        &mut self,
        header: FrameHeader,
        payload: &[u8],
        each: &mut impl FnMut(u32, H2Response),
    ) -> Result<(), H2Error> {
        if !header.has_flag(flags::END_HEADERS) {
            return Err(H2Error::Protocol);
        }
        let block = strip_headers(payload, header.flags)?;
        // Decoded even for a stream no longer awaited: the block may add to the HPACK dynamic table
        // that the server's later blocks refer to.
        self.dec
            .decode(block, &mut self.fields)
            .ok_or(H2Error::Protocol)?;
        let id = header.stream_id;
        let Some(at) = self.find(id)? else {
            return Ok(());
        };
        let end_stream = header.has_flag(flags::END_STREAM);
        let open = &mut self.open[at];
        let payload = open.payload;
        let response = match &mut open.phase {
            // HEADERS after the final response are trailers, and trailers end the stream.
            Phase::Body { length, age, body } => {
                if !end_stream || !valid_trailer_section(&self.fields) {
                    return Err(H2Error::Protocol);
                }
                H2Response::Body {
                    body: complete_body(std::mem::take(body), *length)?,
                    age: *age,
                }
            }
            Phase::Head => {
                let head = response_metadata(&self.fields, payload).ok_or(H2Error::Protocol)?;
                match head.status {
                    // An interim response only delays the final one: it has no body and does not
                    // end the stream.
                    100..=199 if end_stream => return Err(H2Error::Protocol),
                    100..=199 => return Ok(()),
                    200 if end_stream => H2Response::Body {
                        body: complete_body(Vec::new(), head.length)?,
                        age: head.age,
                    },
                    200 => {
                        open.phase = Phase::Body {
                            length: head.length,
                            age: head.age,
                            body: Vec::new(),
                        };
                        return Ok(());
                    }
                    status => H2Response::Status(status),
                }
            }
        };
        self.open.remove(at);
        // The body of an error status is not read. A stream the server ended is closed already.
        if matches!(response, H2Response::Status(_)) && !end_stream {
            self.reset(id);
        }
        each(id, response);
        Ok(())
    }

    fn data(
        &mut self,
        header: FrameHeader,
        payload: &[u8],
        each: &mut impl FnMut(u32, H2Response),
    ) -> Result<(), H2Error> {
        // The whole payload takes window, padding too. A server that takes more than this side
        // gave breaks flow control.
        let used = payload.len() as u32;
        self.owed += used;
        if self.owed > INITIAL_WINDOW {
            return Err(H2Error::Protocol);
        }
        let id = header.stream_id;
        let Some(at) = self.find(id)? else {
            return Ok(());
        };
        let open = &mut self.open[at];
        let Phase::Body { length, age, body } = &mut open.phase else {
            return Err(H2Error::Protocol);
        };
        let data = strip_padding(payload, header.flags)?;
        if body.len().saturating_add(data.len()) > open.payload.max_body {
            return Err(H2Error::Protocol);
        }
        body.extend_from_slice(data);
        if !header.has_flag(flags::END_STREAM) {
            // The stream needs its window back to finish.
            if used > 0 {
                write_frame(
                    &mut self.out,
                    frame_type::WINDOW_UPDATE,
                    0,
                    id,
                    &used.to_be_bytes(),
                );
            }
            return Ok(());
        }
        let response = H2Response::Body {
            body: complete_body(std::mem::take(body), *length)?,
            age: *age,
        };
        self.open.remove(at);
        each(id, response);
        Ok(())
    }

    /// Where `stream` is among the open streams. None for a stream this side opened and no longer
    /// awaits: the server may have sent on it before it learned so, and those frames are dropped.
    /// A stream this side never opened breaks the protocol.
    fn find(&self, stream: u32) -> Result<Option<usize>, H2Error> {
        match self.open.binary_search_by_key(&stream, |open| open.id) {
            Ok(at) => Ok(Some(at)),
            Err(_) if stream % 2 == 1 && stream < self.next_id => Ok(None),
            Err(_) => Err(H2Error::Protocol),
        }
    }

    fn reset(&mut self, stream: u32) {
        let cancel = error_code::CANCEL.to_be_bytes();
        write_frame(&mut self.out, frame_type::RST_STREAM, 0, stream, &cancel);
    }

    fn return_window(&mut self) {
        if self.owed > 0 {
            let owed = self.owed.to_be_bytes();
            write_frame(&mut self.out, frame_type::WINDOW_UPDATE, 0, 0, &owed);
            self.owed = 0;
        }
    }
}

#[cfg(test)]
mod tests;
