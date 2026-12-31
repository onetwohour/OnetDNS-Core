use std::sync::Arc;

use onetdns_core::memory::{Budget, Buffer, Holder, Share};

use crate::frame::{
    error_code, flags, frame_type, settings, write_frame, FrameHeader, DEFAULT_MAX_FRAME,
    FRAME_HEADER_LEN, PREFACE,
};
use crate::hpack::{encode_field, Decoder};
use crate::server::{StackStr, MAX_DNS_MESSAGE};
use crate::wire::{payload_len, strip_headers, strip_padding};
use crate::{valid_trailer_field, Fields, H2Error, ObliviousMedia, ResponseHead};

#[derive(Clone, Copy)]
pub(super) struct Payload {
    request_type: Option<&'static str>,
    response_type: Option<&'static str>,
    max_body: Option<usize>,
}

const DNS: Payload = Payload {
    request_type: Some("application/dns-message"),
    response_type: Some("application/dns-message"),
    max_body: Some(MAX_DNS_MESSAGE),
};

const ODOH: Payload = Payload {
    request_type: Some(crate::server::ODOH_MEDIA_TYPE),
    response_type: Some(crate::server::ODOH_MEDIA_TYPE),
    max_body: Some(crate::server::MAX_ODOH_MESSAGE),
};

const OHTTP: Payload = Payload {
    request_type: Some(crate::server::OHTTP_REQUEST_MEDIA_TYPE),
    response_type: Some(crate::server::OHTTP_RESPONSE_MEDIA_TYPE),
    max_body: None,
};

pub(super) const KEY_CONFIGS: Payload = Payload {
    request_type: None,
    response_type: None,
    max_body: None,
};

impl From<ObliviousMedia> for Payload {
    fn from(media: ObliviousMedia) -> Self {
        match media {
            ObliviousMedia::Odoh => ODOH,
            ObliviousMedia::Ohttp => OHTTP,
        }
    }
}

/// Never raised, so the server can have no more than this outstanding.
const INITIAL_WINDOW: u32 = 65_535;

const MAX_WINDOW: i64 = 0x7fff_ffff;

const MAX_STREAM_ID: u32 = 0x7fff_ffff;

/// RFC 9113 recommends that a server allow at least this many.
const STREAMS_BEFORE_SETTINGS: u32 = 100;

fn final_status(head: &ResponseHead, payload: Payload) -> Option<u16> {
    let status = head.status()?;
    let within = |max| head.length().is_none_or(|length| length <= max);
    let fits = head.typed() && payload.max_body.is_none_or(within);
    (status != 200 || fits).then_some(status)
}

fn complete(body: Vec<u8>, length: Option<usize>, age: u32) -> Result<H2Response, H2Error> {
    if length.is_some_and(|length| length != body.len()) {
        return Err(H2Error::Protocol);
    }
    Ok(H2Response::Body { body, age })
}

#[derive(Debug, PartialEq, Eq)]
pub enum H2Response {
    Body {
        body: Vec<u8>,
        age: u32,
    },
    Status(u16),
    NoRoom,
    Reset,
    /// Sending the request again on another connection is safe.
    Refused,
}

struct Open {
    id: u32,
    payload: Payload,
    phase: Phase,
}

enum Phase {
    Head,
    Body {
        length: Option<usize>,
        age: u32,
        held: Option<Buffer>,
    },
}

pub struct H2Connection {
    out: Vec<u8>,
    unsent_from: u32,
    dec: Decoder,
    fields: Fields,
    next_id: u32,
    peer_settings_seen: bool,
    going_away: bool,
    max_streams: u32,
    send_window: i64,
    stream_window: i64,
    open: Vec<Open>,
    owed: u32,
    /// Each PING carries its count, so an acknowledgement names the one it answers.
    pings: u64,
    awaiting_ping: bool,
    budget: Arc<Budget>,
}

impl Default for H2Connection {
    fn default() -> Self {
        Self::new()
    }
}

impl H2Connection {
    pub fn new() -> Self {
        let mut settings_payload = [0u8; 12];
        settings_payload[..2].copy_from_slice(&settings::ENABLE_PUSH.to_be_bytes());
        settings_payload[6..8].copy_from_slice(&settings::HEADER_TABLE_SIZE.to_be_bytes());
        let mut out = PREFACE.to_vec();
        write_frame(&mut out, frame_type::SETTINGS, 0, 0, &settings_payload);
        H2Connection {
            out,
            unsent_from: 0,
            dec: Decoder::new(0),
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
            budget: Holder::UpstreamResponses.budget().clone(),
        }
    }

    pub fn can_send(&self, len: usize) -> bool {
        let len = i64::try_from(len).unwrap_or(i64::MAX);
        !self.going_away
            && self.next_id <= MAX_STREAM_ID
            && self.open.len() < usize::try_from(self.max_streams).unwrap_or(usize::MAX)
            && len <= self.send_window
            && len <= self.stream_window
    }

    pub(crate) fn rest(&mut self) {
        self.out.shrink_to_fit();
        self.fields = Fields::default();
    }

    pub fn is_going_away(&self) -> bool {
        self.going_away
    }

    /// RFC 8484: DNS ID 0, so that caches can share answers.
    pub fn query(&mut self, authority: &str, path: &str, query: &[u8]) -> Result<u32, H2Error> {
        let (stream, body_at) = self.open_stream(authority, path, Some(query), DNS)?;
        if let Some(id) = self.out.get_mut(body_at..body_at + 2) {
            id.fill(0);
        }
        Ok(stream)
    }

    pub fn oblivious(
        &mut self,
        authority: &str,
        path: &str,
        message: &[u8],
        media: ObliviousMedia,
    ) -> Result<u32, H2Error> {
        self.request(authority, path, Some(message), media.into())
    }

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

    pub fn awaits_ping(&self) -> bool {
        self.awaiting_ping
    }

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

    /// RFC 9113: opening a later stream closes the idle ones below it.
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

    /// The owed window goes at once only while a response is awaited, which may need it.
    pub fn output(&mut self) -> &mut Vec<u8> {
        if !self.open.is_empty() || !self.out.is_empty() {
            self.return_window();
        }
        self.unsent_from = self.next_id;
        &mut self.out
    }

    pub fn receive_bytes(
        &mut self,
        bytes: &[u8],
        mut each: impl FnMut(u32, H2Response),
    ) -> Result<usize, H2Error> {
        let mut taken = 0;
        while let Some(header) = FrameHeader::parse(&bytes[taken..]) {
            let start = taken + FRAME_HEADER_LEN;
            let end = start + payload_len(&header)?;
            let Some(payload) = bytes.get(start..end) else {
                break;
            };
            self.receive(header, payload, &mut each)?;
            taken = end;
        }
        Ok(taken)
    }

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

    /// RFC 9113: nothing after the stream it names was processed.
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

    /// Each request sends its whole body when it opens its stream.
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
        let id = header.stream_id;
        let Some(at) = self.find(id)? else {
            let decoded = self.dec.decode_each(block, &mut self.fields, |_, _| true);
            return decoded.map(drop).ok_or(H2Error::Protocol);
        };
        let end_stream = header.has_flag(flags::END_STREAM);
        let open = &mut self.open[at];
        let payload = open.payload;
        let response = match &mut open.phase {
            // HEADERS after the final response are trailers, and trailers end the stream.
            Phase::Body { length, age, held } => {
                let valid = self
                    .dec
                    .decode_each(block, &mut self.fields, valid_trailer_field);
                if !end_stream || valid != Some(true) {
                    return Err(H2Error::Protocol);
                }
                let body = held
                    .take()
                    .map_or_else(Vec::new, |held| held.into_parts().0);
                complete(body, *length, *age)?
            }
            Phase::Head => {
                let mut head = ResponseHead::new(payload.response_type);
                let valid = self
                    .dec
                    .decode_each(block, &mut self.fields, |name, value| {
                        head.field(name, value)
                    });
                let status = final_status(&head, payload)
                    .filter(|_| valid == Some(true))
                    .ok_or(H2Error::Protocol)?;
                match status {
                    // An interim response has no body and does not end the stream.
                    100..=199 if end_stream => return Err(H2Error::Protocol),
                    100..=199 => return Ok(()),
                    200 if end_stream => complete(Vec::new(), head.length(), head.age())?,
                    200 => {
                        open.phase = Phase::Body {
                            length: head.length(),
                            age: head.age(),
                            held: None,
                        };
                        return Ok(());
                    }
                    status => H2Response::Status(status),
                }
            }
        };
        self.open.remove(at);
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
        // Padding takes window too.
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
        let Phase::Body { length, age, held } = &mut open.phase else {
            return Err(H2Error::Protocol);
        };
        let data = strip_padding(payload, header.flags)?;
        let limit = length.or(open.payload.max_body).unwrap_or(usize::MAX);
        if data.len() > limit - held.as_ref().map_or(0, |held| held.len()) {
            return Err(H2Error::Protocol);
        }
        let ended = header.has_flag(flags::END_STREAM);
        let response = if ended && held.is_none() {
            complete(data.to_vec(), *length, *age)?
        } else {
            let mut body = held
                .take()
                .unwrap_or_else(|| Buffer::new(Share::new(self.budget.clone())));
            if !body.extend(data, limit) {
                H2Response::NoRoom
            } else if ended {
                complete(body.into_parts().0, *length, *age)?
            } else {
                *held = Some(body);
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
        };
        self.open.remove(at);
        if !ended {
            self.reset(id);
        }
        each(id, response);
        Ok(())
    }

    /// The server may have sent before it learned of a reset, so those frames are dropped.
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
#[path = "../../tests/unit/client/connection.rs"]
mod tests;
