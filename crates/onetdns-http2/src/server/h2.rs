//! HTTP/2 connections (RFC 9113): frames, flow control, stream and buffer limits, and graceful
//! shutdown.

mod requests;
mod streams;

use std::borrow::Cow;
use std::cell::Cell;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use onetdns_core::memory::{Holder, Share};

use self::requests::Arriving;
use self::streams::{
    Awaited, Outgoing, ResetStreams, Stage, Stream, Streams, INITIAL_WINDOW, MAX_H2_STREAMS,
};
use super::headers::request_head;
use super::site::{ask, ask_web, is_for_web, target_to_keep, Need, Pace, Reply, Site};
use super::web::relayed;
use super::{
    field_pairs, AppResponse, Content, DohCacheControl, StackStr, ALLOWED_METHODS, MAX_DNS_MESSAGE,
    STATUS_BAD_REQUEST, STATUS_METHOD_NOT_ALLOWED,
};
use crate::fields::Fields;
use crate::frame::{
    error_code, flags, frame_type, settings, write_frame, write_frame_with, FrameHeader,
    DEFAULT_MAX_FRAME, FRAME_HEADER_LEN, PREFACE,
};
use crate::hpack::{self, Decoder};
use crate::wire::{payload_len, strip_headers, strip_padding};
use crate::{valid_trailer_field, H2Error};

/// The highest stream ID, named by the GOAWAY that announces a shutdown before the last stream is
/// known.
const MAX_STREAM_ID: u32 = 0x7fff_ffff;
/// Sent with that GOAWAY. Its acknowledgement comes after every stream the client opened before it
/// read the GOAWAY.
const DRAIN_PING: [u8; 8] = *b"draining";

/// Whether the connection goes on to the next frame, or what it needs first.
type Flow = Result<ControlFlow<Need>, H2Error>;

const GO_ON: Flow = Ok(ControlFlow::Continue(()));

/// The requests a connection serves and the state it keeps between frames.
pub struct H2 {
    pace: Pace,
    /// Bytes that moved since `pace` was last told.
    moved: usize,
    /// A request ended since then, unless it was refused.
    ended: bool,
    /// The client's preface has come.
    greeted: bool,
    settings_seen: bool,
    /// The listener has stopped.
    stopping: bool,
    /// Takes no more streams, and owes the client no GOAWAY that says so: either side has sent one,
    /// or the connection ends without.
    parted: bool,
    dec: Decoder,
    /// Pays for what `streams` keep of requests and answers, and for the block in `continued`.
    paid: Share,
    streams: Streams,
    /// The stream whose query waits for room.
    stalled: Option<u32>,
    continued: Option<Continued>,
    resets: ResetStreams,
    last_client_stream: u32,
    /// How much DATA came since the last WINDOW_UPDATE for the connection.
    received: u32,
    send_window: i32,
    peer_initial_window: i32,
    peer_max_frame: usize,
}

/// A header block that CONTINUATION frames have yet to finish.
struct Continued {
    stream: u32,
    /// Whether nothing follows it on its stream.
    ended: bool,
    block: Vec<u8>,
}

impl H2 {
    /// `patience` is the time to send or take the largest DNS message in.
    pub fn new(patience: Duration) -> Self {
        Self::paid_by(Share::new(Holder::DohRequests.budget().clone()), patience)
    }

    fn paid_by(paid: Share, patience: Duration) -> Self {
        Self {
            pace: Pace::new(patience),
            moved: 0,
            ended: false,
            greeted: false,
            settings_seen: false,
            stopping: false,
            parted: false,
            dec: Decoder::new(4096),
            paid,
            streams: Streams::default(),
            stalled: None,
            continued: None,
            resets: ResetStreams::default(),
            last_client_stream: 0,
            received: 0,
            send_window: INITIAL_WINDOW,
            peer_initial_window: INITIAL_WINDOW,
            peer_max_frame: DEFAULT_MAX_FRAME,
        }
    }

    /// When what the client has begun to send, or is to take, must be whole.
    pub fn deadline(&self) -> Option<Instant> {
        self.pace.by()
    }

    /// The memory it holds beside what the budget for DoH requests pays for.
    pub fn held(&self) -> usize {
        self.dec.retained_bytes() + self.streams.held() + self.resets.held()
    }

    /// Returns how much of `input` it used. The connection ends on an error too, once `out` has
    /// gone.
    pub fn receive(
        &mut self,
        input: &[u8],
        site: &mut impl Site,
        now: Instant,
        out: &mut Vec<u8>,
    ) -> Result<(usize, Need), H2Error> {
        let mut used = 0;
        let need = self.go_on(input, &mut used, site, out);
        // A GOAWAY after an error, or in place of an answer, would say nothing of either.
        self.parted |= matches!(need, Err(_) | Ok(Need::End));
        let need = need?;
        let moved = std::mem::take(&mut self.moved) + used;
        let ended = std::mem::take(&mut self.ended);
        if used == input.len() && !self.waits() {
            self.pace.rest();
        } else if ended {
            self.pace.begin(now);
        } else {
            self.pace.moved(moved, now);
        }
        Ok((used, need))
    }

    /// The answer to a request the site said would come later, empty to end that request alone,
    /// unanswered. False once the connection carries no more.
    pub fn answer(
        &mut self,
        id: u32,
        wire: &[u8],
        max_age: fn(&[u8]) -> u32,
        out: &mut Vec<u8>,
    ) -> bool {
        if let Some((stream, awaited)) = self.streams.take_asked(id) {
            let response = match awaited {
                _ if wire.is_empty() => AppResponse::Reset,
                Awaited::Http => relayed(wire),
                Awaited::Dns => AppResponse::Dns {
                    wire,
                    max_age: max_age(wire),
                },
            };
            self.respond(out, stream, response, false);
            if self.streams.wait_for_client() && self.pace.by().is_none() {
                self.pace.begin(Instant::now());
            }
        }
        !self.is_over()
    }

    /// Starts the graceful shutdown of RFC 9113: a GOAWAY naming the highest stream ID and a PING.
    /// Streams the client opened before it read that GOAWAY arrive before the PING acknowledgement,
    /// and are taken. The acknowledgement brings a second GOAWAY naming the last stream taken;
    /// later streams are refused, and the connection ends once the streams it took are answered.
    pub fn stop(&mut self, out: &mut Vec<u8>) {
        self.stopping = true;
        if self.greeted && !self.parted {
            write_goaway(out, MAX_STREAM_ID, error_code::NO_ERROR);
            write_frame(out, frame_type::PING, 0, 0, &DRAIN_PING);
        }
    }

    /// Tells the client which requests were not taken, so it can send them elsewhere.
    pub fn close(&mut self, out: &mut Vec<u8>) {
        if self.greeted && !self.parted {
            self.part(out, error_code::NO_ERROR);
        }
    }

    /// Whether something the client is to send or take is unfinished.
    fn waits(&self) -> bool {
        self.continued.is_some() || self.streams.wait_for_client()
    }

    fn is_over(&self) -> bool {
        self.parted && self.streams.is_empty()
    }

    fn part(&mut self, out: &mut Vec<u8>, code: u32) {
        write_goaway(out, self.last_client_stream, code);
        self.parted = true;
    }

    fn go_on(
        &mut self,
        input: &[u8],
        used: &mut usize,
        site: &mut impl Site,
        out: &mut Vec<u8>,
    ) -> Result<Need, H2Error> {
        if !self.greeted {
            if !input.starts_with(PREFACE) {
                let begun = PREFACE.starts_with(input);
                return begun.then_some(Need::Input).ok_or(H2Error::Protocol);
            }
            *used = PREFACE.len();
            self.greeted = true;
            let mut payload = [0u8; 12];
            payload[..2].copy_from_slice(&settings::MAX_CONCURRENT_STREAMS.to_be_bytes());
            payload[2..6].copy_from_slice(&(MAX_H2_STREAMS as u32).to_be_bytes());
            // ENABLE_PUSH is 0.
            payload[6..8].copy_from_slice(&settings::ENABLE_PUSH.to_be_bytes());
            write_frame(out, frame_type::SETTINGS, 0, 0, &payload);
            if self.stopping {
                self.stop(out);
            }
        }
        if let Some(id) = self.stalled.take() {
            if let ControlFlow::Break(need) = self.finish(site, out, id, Ok(&[]))? {
                return Ok(need);
            }
        }
        loop {
            if self.is_over() {
                return Ok(Need::End);
            }
            if out.len() >= MAX_DNS_MESSAGE {
                return Ok(Need::Output);
            }
            let rest = &input[*used..];
            let Some(h) = FrameHeader::parse(rest) else {
                return Ok(Need::Input);
            };
            let whole = FRAME_HEADER_LEN + payload_len(&h)?;
            let Some(payload) = rest.get(FRAME_HEADER_LEN..whole) else {
                return Ok(Need::Input);
            };
            *used += whole;
            if !self.settings_seen {
                if h.frame_type != frame_type::SETTINGS || h.has_flag(flags::ACK) {
                    return Err(H2Error::Protocol);
                }
                self.settings_seen = true;
            }
            // Nothing may come between the frames of a header block.
            let continues = (h.frame_type == frame_type::CONTINUATION).then_some(h.stream_id);
            if self.continued.as_ref().map(|begun| begun.stream) != continues {
                return Err(H2Error::Protocol);
            }
            if let ControlFlow::Break(need) = self.frame(site, out, h, payload)? {
                return Ok(need);
            }
        }
    }

    fn frame(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        h: FrameHeader,
        payload: &[u8],
    ) -> Flow {
        match h.frame_type {
            frame_type::SETTINGS if !h.has_flag(flags::ACK) => {
                if h.stream_id != 0 || payload.len() % 6 != 0 {
                    return Err(H2Error::Protocol);
                }
                self.apply_settings(payload)?;
                write_frame(out, frame_type::SETTINGS, flags::ACK, 0, &[]);
                self.flush(out);
            }
            frame_type::SETTINGS if (h.stream_id != 0 || !payload.is_empty()) => {
                return Err(H2Error::Protocol);
            }
            frame_type::PING if !h.has_flag(flags::ACK) => {
                if h.stream_id != 0 || payload.len() != 8 {
                    return Err(H2Error::Protocol);
                }
                write_frame(out, frame_type::PING, flags::ACK, 0, payload);
            }
            frame_type::PING if (h.stream_id != 0 || payload.len() != 8) => {
                return Err(H2Error::Protocol);
            }
            frame_type::PING if self.stopping && !self.parted && payload == DRAIN_PING => {
                self.part(out, error_code::NO_ERROR);
            }
            frame_type::GOAWAY => {
                if h.stream_id != 0 || payload.len() < 8 {
                    return Err(H2Error::Protocol);
                }
                self.parted = true;
            }
            frame_type::RST_STREAM => {
                self.opened(h.stream_id)?;
                if payload.len() != 4 {
                    return Err(H2Error::Protocol);
                }
                self.close_stream(h.stream_id);
            }
            frame_type::WINDOW_UPDATE => self.window_update(out, h, payload)?,
            frame_type::PRIORITY if (h.stream_id == 0 || payload.len() != 5) => {
                return Err(H2Error::Protocol);
            }
            frame_type::PUSH_PROMISE => return Err(H2Error::Protocol),
            frame_type::HEADERS => return self.headers(site, out, h, payload),
            frame_type::CONTINUATION => {
                let begun = self.continued.take().ok_or(H2Error::Protocol)?;
                let whole = h.has_flag(flags::END_HEADERS);
                return self.continue_block(site, out, begun, payload, whole);
            }
            frame_type::DATA => return self.data(site, out, h, payload),
            _ => {}
        }
        GO_ON
    }

    /// A new initial window moves every stream's send window by the difference. A window past
    /// `i32::MAX` is FLOW_CONTROL_ERROR.
    fn apply_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
        for setting in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([setting[0], setting[1]]);
            let value = u32::from_be_bytes([setting[2], setting[3], setting[4], setting[5]]);
            match id {
                settings::ENABLE_PUSH if value > 1 => return Err(H2Error::Protocol),
                settings::INITIAL_WINDOW_SIZE => {
                    let initial = i32::try_from(value).map_err(|_| H2Error::Protocol)?;
                    let change = initial - self.peer_initial_window;
                    for window in self.streams.send_windows() {
                        *window = window.checked_add(change).ok_or(H2Error::Protocol)?;
                    }
                    self.peer_initial_window = initial;
                }
                settings::MAX_FRAME_SIZE => {
                    if !(16_384..=16_777_215).contains(&value) {
                        return Err(H2Error::Protocol);
                    }
                    self.peer_max_frame = value as usize;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn window_update(
        &mut self,
        out: &mut Vec<u8>,
        h: FrameHeader,
        payload: &[u8],
    ) -> Result<(), H2Error> {
        let increment = payload.try_into().map_err(|_| H2Error::Protocol)?;
        let increment = u32::from_be_bytes(increment) & 0x7fff_ffff;
        if increment == 0 {
            return Err(H2Error::Protocol);
        }
        let window = if h.stream_id == 0 {
            &mut self.send_window
        } else {
            self.opened(h.stream_id)?;
            let Some((stream, _)) = self.streams.get_mut(h.stream_id) else {
                return Ok(());
            };
            &mut stream.send_window
        };
        *window = window
            .checked_add_unsigned(increment)
            .ok_or(H2Error::Protocol)?;
        self.flush(out);
        Ok(())
    }

    /// Only HEADERS and PRIORITY may name a stream the client has not opened (RFC 9113).
    fn opened(&self, id: u32) -> Result<(), H2Error> {
        let opened = id & 1 == 1 && id <= self.last_client_stream;
        opened.then_some(()).ok_or(H2Error::Protocol)
    }

    /// A block on a stream already opened carries its trailers, which end it (RFC 9113).
    fn headers(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        h: FrameHeader,
        payload: &[u8],
    ) -> Flow {
        let ended = h.has_flag(flags::END_STREAM);
        let opens = h.stream_id > self.last_client_stream;
        if h.stream_id & 1 == 0 || !(opens || ended) {
            return Err(H2Error::Protocol);
        }
        let block = strip_headers(payload, h.flags)?;
        if h.has_flag(flags::END_HEADERS) {
            return self.header_block(site, out, h.stream_id, ended, block);
        }
        let begun = Continued {
            stream: h.stream_id,
            ended,
            block: Vec::new(),
        };
        self.continue_block(site, out, begun, block, false)
    }

    /// Collects a header block sent in several frames; one the share cannot pay for ends the
    /// connection.
    fn continue_block(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        mut begun: Continued,
        more: &[u8],
        whole: bool,
    ) -> Flow {
        if !self.paid.reserve(&mut begun.block, more.len(), usize::MAX) {
            self.paid.resize(begun.block.capacity(), 0);
            self.part(out, error_code::COMPRESSION_ERROR);
            return Err(H2Error::Protocol);
        }
        begun.block.extend_from_slice(more);
        if !whole {
            self.continued = Some(begun);
            return GO_ON;
        }
        let flow = self.header_block(site, out, begun.stream, begun.ended, &begun.block);
        self.paid.resize(begun.block.capacity(), 0);
        flow
    }

    /// Opens a stream or ends one, or refuses one and still decodes its block.
    fn header_block(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        id: u32,
        ended: bool,
        block: &[u8],
    ) -> Flow {
        with_list(|list| {
            if id <= self.last_client_stream {
                let valid = self.dec.decode_each(block, list, valid_trailer_field);
                let last = valid.ok_or(H2Error::Protocol)?.then_some(&[][..]);
                return self.finish(site, out, id, last.ok_or(STATUS_BAD_REQUEST));
            }
            self.last_client_stream = id;
            if self.parted || self.streams.concurrent() >= MAX_H2_STREAMS {
                let decoded = self.dec.decode_each(block, list, |_, _| true);
                decoded.ok_or(H2Error::Protocol)?;
                return self.turn_away(out, id);
            }
            let mut paid = 0;
            let kept = self.dec.decode(block, list, |list| {
                let excess = list.retained_bytes().saturating_sub(MAX_DNS_MESSAGE);
                let fits = self.paid.resize(paid, excess);
                if fits {
                    paid = excess;
                }
                fits
            });
            let flow = if kept.ok_or(H2Error::Protocol)? {
                let stream = Stream {
                    id,
                    send_window: self.peer_initial_window,
                    received: 0,
                };
                self.request(site, out, stream, ended, list)
            } else {
                self.turn_away(out, id)
            };
            self.paid.resize(paid, 0);
            flow
        })
    }

    /// Answers the request with these headers, or keeps what it takes to answer the whole of it.
    fn request(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        stream: Stream,
        ended: bool,
        headers: &Fields,
    ) -> Flow {
        let head = match request_head(headers) {
            Ok(head) => head,
            Err(status) => return self.refuse(out, stream, AppResponse::Status(status), ended),
        };
        let request = if is_for_web(site, head.method, head.path, head.media) {
            if ended {
                let reply = ask_web(site, stream.id, headers, None, &[]);
                return self.settle(out, stream, reply);
            }
            Arriving::web(headers, &self.paid)
        } else {
            let content = Content::of(head.method, head.media, head.content_length)
                .and_then(|content| content.check(0, ended).map(|()| content));
            let content = match content {
                Ok(content) => content,
                Err(status) => return self.refuse(out, stream, AppResponse::Status(status), ended),
            };
            let target = target_to_keep(site, head.path, content.media);
            if ended {
                let reply = ask(site, stream.id, target, content.media, &[]);
                if !matches!(reply, Reply::Full) {
                    return self.settle(out, stream, reply);
                }
            }
            Arriving::doh(content, target, &self.paid)
        };
        let Some(request) = request else {
            return self.turn_away(out, stream.id);
        };
        self.streams.insert(stream, Stage::Receiving(request));
        if ended {
            return self.stall(stream.id);
        }
        GO_ON
    }

    /// Keeps request body and gives the receive window back, or asks the request it ends.
    fn data(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        h: FrameHeader,
        payload: &[u8],
    ) -> Flow {
        let id = h.stream_id;
        self.opened(id)?;
        return_credit(out, 0, &mut self.received, h.length);
        let ended = h.has_flag(flags::END_STREAM);
        let Some((stream, Stage::Receiving(request))) = self.streams.get_mut(id) else {
            self.closed_stream_frame(out, id, ended);
            return GO_ON;
        };
        let data = strip_padding(payload, h.flags)?;
        if ended {
            return self.finish(site, out, id, Ok(data));
        }
        match request.extend(site, data, &self.paid) {
            Ok(true) => return_credit(out, id, &mut stream.received, h.length),
            Ok(false) => return self.turn_away(out, id),
            Err(response) => {
                // The stream's window stays spent, so little more of the body comes.
                let stream = *stream;
                self.close_stream(id);
                return self.refuse(out, stream, response, false);
            }
        }
        GO_ON
    }

    /// Answers the request on stream `id`, ended by the last of its body or by trailers that earn
    /// it a status. If the stream no longer receives, that was a closed stream's frame.
    fn finish(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        id: u32,
        last: Result<&[u8], &'static str>,
    ) -> Flow {
        let Some((stream, Stage::Receiving(request))) = self.streams.get_mut(id) else {
            self.closed_stream_frame(out, id, true);
            return GO_ON;
        };
        let stream = *stream;
        let reply = match last {
            Ok(last) => request.ask(site, id, last, &self.paid),
            Err(status) => Some(Reply::Status(status)),
        };
        match reply {
            Some(Reply::Full) => self.stall(id),
            Some(reply) => {
                self.close_stream(id);
                self.settle(out, stream, reply)
            }
            None => self.turn_away(out, id),
        }
    }

    /// Waits until the site has room for the request on stream `id`, which has ended.
    fn stall(&mut self, id: u32) -> Flow {
        self.stalled = Some(id);
        Ok(ControlFlow::Break(Need::Room))
    }

    /// Sends the site's answer to a request that has ended, or waits for it.
    fn settle(&mut self, out: &mut Vec<u8>, stream: Stream, reply: Reply<'_>) -> Flow {
        self.ended = true;
        let response = match reply {
            Reply::Status(status) => AppResponse::Status(status),
            Reply::Dns { wire, max_age } => AppResponse::Dns { wire, max_age },
            Reply::Http(response) if response.is_empty() => AppResponse::Reset,
            Reply::Http(response) => relayed(&response),
            Reply::LaterDns => return self.wait(stream, Awaited::Dns),
            Reply::LaterHttp => return self.wait(stream, Awaited::Http),
            Reply::Full | Reply::Silent => return Ok(ControlFlow::Break(Need::End)),
        };
        self.respond(out, stream, response, false);
        GO_ON
    }

    fn wait(&mut self, stream: Stream, awaited: Awaited) -> Flow {
        self.streams.insert(stream, Stage::Asked(awaited));
        GO_ON
    }

    /// Answers a request the site is not asked. One that has not ended is stopped after the
    /// response.
    fn refuse(
        &mut self,
        out: &mut Vec<u8>,
        stream: Stream,
        response: AppResponse<'_>,
        ended: bool,
    ) -> Flow {
        self.respond(out, stream, response, !ended);
        GO_ON
    }

    /// Resets a stream there is no room for, so the client may send its request again.
    fn turn_away(&mut self, out: &mut Vec<u8>, id: u32) -> Flow {
        self.close_stream(id);
        self.resets.send(out, id, error_code::REFUSED_STREAM);
        GO_ON
    }

    /// `request_open`: the request has not ended, and the response stops it once sent.
    fn respond(
        &mut self,
        out: &mut Vec<u8>,
        stream: Stream,
        response: AppResponse<'_>,
        request_open: bool,
    ) {
        match response {
            AppResponse::Status(status) => {
                // A 405 must list the accepted methods, or the client cannot know what to retry
                // with.
                let allow =
                    (status == STATUS_METHOD_NOT_ALLOWED).then_some(("allow", ALLOWED_METHODS));
                let (fields, body) = (allow.into_iter(), Cow::Borrowed(&[][..]));
                self.reply(out, stream, status, fields, body, request_open);
            }
            AppResponse::Dns { wire, max_age } => {
                let cache_control = DohCacheControl(max_age).value();
                let fields = [
                    ("content-type", "application/dns-message"),
                    ("cache-control", cache_control.as_str()),
                ];
                let (fields, body) = (fields.into_iter(), Cow::Borrowed(wire));
                self.reply(out, stream, "200", fields, body, request_open);
            }
            AppResponse::Http(http) => {
                let (fields, body) = (field_pairs(&http.fields), Cow::Owned(http.body));
                self.reply(out, stream, &http.status, fields, body, request_open);
            }
            AppResponse::Reset => self.resets.send(out, stream.id, error_code::CANCEL),
        }
    }

    /// Sends the headers and as much of `body` as the windows allow. The share pays for the rest to
    /// wait, or the stream is cancelled.
    fn reply<'f>(
        &mut self,
        out: &mut Vec<u8>,
        mut stream: Stream,
        status: &str,
        fields: impl Iterator<Item = (&'f str, &'f str)> + Clone,
        body: Cow<'_, [u8]>,
        request_open: bool,
    ) {
        let sendable = stream.sendable(self.send_window).min(body.len());
        let waits = body.len() - sendable;
        let held = match &body {
            _ if waits == 0 => 0,
            Cow::Borrowed(_) => waits,
            Cow::Owned(body) => body.capacity(),
        };
        if !self.paid.resize(0, held) {
            self.resets.send(out, stream.id, error_code::CANCEL);
            return;
        }
        // A usize has at most 20 digits.
        let length = StackStr::<20>::new(body.len());
        let status = (":status", status);
        let length = ("content-length", length.as_str());
        // A literal field of short strings, and the first byte of its own and of each string.
        let line = |(name, value): (&str, &str)| 3 + name.len() + value.len();
        let head = line(status) + fields.clone().map(line).sum::<usize>() + line(length);
        let frames = 1 + sendable.div_ceil(self.peer_max_frame);
        out.reserve(frames * FRAME_HEADER_LEN + head + sendable);
        let mut flags = flags::END_HEADERS;
        if body.is_empty() {
            flags |= flags::END_STREAM;
        }
        write_frame_with(out, frame_type::HEADERS, flags, stream.id, |out| {
            hpack::encode_field(out, status.0, status.1);
            for (name, value) in fields {
                hpack::encode_field(out, name, value);
            }
            if !body.is_empty() {
                hpack::encode_field(out, length.0, length.1);
            }
        });
        let window = &mut self.send_window;
        let sent = send_data(out, &mut stream, &body, window, self.peer_max_frame);
        if waits > 0 {
            let (body, offset) = match body {
                Cow::Borrowed(body) => (body[sent..].to_vec(), 0),
                Cow::Owned(body) => (body, sent),
            };
            let response = Outgoing {
                body,
                offset,
                request_open,
            };
            self.streams.insert(stream, Stage::Sending(response));
        } else if request_open {
            self.resets.send(out, stream.id, error_code::NO_ERROR);
        }
    }

    /// Sends waiting responses as far as the windows allow.
    fn flush(&mut self, out: &mut Vec<u8>) {
        let start = out.len();
        let (window, max_frame) = (&mut self.send_window, self.peer_max_frame);
        self.streams.retain_sending(|stream, response| {
            let rest = &response.body[response.offset..];
            response.offset += send_data(out, stream, rest, window, max_frame);
            if response.offset < response.body.len() {
                return true;
            }
            self.paid.resize(response.body.capacity(), 0);
            if response.request_open {
                self.resets.send(out, stream.id, error_code::NO_ERROR);
            }
            false
        });
        self.moved += out.len() - start;
    }

    /// Drops what is left of a stream.
    fn close_stream(&mut self, id: u32) {
        if let Some(stage) = self.streams.close(id) {
            self.paid.resize(stage.held(), 0);
        }
    }

    /// A frame on a stream that no longer receives: it may end the request, follow a reset, or err.
    fn closed_stream_frame(&mut self, out: &mut Vec<u8>, id: u32, ended: bool) {
        match self.streams.get_mut(id) {
            Some((_, Stage::Sending(response))) if response.request_open => {
                response.request_open = !ended;
            }
            _ if self.resets.contains(id) => {}
            _ => {
                self.close_stream(id);
                self.resets.send(out, id, error_code::STREAM_CLOSED);
            }
        }
    }
}

/// Lends the list this thread decodes header blocks into, so that connections keep none. The thread
/// keeps it while it is no larger than a DNS message.
fn with_list<T>(with: impl FnOnce(&mut Fields) -> T) -> T {
    thread_local! {
        static LIST: Cell<Fields> = const { Cell::new(Fields::new()) };
    }
    let mut list = LIST.take();
    let result = with(&mut list);
    if list.retained_bytes() <= MAX_DNS_MESSAGE {
        LIST.set(list);
    }
    result
}

/// Counts DATA of `len` bytes, padding included, and returns its credit on stream `id`, or on the
/// connection when it is 0, once half the window is used, so the client always has at least half
/// to send in.
fn return_credit(out: &mut Vec<u8>, id: u32, received: &mut u32, len: u32) {
    *received += len;
    if *received >= INITIAL_WINDOW as u32 / 2 {
        write_frame(
            out,
            frame_type::WINDOW_UPDATE,
            0,
            id,
            &received.to_be_bytes(),
        );
        *received = 0;
    }
}

/// Sends as much of `body`, the rest of a response, as both windows allow and returns how much.
fn send_data(
    out: &mut Vec<u8>,
    stream: &mut Stream,
    body: &[u8],
    conn_window: &mut i32,
    max_frame: usize,
) -> usize {
    let sent = stream.sendable(*conn_window).min(body.len());
    let mut left = body.len();
    for data in body[..sent].chunks(max_frame) {
        left -= data.len();
        let flags = if left == 0 { flags::END_STREAM } else { 0 };
        write_frame(out, frame_type::DATA, flags, stream.id, data);
    }
    // Within windows of 31 bits.
    let used = sent as i32;
    stream.send_window -= used;
    *conn_window -= used;
    sent
}

fn write_goaway(out: &mut Vec<u8>, last_stream: u32, code: u32) {
    let mut payload = [0u8; 8];
    payload[..4].copy_from_slice(&last_stream.to_be_bytes());
    payload[4..].copy_from_slice(&code.to_be_bytes());
    write_frame(out, frame_type::GOAWAY, 0, 0, &payload);
}

#[cfg(test)]
#[path = "../../tests/unit/server/h2/mod.rs"]
mod tests;
