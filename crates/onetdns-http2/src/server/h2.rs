mod answers;
mod requests;
mod streams;

use std::ops::ControlFlow;
use std::time::Instant;

use onetdns_core::memory::{Body, Holder, Share};
use onetdns_core::pace::Pace;

use self::answers::Answers;
use self::requests::Arriving;
use self::streams::{
    Outgoing, ResetStreams, Stage, Stream, Streams, INITIAL_WINDOW, MAX_H2_STREAMS,
};
use super::site::{ask, ask_web, is_for_web, target_to_keep, Need, Reply, Site};
use super::{AppResponse, Framing, RequestHead, STATUS_BAD_REQUEST};
use crate::frame::{
    error_code, flags, frame_type, settings, write_frame, write_frame_with, FrameHeader,
    DEFAULT_MAX_FRAME, FRAME_HEADER_LEN, PREFACE,
};
use crate::hpack::{encode_field, Decoder};
use crate::media::MAX_DNS_MESSAGE;
use crate::text::StackStr;
use crate::wire::{payload_len, strip_headers, strip_padding};
use crate::{scratch, H2Error, Line};

/// Named by the GOAWAY sent before the last stream is known.
const MAX_STREAM_ID: u32 = 0x7fff_ffff;
/// Its ACK comes after every stream opened before the client read the GOAWAY.
const DRAIN_PING: [u8; 8] = *b"draining";

type Flow = Result<ControlFlow<Need>, H2Error>;

const GO_ON: Flow = Ok(ControlFlow::Continue(()));

pub struct H2<E> {
    pace: Pace,
    moved: usize,
    ended: bool,
    greeted: bool,
    settings_seen: bool,
    stopping: bool,
    parted: bool,
    dec: Decoder,
    answers: Answers,
    paid: Share,
    streams: Streams<E>,
    stalled: Option<u32>,
    continued: Option<Continued>,
    resets: ResetStreams,
    last_client_stream: u32,
    received: u32,
    send_window: i32,
    peer_initial_window: i32,
    peer_max_frame: usize,
}

struct Continued {
    stream: u32,
    ended: bool,
    block: Vec<u8>,
}

impl<E> Default for H2<E> {
    fn default() -> Self {
        Self::paid_by(Share::new(Holder::Connections.budget().clone()))
    }
}

impl<E> H2<E> {
    fn paid_by(paid: Share) -> Self {
        Self {
            pace: Pace::default(),
            moved: 0,
            ended: false,
            greeted: false,
            settings_seen: false,
            stopping: false,
            parted: false,
            dec: Decoder::new(4096),
            answers: Answers::default(),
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

    pub fn deadline(&self) -> Option<Instant> {
        self.pace.by()
    }

    pub fn held(&self) -> usize {
        self.dec.retained_bytes() + self.streams.held() + self.resets.held()
    }

    pub fn paid(&self) -> usize {
        self.paid.held() + self.streams.paid()
    }

    pub fn receive(
        &mut self,
        input: &[u8],
        site: &mut impl Site<Envelope = E>,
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

    pub fn answer<'w>(
        &mut self,
        id: u32,
        seal: impl FnOnce(E) -> AppResponse<'w>,
        out: &mut Vec<u8>,
    ) -> bool {
        if let Some((stream, envelope)) = self.streams.take_asked(id) {
            self.respond(out, stream, seal(envelope), false);
            if self.streams.wait_for_client() && self.pace.by().is_none() {
                self.pace.begin(Instant::now());
            }
        }
        !self.is_over()
    }

    /// RFC 9113: GOAWAY with the highest ID, a PING, then the GOAWAY with the last stream.
    pub fn stop(&mut self, out: &mut Vec<u8>) {
        self.stopping = true;
        if self.greeted && !self.parted {
            write_goaway(out, MAX_STREAM_ID, error_code::NO_ERROR);
            write_frame(out, frame_type::PING, 0, 0, &DRAIN_PING);
        }
    }

    pub fn close(&mut self, out: &mut Vec<u8>) {
        if self.greeted && !self.parted {
            self.part(out, error_code::NO_ERROR);
        }
    }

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
        site: &mut impl Site<Envelope = E>,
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
        let mut arrived = Arrived { input, used };
        loop {
            if self.is_over() {
                return Ok(Need::End);
            }
            if out.len() >= MAX_DNS_MESSAGE {
                return Ok(Need::Output);
            }
            let Some((h, payload)) = arrived.take()? else {
                return Ok(Need::Input);
            };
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
            if let ControlFlow::Break(need) = self.frame(site, out, h, payload, &mut arrived)? {
                return Ok(need);
            }
        }
    }

    fn frame(
        &mut self,
        site: &mut impl Site<Envelope = E>,
        out: &mut Vec<u8>,
        h: FrameHeader,
        payload: &[u8],
        behind: &mut Arrived<'_, '_>,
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
            frame_type::HEADERS => return self.headers(site, out, h, payload, behind),
            frame_type::CONTINUATION => {
                let begun = self.continued.take().ok_or(H2Error::Protocol)?;
                let whole = h.has_flag(flags::END_HEADERS);
                return self.continue_block(site, out, begun, payload, whole, behind);
            }
            frame_type::DATA => return self.data(site, out, h, payload),
            _ => {}
        }
        GO_ON
    }

    /// RFC 9113: moves every stream's window by the difference.
    fn apply_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
        for setting in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([setting[0], setting[1]]);
            let value = u32::from_be_bytes([setting[2], setting[3], setting[4], setting[5]]);
            match id {
                settings::HEADER_TABLE_SIZE => self.answers.limit(value),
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

    /// RFC 9113: only HEADERS and PRIORITY may name an unopened stream.
    fn opened(&self, id: u32) -> Result<(), H2Error> {
        let opened = id & 1 == 1 && id <= self.last_client_stream;
        opened.then_some(()).ok_or(H2Error::Protocol)
    }

    /// RFC 9113: a block on an open stream carries its trailers.
    fn headers(
        &mut self,
        site: &mut impl Site<Envelope = E>,
        out: &mut Vec<u8>,
        h: FrameHeader,
        payload: &[u8],
        behind: &mut Arrived<'_, '_>,
    ) -> Flow {
        let ended = h.has_flag(flags::END_STREAM);
        let opens = h.stream_id > self.last_client_stream;
        if h.stream_id & 1 == 0 || !(opens || ended) {
            return Err(H2Error::Protocol);
        }
        let block = strip_headers(payload, h.flags)?;
        if h.has_flag(flags::END_HEADERS) {
            return self.header_block(site, out, h.stream_id, ended, block, behind);
        }
        let begun = Continued {
            stream: h.stream_id,
            ended,
            block: Vec::new(),
        };
        self.continue_block(site, out, begun, block, false, behind)
    }

    fn continue_block(
        &mut self,
        site: &mut impl Site<Envelope = E>,
        out: &mut Vec<u8>,
        mut begun: Continued,
        more: &[u8],
        whole: bool,
        behind: &mut Arrived<'_, '_>,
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
        let flow = self.header_block(site, out, begun.stream, begun.ended, &begun.block, behind);
        self.paid.resize(begun.block.capacity(), 0);
        flow
    }

    /// A refused block is decoded too, as the table is shared by the connection.
    fn header_block(
        &mut self,
        site: &mut impl Site<Envelope = E>,
        out: &mut Vec<u8>,
        id: u32,
        ended: bool,
        block: &[u8],
        behind: &mut Arrived<'_, '_>,
    ) -> Flow {
        if id <= self.last_client_stream {
            let mut valid = true;
            decode(&mut self.dec, block, |line| valid &= line.kind.may_trail())?;
            let last = valid.then_some(&[][..]);
            return self.finish(site, out, id, last.ok_or(STATUS_BAD_REQUEST));
        }
        self.last_client_stream = id;
        if self.parted || self.streams.concurrent() >= MAX_H2_STREAMS {
            decode(&mut self.dec, block, |_| {})?;
            return self.turn_away(out, id);
        }
        RequestHead::lend(|head| {
            if site.web().is_some() {
                head.keep_lines();
            }
            let (mut paid, mut fits) = (0, true);
            let share = &mut self.paid;
            decode(&mut self.dec, block, |line| {
                if !fits {
                    return;
                }
                head.read(line);
                let excess = head.held().saturating_sub(MAX_DNS_MESSAGE);
                fits = share.resize(paid, excess);
                if fits {
                    paid = excess;
                }
            })?;
            let flow = if fits {
                let stream = Stream {
                    id,
                    send_window: self.peer_initial_window,
                    received: 0,
                };
                self.request(site, out, stream, ended, head, behind)
            } else {
                self.turn_away(out, id)
            };
            self.paid.resize(paid, 0);
            flow
        })
    }

    fn request(
        &mut self,
        site: &mut impl Site<Envelope = E>,
        out: &mut Vec<u8>,
        stream: Stream,
        ended: bool,
        head: &RequestHead,
        behind: &mut Arrived<'_, '_>,
    ) -> Flow {
        let body = if ended {
            Some(&[][..])
        } else if let Some((body, length)) = behind.take_body(stream.id) {
            return_credit(out, 0, &mut self.received, length);
            Some(body)
        } else {
            None
        };
        let ended = body.is_some();
        let come = body.unwrap_or_default();
        let method = match head.method() {
            Ok(method) => method,
            Err(status) => return self.refuse(out, stream, AppResponse::Status(status), ended),
        };
        let web = site
            .web()
            .filter(|_| is_for_web(site, method, head.target(), head.media()));
        let request = if let (Some(web), Some(lines)) = (web, head.lines()) {
            let request = match web.admit(lines, self.paid.budget()) {
                Ok(request) => request,
                Err(response) => return self.refuse(out, stream, response, ended),
            };
            if ended {
                let reply = ask_web(site, stream.id, request, come);
                return self.settle(out, stream, reply);
            }
            Some(Arriving::Web(Some(request)))
        } else {
            let content = head
                .content()
                .and_then(|content| content.check(come.len(), ended).map(|()| content));
            let content = match content {
                Ok(content) => content,
                Err(status) => return self.refuse(out, stream, AppResponse::Status(status), ended),
            };
            let target = target_to_keep(site.doh_path(), head.target(), content.media);
            if ended {
                let reply = ask(site, stream.id, target, content.media, come);
                if !matches!(reply, Reply::Full) {
                    return self.settle(out, stream, reply);
                }
            }
            Arriving::doh(content, target, come, &self.paid)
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

    fn data(
        &mut self,
        site: &mut impl Site<Envelope = E>,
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
        match request.extend(data, &self.paid) {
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

    fn finish(
        &mut self,
        site: &mut impl Site<Envelope = E>,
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
            Err(status) => Some(Reply::status(status)),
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

    fn stall(&mut self, id: u32) -> Flow {
        self.stalled = Some(id);
        Ok(ControlFlow::Break(Need::Room))
    }

    fn settle(&mut self, out: &mut Vec<u8>, stream: Stream, reply: Reply<'_, E>) -> Flow {
        self.ended = true;
        match reply {
            Reply::Now(response) => self.respond(out, stream, response, false),
            Reply::Later(envelope) => self.streams.insert(stream, Stage::Asked(envelope)),
            Reply::Full | Reply::Silent => return Ok(ControlFlow::Break(Need::End)),
        }
        GO_ON
    }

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

    fn turn_away(&mut self, out: &mut Vec<u8>, id: u32) -> Flow {
        self.close_stream(id);
        self.resets.send(out, id, error_code::REFUSED_STREAM);
        GO_ON
    }

    fn respond(
        &mut self,
        out: &mut Vec<u8>,
        stream: Stream,
        response: AppResponse<'_>,
        request_open: bool,
    ) {
        response.send(Answering {
            conn: self,
            out,
            stream,
            request_open,
        });
    }

    fn reply<'f>(
        &mut self,
        out: &mut Vec<u8>,
        stream: Stream,
        status: &str,
        fields: impl Iterator<Item = (&'f str, &'f str)> + Clone,
        body: Body<'_>,
        request_open: bool,
    ) {
        // A usize has at most 20 digits.
        let length = StackStr::<20>::new(body.len());
        let length = ("content-length", length.as_str());
        let (status, has_body) = ((":status", status), !body.is_empty());
        // A literal field of short strings, and the first byte of its own and of each string.
        let line = |(name, value): (&str, &str)| 3 + name.len() + value.len();
        let room = line(status) + fields.clone().map(line).sum::<usize>() + line(length);
        self.send(out, stream, room, body, request_open, |answers, out| {
            answers.begin(out);
            encode_field(out, status.0, status.1);
            for (name, value) in fields {
                encode_field(out, name, value);
            }
            if has_body {
                encode_field(out, length.0, length.1);
            }
        });
    }

    fn send(
        &mut self,
        out: &mut Vec<u8>,
        mut stream: Stream,
        room: usize,
        body: Body<'_>,
        request_open: bool,
        head: impl FnOnce(&mut Answers, &mut Vec<u8>),
    ) {
        let sendable = stream.sendable(self.send_window).min(body.len());
        let waits = body.len() - sendable;
        let held = match &body {
            _ if waits == 0 => 0,
            Body::Lent(_) => waits,
            kept => kept.unpaid(),
        };
        if !self.paid.resize(0, held) {
            self.resets.send(out, stream.id, error_code::CANCEL);
            return;
        }
        let frames = 1 + sendable.div_ceil(self.peer_max_frame);
        out.reserve(frames * FRAME_HEADER_LEN + room + sendable);
        let mut flags = flags::END_HEADERS;
        if body.is_empty() {
            flags |= flags::END_STREAM;
        }
        write_frame_with(out, frame_type::HEADERS, flags, stream.id, |out| {
            head(&mut self.answers, out);
        });
        let window = &mut self.send_window;
        let sent = send_data(out, &mut stream, &body, window, self.peer_max_frame);
        if waits > 0 {
            let (body, offset) = body.keep(sent);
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

    fn flush(&mut self, out: &mut Vec<u8>) {
        let start = out.len();
        let (window, max_frame) = (&mut self.send_window, self.peer_max_frame);
        self.streams.retain_sending(|stream, response| {
            let rest = &response.body[response.offset..];
            response.offset += send_data(out, stream, rest, window, max_frame);
            if response.offset < response.body.len() {
                return true;
            }
            self.paid.resize(response.body.unpaid(), 0);
            if response.request_open {
                self.resets.send(out, stream.id, error_code::NO_ERROR);
            }
            false
        });
        self.moved += out.len() - start;
    }

    fn close_stream(&mut self, id: u32) {
        if let Some(stage) = self.streams.close(id) {
            self.paid.resize(stage.held(), 0);
        }
    }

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

struct Answering<'a, E> {
    conn: &'a mut H2<E>,
    out: &'a mut Vec<u8>,
    stream: Stream,
    request_open: bool,
}

impl<E> Framing for Answering<'_, E> {
    type Sent = ();

    fn answer(self, wire: &[u8], max_age: u32) {
        let (out, body, open) = (self.out, Body::Lent(wire), self.request_open);
        let head = |answers: &mut Answers, out: &mut Vec<u8>| answers.dns(out, wire.len(), max_age);
        self.conn
            .send(out, self.stream, Answers::MAX_DNS, body, open, head);
    }

    fn reply<'f>(
        self,
        status: &'f str,
        fields: impl Iterator<Item = (&'f str, &'f str)> + Clone,
        body: Body<'_>,
    ) {
        let (out, open) = (self.out, self.request_open);
        self.conn
            .reply(out, self.stream, status, fields, body, open);
    }

    fn reset(self) {
        let resets = &mut self.conn.resets;
        resets.send(self.out, self.stream.id, error_code::CANCEL);
    }
}

fn decode(dec: &mut Decoder, block: &[u8], each: impl FnMut(Line<'_>)) -> Result<(), H2Error> {
    scratch::lend(|scratch| dec.decode(block, scratch, each)).ok_or(H2Error::Protocol)
}

struct Arrived<'a, 'u> {
    input: &'a [u8],
    used: &'u mut usize,
}

impl<'a> Arrived<'a, '_> {
    fn peek(&self) -> Result<Option<(FrameHeader, &'a [u8])>, H2Error> {
        let rest = &self.input[*self.used..];
        let Some(h) = FrameHeader::parse(rest) else {
            return Ok(None);
        };
        let end = FRAME_HEADER_LEN + payload_len(&h)?;
        let payload = rest.get(FRAME_HEADER_LEN..end);
        Ok(payload.map(|payload| (h, payload)))
    }

    fn take(&mut self) -> Result<Option<(FrameHeader, &'a [u8])>, H2Error> {
        let frame = self.peek()?;
        if let Some((_, payload)) = &frame {
            *self.used += FRAME_HEADER_LEN + payload.len();
        }
        Ok(frame)
    }

    fn take_body(&mut self, stream: u32) -> Option<(&'a [u8], u32)> {
        let (h, payload) = self.peek().ok()??;
        let whole = h.frame_type == frame_type::DATA && h.has_flag(flags::END_STREAM);
        if !whole || h.stream_id != stream {
            return None;
        }
        let body = strip_padding(payload, h.flags).ok()?;
        *self.used += FRAME_HEADER_LEN + payload.len();
        Some((body, h.length))
    }
}

/// At half, so the client always has at least half the window to send in.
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
