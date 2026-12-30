//! HTTP/2 connections (RFC 9113): frames, flow control, stream and buffer limits, and graceful
//! shutdown.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use onetdns_core::memory::{Buffer, Share};

use super::headers::valid_doh_request_headers;
use super::site::{ask, Need, Pace, Reply, Request, Site};
use super::web::{h2_serves_dns, relayed, web_request, NotRelayed, Refusal};
use super::{
    doh_budget, field_pairs, AppResponse, DohCacheControl, Media, StackStr, ALLOWED_METHODS,
    MAX_DNS_MESSAGE, STATUS_BAD_REQUEST, STATUS_CONTENT_TOO_LARGE, STATUS_METHOD_NOT_ALLOWED,
};
use crate::fields::Fields;
use crate::frame::{
    error_code, flags, frame_type, settings, write_frame, FrameHeader, DEFAULT_MAX_FRAME,
    FRAME_HEADER_LEN, PREFACE,
};
use crate::hpack::{self, Decoder};
use crate::wire::{payload_len, strip_headers, strip_padding};
use crate::{reserve_within, valid_trailer_field, H2Error};

struct StreamState {
    headers: Fields,
    /// A DoH request's body.
    body: Vec<u8>,
    /// What the connection's share pays for `headers` and `body`.
    paid: usize,
    /// The largest body its media type allows.
    max_body: Option<usize>,
    have_headers: bool,
    end_stream: bool,
    /// Receive window left on this stream; consumed bytes are returned with WINDOW_UPDATE.
    recv_window: i64,
    /// The body of a request that goes to the web server, paid for by a share of its requests;
    /// set when the headers are complete.
    web: Option<Buffer>,
}

impl Default for StreamState {
    fn default() -> Self {
        Self {
            headers: Fields::default(),
            body: Vec::new(),
            paid: 0,
            max_body: None,
            have_headers: false,
            end_stream: false,
            recv_window: INITIAL_WINDOW,
            web: None,
        }
    }
}

impl StreamState {
    fn held(&self) -> usize {
        self.headers.retained_bytes() + self.body.capacity()
    }
}

/// Pays for what `st` holds now, or lets its buffers go when `paid` cannot.
fn repay(paid: &Share, st: &mut StreamState) {
    let held = st.held();
    if paid.resize(st.paid, held) {
        st.paid = held;
        return;
    }
    st.headers = Fields::default();
    st.body = Vec::new();
    paid.resize(st.paid, 0);
    st.paid = 0;
}

/// A request body the connection will not hold.
enum Overflow {
    /// Larger than its media type allows.
    TooLarge,
    /// More than the connection's share can pay for now.
    Unpaid,
    /// A web body the memory for web requests cannot pay for: the web server refuses it.
    Refused(Refusal),
}

/// Response body the peer's flow-control window has not let through yet; the rest goes out when the
/// window opens.
struct PendingBody {
    body: Vec<u8>,
    /// Bytes of `body` already sent.
    offset: usize,
    /// The request is still arriving, though the response does not need the rest: its DATA is
    /// dropped, and RST_STREAM NO_ERROR after the response stops it (RFC 9113).
    request_open: bool,
}

/// What a request the site has not answered yet waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaited {
    Dns,
    Http,
    /// Its stream has closed. It counts until the answer comes, or a client that opens and resets
    /// streams could make the site work on any number at once.
    Nothing,
}

/// Streams this side reset lately, whose late frames RFC 9113 has ignored. The client counts them
/// as open, so `MAX_H2_STREAMS` bounds them.
#[derive(Default)]
struct ResetStreams {
    ids: Vec<u32>,
    /// The entry the next reset replaces once `ids` is full.
    oldest: usize,
}

impl ResetStreams {
    /// Resets a stream; the connection stays up.
    fn send(&mut self, out: &mut Vec<u8>, sid: u32, code: u32) {
        let len = self.ids.len();
        if len < MAX_H2_STREAMS {
            reserve_within(&mut self.ids, len + 1, MAX_H2_STREAMS);
            self.ids.push(sid);
        } else {
            self.ids[self.oldest] = sid;
            self.oldest = (self.oldest + 1) % MAX_H2_STREAMS;
        }
        write_frame(out, frame_type::RST_STREAM, 0, sid, &code.to_be_bytes());
    }

    fn contains(&self, sid: u32) -> bool {
        self.ids.contains(&sid)
    }
}

/// RFC 9113 recommends no fewer; every frame may scan this many pending and reset streams.
const MAX_H2_STREAMS: usize = 100;

const INITIAL_WINDOW: i64 = 65_535;

/// Exceeding it is FLOW_CONTROL_ERROR.
const MAX_WINDOW: i64 = 0x7fff_ffff;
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
    /// A request was answered since then.
    answered: bool,
    /// The client's preface has come.
    greeted: bool,
    settings_seen: bool,
    dec: Decoder,
    /// Pays for the header lists, bodies, continued block and waiting answers held.
    paid: Share,
    streams: HashMap<u32, StreamState>,
    /// The one of `streams` whose query waits for room.
    stalled: Option<u32>,
    asked: HashMap<u32, Awaited>,
    /// The last finished stream's buffers for the next; its list also decodes unkept blocks.
    spare: StreamState,
    /// The header block CONTINUATION frames are extending, its stream, and whether it holds the
    /// stream's trailers.
    cont_block: Vec<u8>,
    cont_stream: Option<u32>,
    cont_trailers: bool,
    last_client_stream: u32,
    recv_conn_window: i64,
    send_conn_window: i64,
    peer_initial_window: i64,
    peer_max_frame: usize,
    send_stream_windows: HashMap<u32, i64>,
    pending: HashMap<u32, PendingBody>,
    resets: ResetStreams,
    /// Where response header blocks are encoded, kept so a response does not allocate one.
    block: Vec<u8>,
    /// The listener has stopped.
    stopping: bool,
    /// Whether the client needs no GOAWAY naming the last stream taken: it has had one, or the
    /// connection ends without.
    parted: bool,
}

impl H2 {
    /// `patience` is the time to send or take the largest DNS message in.
    pub fn new(patience: Duration) -> Self {
        Self::paid_by(Share::new(doh_budget()), patience)
    }

    fn paid_by(paid: Share, patience: Duration) -> Self {
        Self {
            pace: Pace::new(patience),
            moved: 0,
            answered: false,
            greeted: false,
            settings_seen: false,
            dec: Decoder::new(4096),
            paid,
            streams: HashMap::new(),
            stalled: None,
            asked: HashMap::new(),
            spare: StreamState::default(),
            cont_block: Vec::new(),
            cont_stream: None,
            cont_trailers: false,
            last_client_stream: 0,
            recv_conn_window: INITIAL_WINDOW,
            send_conn_window: INITIAL_WINDOW,
            peer_initial_window: INITIAL_WINDOW,
            peer_max_frame: DEFAULT_MAX_FRAME,
            send_stream_windows: HashMap::new(),
            pending: HashMap::new(),
            resets: ResetStreams::default(),
            block: Vec::new(),
            stopping: false,
            parted: false,
        }
    }

    /// When what the client has begun to send, or is to take, must be whole.
    pub fn deadline(&self) -> Option<Instant> {
        self.pace.by()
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
        self.parted |= !need.as_ref().is_ok_and(|need| *need != Need::End);
        let need = need?;
        let moved = std::mem::take(&mut self.moved) + used;
        let answered = std::mem::take(&mut self.answered);
        if used == input.len() && !self.waits() {
            self.pace.rest();
        } else if answered {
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
        sid: u32,
        wire: &[u8],
        max_age: fn(&[u8]) -> u32,
        out: &mut Vec<u8>,
    ) -> bool {
        let response = match self.asked.remove(&sid) {
            Some(Awaited::Nothing) | None => return !self.is_over(),
            Some(_) if wire.is_empty() => AppResponse::Reset,
            Some(Awaited::Http) => relayed(wire),
            Some(Awaited::Dns) => AppResponse::Dns {
                wire,
                max_age: max_age(wire),
            },
        };
        self.queue_response(out, sid, response, false);
        if !self.pending.is_empty() && self.pace.by().is_none() {
            self.pace.begin(Instant::now());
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
        !self.greeted
            || self.cont_stream.is_some()
            || !self.streams.is_empty()
            || !self.pending.is_empty()
    }

    fn is_over(&self) -> bool {
        self.parted && self.asked.is_empty() && !self.waits()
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
        if let Some(sid) = self.stalled.take() {
            if let ControlFlow::Break(need) = self.request(site, out, sid)? {
                return Ok(need);
            }
        }
        loop {
            self.flush(out);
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
            if self.cont_stream.is_some()
                && !(h.frame_type == frame_type::CONTINUATION
                    && self.cont_stream == Some(h.stream_id))
            {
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
                return Ok(ControlFlow::Break(Need::End));
            }
            frame_type::RST_STREAM => {
                if h.stream_id == 0 || payload.len() != 4 {
                    return Err(H2Error::Protocol);
                }
                self.close_stream(h.stream_id);
                self.forget(h.stream_id);
            }
            frame_type::WINDOW_UPDATE => self.window_update(h, payload)?,
            frame_type::PRIORITY if (h.stream_id == 0 || payload.len() != 5) => {
                return Err(H2Error::Protocol);
            }
            frame_type::PUSH_PROMISE => return Err(H2Error::Protocol),
            frame_type::HEADERS => return self.headers(site, out, h, payload),
            frame_type::CONTINUATION => return self.continuation(site, out, h, payload),
            frame_type::DATA => return self.data(site, out, h, payload),
            _ => {}
        }
        GO_ON
    }

    /// A new initial window moves every stream's send window by the difference.
    fn apply_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
        for setting in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([setting[0], setting[1]]);
            let value = u32::from_be_bytes([setting[2], setting[3], setting[4], setting[5]]);
            match id {
                settings::ENABLE_PUSH if value > 1 => return Err(H2Error::Protocol),
                settings::INITIAL_WINDOW_SIZE => {
                    if value > MAX_WINDOW as u32 {
                        return Err(H2Error::Protocol);
                    }
                    let next = i64::from(value);
                    let delta = next - self.peer_initial_window;
                    for window in self.send_stream_windows.values_mut() {
                        *window = window.checked_add(delta).ok_or(H2Error::Protocol)?;
                        if *window > MAX_WINDOW {
                            return Err(H2Error::Protocol);
                        }
                    }
                    self.peer_initial_window = next;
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

    fn window_update(&mut self, h: FrameHeader, payload: &[u8]) -> Result<(), H2Error> {
        if payload.len() != 4 {
            return Err(H2Error::Protocol);
        }
        let increment = u32::from_be_bytes(payload[..4].try_into().unwrap()) & 0x7fff_ffff;
        if increment == 0 {
            return Err(H2Error::Protocol);
        }
        if h.stream_id == 0 {
            self.send_conn_window = add_window(self.send_conn_window, increment)?;
        } else if let Some(window) = self.send_stream_windows.get_mut(&h.stream_id) {
            *window = add_window(*window, increment)?;
        }
        Ok(())
    }

    /// Still receiving, being answered, or with a response pending.
    fn concurrent_streams(&self) -> usize {
        self.streams.len() + self.asked.len() + self.pending.len()
    }

    /// Opens a stream, or refuses one and still decodes its header block.
    fn headers(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        h: FrameHeader,
        payload: &[u8],
    ) -> Flow {
        if h.stream_id == 0 || h.stream_id & 1 == 0 {
            return Err(H2Error::Protocol);
        }
        if h.stream_id <= self.last_client_stream {
            return self.trailers(site, out, h, payload);
        }
        let block = strip_headers(payload, h.flags)?;
        if self.parted || self.concurrent_streams() >= MAX_H2_STREAMS {
            self.resets
                .send(out, h.stream_id, error_code::REFUSED_STREAM);
        } else {
            self.send_stream_windows
                .insert(h.stream_id, self.peer_initial_window);
            let mut st = std::mem::take(&mut self.spare);
            st.end_stream = h.has_flag(flags::END_STREAM);
            self.streams.insert(h.stream_id, st);
        }
        self.last_client_stream = h.stream_id;
        if !h.has_flag(flags::END_HEADERS) {
            self.cont_stream = Some(h.stream_id);
            self.extend_block(out, block)?;
            return GO_ON;
        }
        self.header_block(site, out, h.stream_id, block)
    }

    /// Collects a continued header block; one the share cannot pay for ends the connection.
    fn extend_block(&mut self, out: &mut Vec<u8>, more: &[u8]) -> Result<(), H2Error> {
        if !self
            .paid
            .reserve(&mut self.cont_block, more.len(), usize::MAX)
        {
            self.part(out, error_code::COMPRESSION_ERROR);
            return Err(H2Error::Protocol);
        }
        self.cont_block.extend_from_slice(more);
        Ok(())
    }

    fn continuation(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        h: FrameHeader,
        payload: &[u8],
    ) -> Flow {
        if self.cont_stream != Some(h.stream_id) {
            return Err(H2Error::Protocol);
        }
        self.extend_block(out, payload)?;
        if !h.has_flag(flags::END_HEADERS) {
            return GO_ON;
        }
        self.cont_stream = None;
        let block = std::mem::take(&mut self.cont_block);
        let flow = if std::mem::take(&mut self.cont_trailers) {
            self.decode_unkept(&block, valid_trailer_field)
                .and_then(|valid| self.request_ended(site, out, h.stream_id, valid))
        } else {
            self.header_block(site, out, h.stream_id, &block)
        };
        self.paid.resize(block.capacity(), 0);
        flow
    }

    /// Decodes a stream's header block, paid for as it grows; a stream that cannot pay is refused.
    fn header_block(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        sid: u32,
        block: &[u8],
    ) -> Flow {
        let Some(st) = self.streams.get_mut(&sid) else {
            self.decode_unkept(block, |_, _| true)?;
            return GO_ON;
        };
        let (paid, body) = (&self.paid, st.body.capacity());
        let kept = self.dec.decode(block, &mut st.headers, |fields| {
            let held = fields.retained_bytes() + body;
            let fits = paid.resize(st.paid, held);
            if fits {
                st.paid = held;
            }
            fits
        });
        if kept.ok_or(H2Error::Protocol)? {
            return self.headers_complete(site, out, sid);
        }
        self.close_stream(sid);
        self.resets.send(out, sid, error_code::REFUSED_STREAM);
        GO_ON
    }

    /// Decodes a block no stream keeps; true if `check` took every field.
    fn decode_unkept(
        &mut self,
        block: &[u8],
        check: fn(&[u8], &[u8]) -> bool,
    ) -> Result<bool, H2Error> {
        let took = self.dec.decode_each(block, &mut self.spare.headers, check);
        repay(&self.paid, &mut self.spare);
        took.ok_or(H2Error::Protocol)
    }

    /// A header block on a stream already open carries its trailers, which end it (RFC 9113).
    fn trailers(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        h: FrameHeader,
        payload: &[u8],
    ) -> Flow {
        if !h.has_flag(flags::END_STREAM) {
            return Err(H2Error::Protocol);
        }
        let block = strip_headers(payload, h.flags)?;
        if !h.has_flag(flags::END_HEADERS) {
            self.cont_stream = Some(h.stream_id);
            self.cont_trailers = true;
            self.extend_block(out, block)?;
            return GO_ON;
        }
        let valid = self.decode_unkept(block, valid_trailer_field)?;
        self.request_ended(site, out, h.stream_id, valid)
    }

    /// Ends a request on its trailers and answers it, with 400 if RFC 9113 does not allow them. On
    /// a stream no longer receiving they are a closed stream's frame.
    fn request_ended(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        sid: u32,
        valid: bool,
    ) -> Flow {
        match self.streams.get_mut(&sid) {
            Some(st) if valid => {
                st.end_stream = true;
                return self.request(site, out, sid);
            }
            Some(_) => {
                self.close_stream(sid);
                let response = AppResponse::Status(STATUS_BAD_REQUEST);
                self.queue_response(out, sid, response, false);
            }
            None => self.closed_stream_frame(out, sid, true),
        }
        GO_ON
    }

    /// A frame on a stream that no longer receives: it may end the request, follow a reset, or err.
    fn closed_stream_frame(&mut self, out: &mut Vec<u8>, sid: u32, end_stream: bool) {
        match self.pending.get_mut(&sid) {
            Some(response) if response.request_open => response.request_open = !end_stream,
            _ if self.resets.contains(sid) => {}
            _ => {
                self.forget(sid);
                self.resets.send(out, sid, error_code::STREAM_CLOSED);
            }
        }
    }

    /// Sets where a stream's body goes and how large it may grow; answers it if complete.
    fn headers_complete(&mut self, site: &mut impl Site, out: &mut Vec<u8>, sid: u32) -> Flow {
        let Some(st) = self.streams.get_mut(&sid) else {
            return GO_ON;
        };
        st.web = site
            .web()
            .filter(|_| !h2_serves_dns(&st.headers, site.doh_path(), |path| site.relays(path)))
            .map(|web| Buffer::new(Share::new(web.requests().clone())));
        st.max_body = st
            .headers
            .get(b"content-type")
            .map(Media::of)
            .and_then(Media::max_body);
        st.have_headers = true;
        if !st.end_stream {
            return GO_ON;
        }
        self.request(site, out, sid)
    }

    /// Forgets a stream that is still receiving, keeping its buffers for the next one.
    fn close_stream(&mut self, sid: u32) {
        if let Some(st) = self.streams.remove(&sid) {
            self.retire(st);
        }
        self.send_stream_windows.remove(&sid);
    }

    /// Keeps a finished stream's buffers, cleared, for the next stream.
    fn retire(&mut self, st: StreamState) {
        let StreamState {
            mut headers,
            mut body,
            paid,
            ..
        } = st;
        headers.clear();
        body.clear();
        let fits = self.paid.fits();
        if !fits {
            headers = Fields::default();
        }
        if !fits || body.capacity() > MAX_DNS_MESSAGE {
            body = Vec::new();
        }
        // Settles the old spare's payment too.
        let paid = paid + self.spare.paid;
        self.spare = StreamState {
            headers,
            body,
            paid,
            ..StreamState::default()
        };
        repay(&self.paid, &mut self.spare);
    }

    /// Buffers request body, gives the receive window back, and answers the request at its end.
    fn data(
        &mut self,
        site: &mut impl Site,
        out: &mut Vec<u8>,
        h: FrameHeader,
        payload: &[u8],
    ) -> Flow {
        if h.stream_id & 1 == 0 || h.stream_id > self.last_client_stream {
            return Err(H2Error::Protocol);
        }
        let flow = payload.len() as i64;
        self.recv_conn_window -= flow;
        if self.recv_conn_window < 0 {
            return Err(H2Error::Protocol);
        }
        restore_connection_credit(out, &mut self.recv_conn_window)?;
        let ended = h.has_flag(flags::END_STREAM);
        let Some(st) = self.streams.get_mut(&h.stream_id) else {
            self.closed_stream_frame(out, h.stream_id, ended);
            return GO_ON;
        };
        st.recv_window -= flow;
        if st.recv_window < 0 {
            return Err(H2Error::Protocol);
        }
        let data = strip_padding(payload, h.flags)?;
        let web = site.web();
        let overflow = match &mut st.web {
            // Paid for as it arrives, so it has no limit of its own.
            Some(body) => {
                let limit = web.map_or(0, |web| web.requests().limit());
                (!body.extend(data, limit)).then(|| {
                    let bytes = body.len() + data.len();
                    Overflow::Refused(if bytes > limit {
                        Refusal::TooLarge(bytes)
                    } else {
                        Refusal::Overloaded
                    })
                })
            }
            None => {
                let max = st.max_body.unwrap_or(usize::MAX);
                let capacity = st.body.capacity();
                if st.body.len().saturating_add(data.len()) > max {
                    Some(Overflow::TooLarge)
                } else if self.paid.reserve(&mut st.body, data.len(), max) {
                    st.paid += st.body.capacity() - capacity;
                    st.body.extend_from_slice(data);
                    None
                } else {
                    Some(Overflow::Unpaid)
                }
            }
        };
        let response = match overflow {
            // A stream that has ended needs no more credit.
            None if ended => return self.request(site, out, h.stream_id),
            None => {
                restore_receive_credit(out, h.stream_id, flow, &mut st.recv_window)?;
                return GO_ON;
            }
            Some(Overflow::Unpaid) => {
                self.close_stream(h.stream_id);
                self.resets
                    .send(out, h.stream_id, error_code::REFUSED_STREAM);
                return GO_ON;
            }
            Some(Overflow::TooLarge) => AppResponse::Status(STATUS_CONTENT_TOO_LARGE),
            Some(Overflow::Refused(refusal)) => {
                relayed(&web.map(|web| web.refuse(refusal)).unwrap_or_default())
            }
        };
        // The stream's window stays spent, so little more of the body comes.
        if let Some(st) = self.streams.remove(&h.stream_id) {
            self.retire(st);
        }
        self.queue_response(out, h.stream_id, response, !ended);
        GO_ON
    }

    /// Has the site answer the complete request on `sid`.
    fn request(&mut self, site: &mut impl Site, out: &mut Vec<u8>, sid: u32) -> Flow {
        let Some(mut st) = self.streams.remove(&sid) else {
            return GO_ON;
        };
        if !st.have_headers {
            return Err(H2Error::Protocol);
        }
        let reply = process_request(&mut st, sid, site);
        if matches!(reply, Reply::Full) {
            self.streams.insert(sid, st);
            self.stalled = Some(sid);
            return Ok(ControlFlow::Break(Need::Room));
        }
        self.retire(st);
        self.answered = true;
        let response = match reply {
            Reply::Status(status) => AppResponse::Status(status),
            Reply::Dns { wire, max_age } => AppResponse::Dns { wire, max_age },
            Reply::Http(response) if response.is_empty() => AppResponse::Reset,
            Reply::Http(response) => relayed(&response),
            Reply::LaterDns => {
                self.asked.insert(sid, Awaited::Dns);
                return GO_ON;
            }
            Reply::LaterHttp => {
                self.asked.insert(sid, Awaited::Http);
                return GO_ON;
            }
            Reply::Full | Reply::Silent => return Ok(ControlFlow::Break(Need::End)),
        };
        self.queue_response(out, sid, response, false);
        GO_ON
    }

    /// Sends the response headers and as much body as the windows allow; the rest stays pending.
    /// `request_open`: the request has not ended, and the response stops it once sent.
    fn queue_response(
        &mut self,
        out: &mut Vec<u8>,
        sid: u32,
        response: AppResponse<'_>,
        request_open: bool,
    ) {
        match response {
            AppResponse::Status(status) => {
                self.block.clear();
                hpack::encode_field(&mut self.block, ":status", status);
                // A 405 must list the accepted methods, or the client cannot know what to retry
                // with.
                if status == STATUS_METHOD_NOT_ALLOWED {
                    hpack::encode_field(&mut self.block, "allow", ALLOWED_METHODS);
                }
                let last = flags::END_HEADERS | flags::END_STREAM;
                write_frame(out, frame_type::HEADERS, last, sid, &self.block);
                self.forget(sid);
                if request_open {
                    self.resets.send(out, sid, error_code::NO_ERROR);
                }
            }
            AppResponse::Dns { wire, max_age } => {
                let cache_control = DohCacheControl(max_age).value();
                let fields = [
                    ("content-type", "application/dns-message"),
                    ("cache-control", cache_control.as_str()),
                ];
                let body = Cow::Borrowed(wire);
                self.queue_reply(out, sid, "200", fields.into_iter(), body, request_open);
            }
            AppResponse::Http(http) => {
                let (fields, body) = (field_pairs(&http.fields), Cow::Owned(http.body));
                self.queue_reply(out, sid, &http.status, fields, body, request_open);
            }
            AppResponse::Reset => {
                self.resets.send(out, sid, error_code::CANCEL);
                self.forget(sid);
            }
        }
    }

    /// Sends what the windows allow and pays for the rest to wait, or cancels the stream.
    fn queue_reply<'f>(
        &mut self,
        out: &mut Vec<u8>,
        sid: u32,
        status: &str,
        fields: impl Iterator<Item = (&'f str, &'f str)>,
        body: Cow<'_, [u8]>,
        request_open: bool,
    ) {
        let window = self.send_stream_windows.get(&sid).copied().unwrap_or(0);
        let sendable = usize::try_from(self.send_conn_window.min(window)).unwrap_or(0);
        let waits = body.len().saturating_sub(sendable);
        let held = match &body {
            _ if waits == 0 => 0,
            Cow::Borrowed(_) => waits,
            Cow::Owned(body) => body.capacity(),
        };
        if !self.paid.resize(0, held) {
            self.forget(sid);
            self.resets.send(out, sid, error_code::CANCEL);
            return;
        }
        self.block.clear();
        hpack::encode_field(&mut self.block, ":status", status);
        for (name, value) in fields {
            hpack::encode_field(&mut self.block, name, value);
        }
        // A usize has at most 20 digits.
        let length = StackStr::<20>::new(body.len());
        hpack::encode_field(&mut self.block, "content-length", length.as_str());
        let flags = if body.is_empty() {
            flags::END_HEADERS | flags::END_STREAM
        } else {
            flags::END_HEADERS
        };
        out.reserve(2 * FRAME_HEADER_LEN + self.block.len() + body.len() - waits);
        write_frame(out, frame_type::HEADERS, flags, sid, &self.block);
        if let Some(window) = self.send_stream_windows.get_mut(&sid) {
            let windows = (window, &mut self.send_conn_window);
            let offset = send_data(out, sid, &body, 0, windows, self.peer_max_frame);
            if waits > 0 {
                let (body, offset) = match body {
                    Cow::Borrowed(body) => (body[offset..].to_vec(), 0),
                    Cow::Owned(body) => (body, offset),
                };
                let pending = PendingBody {
                    body,
                    offset,
                    request_open,
                };
                self.pending.insert(sid, pending);
                return;
            }
        }
        self.send_stream_windows.remove(&sid);
        if request_open {
            self.resets.send(out, sid, error_code::NO_ERROR);
        }
    }

    /// Sends waiting responses as far as the windows allow.
    fn flush(&mut self, out: &mut Vec<u8>) {
        if self.pending.is_empty() || self.send_conn_window <= 0 {
            return;
        }
        let start = out.len();
        self.pending.retain(|&sid, pending| {
            let Some(window) = self.send_stream_windows.get_mut(&sid) else {
                return true;
            };
            let windows = (window, &mut self.send_conn_window);
            let (body, offset) = (&pending.body, pending.offset);
            pending.offset = send_data(out, sid, body, offset, windows, self.peer_max_frame);
            if pending.offset < pending.body.len() {
                return true;
            }
            self.send_stream_windows.remove(&sid);
            self.paid.resize(pending.body.capacity(), 0);
            if pending.request_open {
                self.resets.send(out, sid, error_code::NO_ERROR);
            }
            false
        });
        self.moved += out.len() - start;
    }

    /// Drops what is left of a response and the stream's send window.
    fn forget(&mut self, sid: u32) {
        if let Some(pending) = self.pending.remove(&sid) {
            self.paid.resize(pending.body.capacity(), 0);
        }
        if let Some(awaited) = self.asked.get_mut(&sid) {
            *awaited = Awaited::Nothing;
        }
        self.send_stream_windows.remove(&sid);
    }
}

/// Exceeding `MAX_WINDOW` is FLOW_CONTROL_ERROR; letting it through would wrap the window and
/// defeat flow control.
fn add_window(current: i64, increment: u32) -> Result<i64, H2Error> {
    let next = current
        .checked_add(i64::from(increment))
        .ok_or(H2Error::Protocol)?;
    if next > MAX_WINDOW {
        return Err(H2Error::Protocol);
    }
    Ok(next)
}

/// Gives the connection credit DATA spent back once half the window is spent, so the client always
/// has at least half to send in and one WINDOW_UPDATE answers many requests.
fn restore_connection_credit(out: &mut Vec<u8>, window: &mut i64) -> Result<(), H2Error> {
    let spent = INITIAL_WINDOW - *window;
    if spent < INITIAL_WINDOW / 2 {
        return Ok(());
    }
    restore_receive_credit(out, 0, spent, window)
}

/// Gives `amount` of receive window back on stream `sid`, or on the connection when it is 0.
fn restore_receive_credit(
    out: &mut Vec<u8>,
    sid: u32,
    amount: i64,
    window: &mut i64,
) -> Result<(), H2Error> {
    if amount <= 0 {
        return Ok(());
    }
    let increment = u32::try_from(amount).map_err(|_| H2Error::Protocol)?;
    *window = add_window(*window, increment)?;
    let payload = increment.to_be_bytes();
    write_frame(out, frame_type::WINDOW_UPDATE, 0, sid, &payload);
    Ok(())
}

/// Sends `body` from `offset` as far as both windows allow; returns how far it got.
fn send_data(
    out: &mut Vec<u8>,
    sid: u32,
    body: &[u8],
    mut offset: usize,
    (stream_window, conn_window): (&mut i64, &mut i64),
    max_frame: usize,
) -> usize {
    while offset < body.len() {
        let available = usize::try_from((*conn_window).min(*stream_window)).unwrap_or(0);
        if available == 0 {
            break;
        }
        let end = offset + (body.len() - offset).min(max_frame).min(available);
        let flags = if end == body.len() {
            flags::END_STREAM
        } else {
            0
        };
        write_frame(out, frame_type::DATA, flags, sid, &body[offset..end]);
        // Within windows of 31 bits.
        let used = (end - offset) as i64;
        *conn_window -= used;
        *stream_window -= used;
        offset = end;
    }
    offset
}

fn write_goaway(out: &mut Vec<u8>, last_stream: u32, code: u32) {
    let mut payload = [0u8; 8];
    payload[..4].copy_from_slice(&last_stream.to_be_bytes());
    payload[4..].copy_from_slice(&code.to_be_bytes());
    write_frame(out, frame_type::GOAWAY, 0, 0, &payload);
}

fn process_request<'s, S: Site>(st: &mut StreamState, sid: u32, site: &'s mut S) -> Reply<'s> {
    if let Some(body) = st.web.take() {
        let limit = site.web().map_or(0, |web| web.requests().limit());
        return match web_request(&st.headers, body, limit) {
            Ok(request) => site.ask(sid, Request::Web(request)),
            Err(NotRelayed::Refused(refusal)) => Reply::Http(
                site.web()
                    .map(|web| web.refuse(refusal))
                    .unwrap_or_default(),
            ),
            Err(NotRelayed::Malformed) => Reply::Status(STATUS_BAD_REQUEST),
        };
    }
    match valid_doh_request_headers(&st.headers, st.body.len()) {
        Ok((method, target, media)) => ask(site, sid, method, target, media, &st.body),
        Err(status) => Reply::Status(status),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/server/h2/mod.rs"]
mod tests;
