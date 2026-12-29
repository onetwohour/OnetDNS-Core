//! HTTP/2 connections (RFC 9113): the frame loop, flow control, stream and buffer limits, and
//! graceful shutdown.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};

use onetdns_core::memory::{Buffer, Share};

use super::headers::{valid_doh_request_headers, MAX_H2_BODY};
use super::oblivious::{route_oblivious, route_ohttp, Oblivious, ObliviousHttp, Route};
use super::target::{get_dns_param, match_doh_path};
use super::web::{h2_serves_dns, relayed, web_request, NotRelayed, Refusal, Web};
use super::{
    AppResponse, DohAnswer, DohCacheControl, Media, StackStr, ALLOWED_METHODS, MAX_H2_RESPONSE,
    STATUS_BAD_GATEWAY, STATUS_BAD_REQUEST, STATUS_METHOD_NOT_ALLOWED,
};
use crate::fields::Fields;
use crate::frame::{self, error_code, flags, frame_type, settings, FrameHeader, DEFAULT_MAX_FRAME};
use crate::hpack::{self, Decoder, MAX_DECODED_HEADER_LIST};
use crate::wire::{
    read_exact, read_frame_into, send_frame, strip_headers, strip_padding, Outgoing,
};
use crate::{reserve_within, valid_trailer_section, H2Error};

struct StreamState {
    headers: Fields,
    /// A DNS request's body.
    body: Vec<u8>,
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
            have_headers: false,
            end_stream: false,
            recv_window: INITIAL_WINDOW,
            web: None,
        }
    }
}

impl StreamState {
    /// A new stream's state in this one's buffers, so the new stream need not allocate them. A
    /// body buffer larger than any DNS request is not kept.
    fn reused(mut self) -> Self {
        self.headers.clear();
        self.body.clear();
        if self.body.capacity() > MAX_H2_BODY {
            self.body = Vec::new();
        }
        Self {
            headers: self.headers,
            body: self.body,
            ..Self::default()
        }
    }
}

/// A request body the connection will not hold, and what becomes of its stream.
enum Overflow {
    /// A DNS body past its limits: the stream is reset.
    Reset,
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

/// The streams this side reset most recently. The client may have sent frames on a stream before
/// it read the RST_STREAM, and RFC 9113 has them ignored rather than answered. It sent them while
/// it counted that stream and every stream reset after it as open, so once it has the SETTINGS
/// that limit open streams, no more than `MAX_H2_STREAMS` need remembering.
#[derive(Default)]
struct ResetStreams {
    ids: Vec<u32>,
    /// The entry the next reset replaces once `ids` is full.
    oldest: usize,
}

impl ResetStreams {
    /// Resets a stream; the connection stays up.
    fn send<S: Write>(&mut self, stream: &mut S, sid: u32, code: u32) -> Result<(), H2Error> {
        let len = self.ids.len();
        if len < MAX_H2_STREAMS {
            reserve_within(&mut self.ids, len + 1, MAX_H2_STREAMS);
            self.ids.push(sid);
        } else {
            self.ids[self.oldest] = sid;
            self.oldest = (self.oldest + 1) % MAX_H2_STREAMS;
        }
        send_frame(stream, frame_type::RST_STREAM, 0, sid, &code.to_be_bytes())
    }

    fn contains(&self, sid: u32) -> bool {
        self.ids.contains(&sid)
    }
}

const MAX_H2_STREAMS: usize = 128;

const MAX_H2_HEADER_BLOCK: usize = 32 * 1024;

/// Header bytes buffered across the whole connection. A per-stream cap is not enough: many streams
/// each filling a little would grow without bound.
const MAX_H2_BUFFERED_HEADERS: usize = 1024 * 1024;

const MAX_H2_BUFFERED_REQUESTS: usize = 1024 * 1024;

/// Unsent response bytes across the connection; stops a client that never opens its window.
const MAX_H2_BUFFERED_RESPONSES: usize = 1024 * 1024;

const INITIAL_WINDOW: i64 = 65_535;

/// Exceeding it is FLOW_CONTROL_ERROR.
const MAX_WINDOW: i64 = 0x7fff_ffff;
/// The highest stream ID, named by the GOAWAY that announces a shutdown before the last stream is
/// known.
const MAX_STREAM_ID: u32 = 0x7fff_ffff;
/// Sent with that GOAWAY. Its acknowledgement comes after every stream the client opened before it
/// read the GOAWAY.
const DRAIN_PING: [u8; 8] = *b"draining";

/// Open streams: those still receiving plus those with a response pending.
fn concurrent_streams(
    streams: &HashMap<u32, StreamState>,
    pending: &HashMap<u32, PendingBody>,
) -> usize {
    streams.len().saturating_add(pending.len())
}

/// Serves one DoH connection over HTTP/2. A path segment under `expected_path` is the client's
/// token.
///
/// `handler` turns the query wire and token into a response. `None` means no answer: the
/// connection closes without sending anything, since a 5xx would make the client resend the query.
pub fn serve_doh<S, H>(stream: &mut S, expected_path: &str, handler: H) -> Result<(), H2Error>
where
    S: Read + Write,
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
{
    serve_doh_with_deadline_reset(
        stream,
        expected_path,
        handler,
        |_| {},
        &AtomicBool::new(false),
        None,
        None,
    )
}

/// Calls `reset_deadline` after each complete request, so idle connections time out while busy ones
/// stay open.
///
/// Once `draining` is set, the next frame boundary starts the graceful shutdown of RFC 9113: a
/// GOAWAY naming the highest stream ID and a PING. Streams the client opened before it read that
/// GOAWAY arrive before the PING acknowledgement, and are taken. The acknowledgement brings a second
/// GOAWAY naming the last stream taken; later streams are refused, and the connection closes when
/// the streams it took are answered. A read that fails while draining, which is how an idle
/// connection ends then, sends that second GOAWAY first, so the client knows which requests were
/// not processed and can send them elsewhere.
///
/// Without `oblivious` or `ohttp`, Oblivious DoH or Oblivious HTTP requests get the status of any
/// unsupported media type.
pub fn serve_doh_with_deadline_reset<S, H, R>(
    stream: &mut S,
    expected_path: &str,
    handler: H,
    reset_deadline: R,
    draining: &AtomicBool,
    oblivious: Option<&dyn Oblivious>,
    ohttp: Option<&dyn ObliviousHttp>,
) -> Result<(), H2Error>
where
    S: Read + Write,
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
    R: FnMut(&mut S),
{
    serve_h2(
        stream,
        expected_path,
        handler,
        reset_deadline,
        draining,
        oblivious,
        ohttp,
        None,
    )
}

/// `serve_doh_with_deadline_reset`, with non-DNS requests sent to `web` on this thread.
#[allow(clippy::too_many_arguments)]
pub fn serve_shared_with_deadline_reset<S, H, R>(
    stream: &mut S,
    expected_path: &str,
    handler: H,
    reset_deadline: R,
    draining: &AtomicBool,
    oblivious: Option<&dyn Oblivious>,
    ohttp: Option<&dyn ObliviousHttp>,
    web: &dyn Web,
) -> Result<(), H2Error>
where
    S: Read + Write,
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
    R: FnMut(&mut S),
{
    serve_h2(
        stream,
        expected_path,
        handler,
        reset_deadline,
        draining,
        oblivious,
        ohttp,
        Some(web),
    )
}

#[allow(clippy::too_many_arguments)]
fn serve_h2<S, H, R>(
    stream: &mut S,
    expected_path: &str,
    handler: H,
    mut reset_deadline: R,
    draining: &AtomicBool,
    oblivious: Option<&dyn Oblivious>,
    ohttp: Option<&dyn ObliviousHttp>,
    web: Option<&dyn Web>,
) -> Result<(), H2Error>
where
    S: Read + Write,
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
    R: FnMut(&mut S),
{
    reset_deadline(stream);
    let mut pf = [0u8; 24];
    read_exact(stream, &mut pf)?;
    if pf != frame::PREFACE {
        return Err(H2Error::Protocol);
    }

    let mut settings_payload = [0u8; 18];
    settings_payload[..2].copy_from_slice(&settings::MAX_CONCURRENT_STREAMS.to_be_bytes());
    settings_payload[2..6].copy_from_slice(&(MAX_H2_STREAMS as u32).to_be_bytes());
    settings_payload[6..8].copy_from_slice(&settings::MAX_HEADER_LIST_SIZE.to_be_bytes());
    settings_payload[8..12].copy_from_slice(&(MAX_DECODED_HEADER_LIST as u32).to_be_bytes());
    // ENABLE_PUSH is 0.
    settings_payload[12..14].copy_from_slice(&settings::ENABLE_PUSH.to_be_bytes());
    let mut out = Outgoing::new(stream);
    send_frame(&mut out, frame_type::SETTINGS, 0, 0, &settings_payload)?;

    let mut conn = Connection::new(expected_path, handler, oblivious, ohttp, web);
    let served = conn.serve(&mut out, reset_deadline, draining);
    // Frames queued when the connection ends, such as a GOAWAY naming its error, still go out.
    served.and(out.send())
}

/// One HTTP/2 connection: the requests it serves and the state it keeps between frames.
struct Connection<'a, H> {
    expected_path: &'a str,
    handler: H,
    /// A stream opened or a request was answered since the deadline last moved.
    progressed: bool,
    oblivious: Option<&'a dyn Oblivious>,
    ohttp: Option<&'a dyn ObliviousHttp>,
    web: Option<&'a dyn Web>,
    dec: Decoder,
    streams: HashMap<u32, StreamState>,
    /// Header list and body bytes that `streams` hold.
    buffered_headers: usize,
    buffered_requests: usize,
    /// The next stream's state, in the buffers of the last finished stream. It also takes the
    /// header blocks no stream keeps, a refused stream's and trailers, which are decoded only to
    /// keep the HPACK table in step and to check the trailers.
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
    shutdown_announced: bool,
    /// The GOAWAY naming the last stream taken.
    goaway_sent: bool,
}

impl<'a, H> Connection<'a, H>
where
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
{
    fn new(
        expected_path: &'a str,
        handler: H,
        oblivious: Option<&'a dyn Oblivious>,
        ohttp: Option<&'a dyn ObliviousHttp>,
        web: Option<&'a dyn Web>,
    ) -> Self {
        Self {
            expected_path,
            handler,
            progressed: false,
            oblivious,
            ohttp,
            web,
            dec: Decoder::new(4096),
            streams: HashMap::new(),
            buffered_headers: 0,
            buffered_requests: 0,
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
            shutdown_announced: false,
            goaway_sent: false,
        }
    }

    /// Exchanges frames until the connection ends. `reset_deadline` runs when a stream opens or a
    /// request is answered.
    fn serve<S, R>(
        &mut self,
        out: &mut Outgoing<&mut S>,
        mut reset_deadline: R,
        draining: &AtomicBool,
    ) -> Result<(), H2Error>
    where
        S: Read + Write,
        R: FnMut(&mut S),
    {
        let mut peer_settings_seen = false;
        let mut payload = Vec::new();
        loop {
            flush_pending(
                out,
                &mut self.pending,
                &mut self.send_stream_windows,
                &mut self.send_conn_window,
                self.peer_max_frame,
                &mut self.resets,
            )?;

            if !self.shutdown_announced && draining.load(Ordering::Relaxed) {
                send_goaway(out, MAX_STREAM_ID, error_code::NO_ERROR)?;
                send_frame(out, frame_type::PING, 0, 0, &DRAIN_PING)?;
                self.shutdown_announced = true;
            }
            if self.goaway_sent
                && self.streams.is_empty()
                && self.pending.is_empty()
                && self.cont_stream.is_none()
            {
                return Ok(());
            }

            out.send()?;
            let h = match read_frame_into(out.stream(), &mut payload) {
                Ok(h) => h,
                Err(H2Error::Closed) => return Ok(()),
                Err(H2Error::Io) if draining.load(Ordering::Relaxed) => {
                    if !self.goaway_sent {
                        let _ = send_goaway(out, self.last_client_stream, error_code::NO_ERROR);
                        let _ = out.send();
                    }
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            if !peer_settings_seen {
                if h.frame_type != frame_type::SETTINGS || h.has_flag(flags::ACK) {
                    return Err(H2Error::Protocol);
                }
                peer_settings_seen = true;
            }
            if self.cont_stream.is_some()
                && !(h.frame_type == frame_type::CONTINUATION
                    && self.cont_stream == Some(h.stream_id))
            {
                return Err(H2Error::Protocol);
            }
            let flow = self.frame(out, h, &payload);
            if std::mem::take(&mut self.progressed) {
                reset_deadline(out.stream());
            }
            if flow?.is_break() {
                return Ok(());
            }
        }
    }

    /// Handles one frame. Breaks when the connection ends without an error.
    fn frame<S: Write>(
        &mut self,
        stream: &mut S,
        h: FrameHeader,
        payload: &[u8],
    ) -> Result<ControlFlow<()>, H2Error> {
        match h.frame_type {
            frame_type::SETTINGS if !h.has_flag(flags::ACK) => {
                if h.stream_id != 0 || payload.len() % 6 != 0 {
                    return Err(H2Error::Protocol);
                }
                self.apply_settings(payload)?;
                send_frame(stream, frame_type::SETTINGS, flags::ACK, 0, &[])?;
            }
            frame_type::SETTINGS if (h.stream_id != 0 || !payload.is_empty()) => {
                return Err(H2Error::Protocol);
            }
            frame_type::PING if !h.has_flag(flags::ACK) => {
                if h.stream_id != 0 || payload.len() != 8 {
                    return Err(H2Error::Protocol);
                }
                send_frame(stream, frame_type::PING, flags::ACK, 0, payload)?;
            }
            frame_type::PING if (h.stream_id != 0 || payload.len() != 8) => {
                return Err(H2Error::Protocol);
            }
            frame_type::PING
                if self.shutdown_announced && !self.goaway_sent && payload == DRAIN_PING =>
            {
                send_goaway(stream, self.last_client_stream, error_code::NO_ERROR)?;
                self.goaway_sent = true;
            }
            frame_type::GOAWAY => {
                if h.stream_id != 0 || payload.len() < 8 {
                    return Err(H2Error::Protocol);
                }
                return Ok(ControlFlow::Break(()));
            }
            frame_type::RST_STREAM => {
                if h.stream_id == 0 || payload.len() != 4 {
                    return Err(H2Error::Protocol);
                }
                self.close_stream(h.stream_id);
                self.pending.remove(&h.stream_id);
            }
            frame_type::WINDOW_UPDATE => self.window_update(h, payload)?,
            frame_type::PRIORITY if (h.stream_id == 0 || payload.len() != 5) => {
                return Err(H2Error::Protocol);
            }
            frame_type::PUSH_PROMISE => return Err(H2Error::Protocol),
            frame_type::HEADERS => return self.headers(stream, h, payload),
            frame_type::CONTINUATION => return self.continuation(stream, h, payload),
            frame_type::DATA => return self.data(stream, h, payload),
            _ => {}
        }
        Ok(ControlFlow::Continue(()))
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

                settings::HEADER_TABLE_SIZE
                | settings::MAX_CONCURRENT_STREAMS
                | settings::MAX_HEADER_LIST_SIZE => {}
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

    /// Opens a stream, or refuses one and still decodes its header block.
    fn headers<S: Write>(
        &mut self,
        stream: &mut S,
        h: FrameHeader,
        payload: &[u8],
    ) -> Result<ControlFlow<()>, H2Error> {
        if h.stream_id == 0 || h.stream_id & 1 == 0 {
            return Err(H2Error::Protocol);
        }
        if h.stream_id <= self.last_client_stream {
            return self.trailers(stream, h, payload);
        }
        self.last_client_stream = h.stream_id;
        let block = strip_headers(payload, h.flags)?;
        if self.goaway_sent || concurrent_streams(&self.streams, &self.pending) >= MAX_H2_STREAMS {
            // Decoded all the same: HPACK state belongs to the connection. A block that
            // continues is collected for a stream that is not kept, then dropped.
            if h.has_flag(flags::END_HEADERS) {
                decode_unkept(&mut self.dec, block, &mut self.spare.headers)?;
            } else {
                self.continue_block(h.stream_id, block);
            }
            self.resets
                .send(stream, h.stream_id, error_code::REFUSED_STREAM)?;
            return Ok(ControlFlow::Continue(()));
        }
        if block.len() > MAX_H2_HEADER_BLOCK {
            return undecoded_header_block(stream, self.last_client_stream);
        }

        self.progressed = true;
        self.send_stream_windows
            .insert(h.stream_id, self.peer_initial_window);
        let mut st = std::mem::take(&mut self.spare);
        st.end_stream = h.has_flag(flags::END_STREAM);
        if !h.has_flag(flags::END_HEADERS) {
            self.streams.insert(h.stream_id, st);
            self.continue_block(h.stream_id, block);
            return Ok(ControlFlow::Continue(()));
        }
        self.dec
            .decode(block, &mut st.headers)
            .ok_or(H2Error::Protocol)?;
        self.streams.insert(h.stream_id, st);
        self.headers_complete(stream, h.stream_id)
    }

    fn continue_block(&mut self, sid: u32, block: &[u8]) {
        self.cont_block.clear();
        self.cont_block.extend_from_slice(block);
        self.cont_stream = Some(sid);
    }

    fn continuation<S: Write>(
        &mut self,
        stream: &mut S,
        h: FrameHeader,
        payload: &[u8],
    ) -> Result<ControlFlow<()>, H2Error> {
        if self.cont_stream != Some(h.stream_id) {
            return Err(H2Error::Protocol);
        }
        if self.cont_block.len().saturating_add(payload.len()) > MAX_H2_HEADER_BLOCK {
            return undecoded_header_block(stream, self.last_client_stream);
        }
        self.cont_block.extend_from_slice(payload);
        if !h.has_flag(flags::END_HEADERS) {
            return Ok(ControlFlow::Continue(()));
        }
        self.cont_stream = None;
        if std::mem::take(&mut self.cont_trailers) {
            let valid = decode_trailers(&mut self.dec, &self.cont_block, &mut self.spare.headers);
            self.cont_block.clear();
            return self.request_ended(stream, h.stream_id, valid?);
        }
        let decoded = match self.streams.get_mut(&h.stream_id) {
            Some(st) => self
                .dec
                .decode(&self.cont_block, &mut st.headers)
                .ok_or(H2Error::Protocol),
            None => decode_unkept(&mut self.dec, &self.cont_block, &mut self.spare.headers),
        };
        self.cont_block.clear();
        decoded?;
        self.headers_complete(stream, h.stream_id)
    }

    /// A header block on a stream already open carries its trailers, which end it (RFC 9113).
    fn trailers<S: Write>(
        &mut self,
        stream: &mut S,
        h: FrameHeader,
        payload: &[u8],
    ) -> Result<ControlFlow<()>, H2Error> {
        if !h.has_flag(flags::END_STREAM) {
            return Err(H2Error::Protocol);
        }
        let block = strip_headers(payload, h.flags)?;
        if block.len() > MAX_H2_HEADER_BLOCK {
            return undecoded_header_block(stream, self.last_client_stream);
        }
        if !h.has_flag(flags::END_HEADERS) {
            self.continue_block(h.stream_id, block);
            self.cont_trailers = true;
            return Ok(ControlFlow::Continue(()));
        }
        let valid = decode_trailers(&mut self.dec, block, &mut self.spare.headers)?;
        self.request_ended(stream, h.stream_id, valid)
    }

    /// Ends a request on its trailers and answers it, with 400 if RFC 9113 does not allow them. On
    /// a stream no longer receiving they are a closed stream's frame.
    fn request_ended<S: Write>(
        &mut self,
        stream: &mut S,
        sid: u32,
        valid: bool,
    ) -> Result<ControlFlow<()>, H2Error> {
        match self.streams.get_mut(&sid) {
            Some(st) if valid => {
                st.end_stream = true;
                return self.answer(stream, sid);
            }
            Some(_) => {
                self.close_stream(sid);
                let response = AppResponse::Status(STATUS_BAD_REQUEST);
                self.queue_response(stream, sid, response, false, false)?;
            }
            None => self.closed_stream_frame(stream, sid, true)?,
        }
        Ok(ControlFlow::Continue(()))
    }

    /// A frame on a stream that no longer receives: the rest of a request answered before it ended,
    /// a frame the client sent before it read this side's RST_STREAM, which is ignored, or an error
    /// that resets the stream.
    fn closed_stream_frame<S: Write>(
        &mut self,
        stream: &mut S,
        sid: u32,
        end_stream: bool,
    ) -> Result<(), H2Error> {
        match self.pending.get_mut(&sid) {
            Some(response) if response.request_open => response.request_open = !end_stream,
            _ if self.resets.contains(sid) => {}
            _ => {
                self.pending.remove(&sid);
                self.send_stream_windows.remove(&sid);
                self.resets.send(stream, sid, error_code::STREAM_CLOSED)?;
            }
        }
        Ok(())
    }

    /// Counts a kept stream's decoded header list against the connection's limit, and answers the
    /// request if its body is complete. The decoder holds each list to its own limit.
    fn headers_complete<S: Write>(
        &mut self,
        stream: &mut S,
        sid: u32,
    ) -> Result<ControlFlow<()>, H2Error> {
        let Some(st) = self.streams.get_mut(&sid) else {
            return Ok(ControlFlow::Continue(()));
        };
        self.buffered_headers += st.headers.list_size();
        if self.buffered_headers > MAX_H2_BUFFERED_HEADERS {
            self.close_stream(sid);
            self.resets.send(stream, sid, error_code::CANCEL)?;
            return Ok(ControlFlow::Continue(()));
        }
        st.web = self
            .web
            .filter(|_| !h2_serves_dns(&st.headers, self.expected_path, self.ohttp))
            .map(|web| Buffer::new(Share::new(web.requests().clone())));
        st.have_headers = true;
        if !st.end_stream {
            return Ok(ControlFlow::Continue(()));
        }
        self.answer(stream, sid)
    }

    /// Forgets a stream that is still receiving, keeping its buffers for the next one.
    fn close_stream(&mut self, sid: u32) {
        if let Some(st) = self.take_stream(sid) {
            self.spare = st.reused();
        }
        self.send_stream_windows.remove(&sid);
    }

    fn take_stream(&mut self, sid: u32) -> Option<StreamState> {
        let st = self.streams.remove(&sid)?;
        self.buffered_headers -= st.headers.list_size();
        self.buffered_requests -= st.body.len();
        Some(st)
    }

    /// Buffers request body, gives the receive window back, and answers the request at its end.
    fn data<S: Write>(
        &mut self,
        stream: &mut S,
        h: FrameHeader,
        payload: &[u8],
    ) -> Result<ControlFlow<()>, H2Error> {
        if h.stream_id & 1 == 0 || h.stream_id > self.last_client_stream {
            return Err(H2Error::Protocol);
        }
        let flow = i64::try_from(payload.len()).map_err(|_| H2Error::Protocol)?;
        self.recv_conn_window -= flow;
        if self.recv_conn_window < 0 {
            return Err(H2Error::Protocol);
        }
        restore_connection_credit(stream, &mut self.recv_conn_window)?;
        let ended = h.has_flag(flags::END_STREAM);
        let web_limit = self.web.map_or(0, |web| web.requests().limit());
        let Some(st) = self.streams.get_mut(&h.stream_id) else {
            self.closed_stream_frame(stream, h.stream_id, ended)?;
            return Ok(ControlFlow::Continue(()));
        };
        st.recv_window -= flow;
        if st.recv_window < 0 {
            return Err(H2Error::Protocol);
        }
        let data = strip_padding(payload, h.flags)?;
        let overflow = match &mut st.web {
            // Paid for as it arrives, so it has no limit of its own.
            Some(body) => (!body.extend(data, web_limit)).then(|| {
                let bytes = body.len() + data.len();
                Overflow::Refused(if bytes > web_limit {
                    Refusal::TooLarge(bytes)
                } else {
                    Refusal::Overloaded
                })
            }),
            None => {
                let too_large = st.body.len().saturating_add(data.len()) > MAX_H2_BODY
                    || self.buffered_requests.saturating_add(data.len()) > MAX_H2_BUFFERED_REQUESTS;
                if !too_large {
                    st.body.extend_from_slice(data);
                    self.buffered_requests += data.len();
                }
                too_large.then_some(Overflow::Reset)
            }
        };
        match overflow {
            // A stream that has ended needs no more credit.
            None if ended => return self.answer(stream, h.stream_id),
            None => restore_receive_credit(stream, h.stream_id, flow, &mut st.recv_window)?,
            Some(Overflow::Reset) => {
                self.close_stream(h.stream_id);
                self.pending.remove(&h.stream_id);
                self.resets.send(stream, h.stream_id, error_code::CANCEL)?;
            }
            // The stream's window stays spent, so little more of the body comes.
            Some(Overflow::Refused(refusal)) => {
                self.refuse_web(stream, h.stream_id, refusal, !ended)?;
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Answers a web request whose body the memory for web requests cannot pay for with the web
    /// server's refusal, which it records.
    fn refuse_web<S: Write>(
        &mut self,
        stream: &mut S,
        sid: u32,
        refusal: Refusal,
        request_open: bool,
    ) -> Result<(), H2Error> {
        if let Some(st) = self.take_stream(sid) {
            self.spare = st.reused();
        }
        let response = self
            .web
            .map_or(AppResponse::Status(STATUS_BAD_GATEWAY), |web| {
                relayed(&web.refuse(refusal))
            });
        self.queue_response(stream, sid, response, request_open, false)
    }

    /// Answers the complete request on `sid`. Breaks when the handler chose not to answer: the
    /// connection then closes with nothing sent.
    fn answer<S: Write>(&mut self, stream: &mut S, sid: u32) -> Result<ControlFlow<()>, H2Error> {
        let Some(mut st) = self.take_stream(sid) else {
            return Ok(ControlFlow::Continue(()));
        };
        let response = process_request(
            &mut st,
            self.expected_path,
            &self.handler,
            self.oblivious,
            self.ohttp,
            self.web,
        );
        self.spare = st.reused();
        let Some(response) = response? else {
            return Ok(ControlFlow::Break(()));
        };
        self.progressed = true;
        self.queue_response(stream, sid, response, false, true)?;
        Ok(ControlFlow::Continue(()))
    }

    /// Sends the response headers and as much body as the windows allow; the rest stays pending.
    /// `request_open`: the request has not ended, and the response stops it once sent. `handled`:
    /// the handler acted on the request.
    fn queue_response<S: Write>(
        &mut self,
        stream: &mut S,
        sid: u32,
        response: AppResponse,
        request_open: bool,
        handled: bool,
    ) -> Result<(), H2Error> {
        let reply = Reply {
            request_open,
            handled,
        };
        match response {
            AppResponse::Status(status) => {
                self.block.clear();
                hpack::encode_field(&mut self.block, ":status", status);
                // A 405 must list the accepted methods, or the client cannot know what to retry
                // with.
                if status == STATUS_METHOD_NOT_ALLOWED {
                    hpack::encode_field(&mut self.block, "allow", ALLOWED_METHODS);
                }
                send_frame(
                    stream,
                    frame_type::HEADERS,
                    flags::END_HEADERS | flags::END_STREAM,
                    sid,
                    &self.block,
                )?;
                self.pending.remove(&sid);
                self.send_stream_windows.remove(&sid);
                if request_open {
                    self.resets.send(stream, sid, error_code::NO_ERROR)?;
                }
            }
            AppResponse::Dns(answer) => {
                let cache_control = DohCacheControl(answer.max_age).value();
                let fields = [
                    ("content-type", "application/dns-message"),
                    ("cache-control", cache_control.as_str()),
                ];
                return self.queue_reply(
                    stream,
                    sid,
                    "200",
                    fields.into_iter(),
                    answer.body,
                    reply,
                );
            }
            AppResponse::Http(http) => {
                let fields = http
                    .fields
                    .iter()
                    .map(|(name, value)| (name.as_ref(), value.as_str()));
                return self.queue_reply(stream, sid, &http.status, fields, http.body, reply);
            }
            AppResponse::Reset => {
                self.resets.send(stream, sid, error_code::CANCEL)?;
                self.pending.remove(&sid);
                self.send_stream_windows.remove(&sid);
            }
        }
        Ok(())
    }

    /// Refused only when other responses are queued: alone, a response of any size is sent.
    fn queue_reply<'f, S: Write>(
        &mut self,
        stream: &mut S,
        sid: u32,
        status: &str,
        fields: impl Iterator<Item = (&'f str, &'f str)>,
        body: Vec<u8>,
        reply: Reply,
    ) -> Result<(), H2Error> {
        let buffered_responses = self.pending.values().fold(0usize, |size, response| {
            size.saturating_add(response.body.len().saturating_sub(response.offset))
        });
        if buffered_responses > 0
            && buffered_responses.saturating_add(body.len()) > MAX_H2_BUFFERED_RESPONSES
        {
            self.pending.remove(&sid);
            self.send_stream_windows.remove(&sid);
            // REFUSED_STREAM tells the client nothing was done, so it may send the request again
            // (RFC 9113).
            let code = if reply.handled {
                error_code::CANCEL
            } else {
                error_code::REFUSED_STREAM
            };
            return self.resets.send(stream, sid, code);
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
        send_frame(stream, frame_type::HEADERS, flags, sid, &self.block)?;
        if !body.is_empty() {
            let pending = PendingBody {
                body,
                offset: 0,
                request_open: reply.request_open,
            };
            self.pending.insert(sid, pending);
            return Ok(());
        }
        self.send_stream_windows.remove(&sid);
        if reply.request_open {
            self.resets.send(stream, sid, error_code::NO_ERROR)?;
        }
        Ok(())
    }
}

/// How a response leaves; see `Connection::queue_response`.
#[derive(Clone, Copy)]
struct Reply {
    request_open: bool,
    handled: bool,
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
fn restore_connection_credit<S: Write>(stream: &mut S, window: &mut i64) -> Result<(), H2Error> {
    let spent = INITIAL_WINDOW - *window;
    if spent < INITIAL_WINDOW / 2 {
        return Ok(());
    }
    restore_receive_credit(stream, 0, spent, window)
}

/// Gives `amount` of receive window back on stream `sid`, or on the connection when it is 0.
fn restore_receive_credit<S: Write>(
    stream: &mut S,
    sid: u32,
    amount: i64,
    window: &mut i64,
) -> Result<(), H2Error> {
    if amount <= 0 {
        return Ok(());
    }
    let increment = u32::try_from(amount).map_err(|_| H2Error::Protocol)?;
    *window = add_window(*window, increment)?;
    send_frame(
        stream,
        frame_type::WINDOW_UPDATE,
        0,
        sid,
        &increment.to_be_bytes(),
    )
}

/// Sends pending responses as far as the windows allow: the smaller of the connection and stream
/// windows, in frames of at most the max frame size. Only fully sent streams leave the list.
fn flush_pending<S: Write>(
    stream: &mut S,
    pending: &mut HashMap<u32, PendingBody>,
    stream_windows: &mut HashMap<u32, i64>,
    conn_window: &mut i64,
    peer_max_frame: usize,
    resets: &mut ResetStreams,
) -> Result<(), H2Error> {
    loop {
        let action = pending.iter().find_map(|(sid, body)| {
            let stream_window = *stream_windows.get(sid)?;
            let available = (*conn_window).min(stream_window);
            if available <= 0 {
                return None;
            }
            let rest = body.body.get(body.offset..).unwrap_or_default();
            let len = rest
                .len()
                .min(peer_max_frame)
                .min(usize::try_from(available).ok()?);
            Some((*sid, &rest[..len], len == rest.len()))
        });
        let Some((sid, chunk, last)) = action else {
            break;
        };
        let flags = if last { flags::END_STREAM } else { 0 };
        send_frame(stream, frame_type::DATA, flags, sid, chunk)?;
        let sent = chunk.len();
        let used = i64::try_from(sent).map_err(|_| H2Error::Protocol)?;
        *conn_window -= used;
        if let Some(window) = stream_windows.get_mut(&sid) {
            *window -= used;
        }
        if !last {
            if let Some(body) = pending.get_mut(&sid) {
                body.offset += sent;
            }
            continue;
        }
        stream_windows.remove(&sid);
        if pending.remove(&sid).is_some_and(|body| body.request_open) {
            resets.send(stream, sid, error_code::NO_ERROR)?;
        }
    }
    Ok(())
}

fn send_goaway<S: Write>(stream: &mut S, last_stream: u32, code: u32) -> Result<(), H2Error> {
    let mut payload = [0u8; 8];
    payload[..4].copy_from_slice(&(last_stream & 0x7fff_ffff).to_be_bytes());
    payload[4..].copy_from_slice(&code.to_be_bytes());
    send_frame(stream, frame_type::GOAWAY, 0, 0, &payload)
}

/// Decodes the block of a stream that is not kept into `scratch`, and leaves it empty. HPACK state
/// belongs to the connection, so every block is decoded.
fn decode_unkept(dec: &mut Decoder, block: &[u8], scratch: &mut Fields) -> Result<(), H2Error> {
    let decoded = dec.decode(block, scratch);
    scratch.clear();
    decoded.ok_or(H2Error::Protocol)
}

/// `decode_unkept` for trailers, which DoH does not read, saying whether RFC 9113 allows them.
fn decode_trailers(dec: &mut Decoder, block: &[u8], scratch: &mut Fields) -> Result<bool, H2Error> {
    let valid = dec
        .decode(block, scratch)
        .map(|()| valid_trailer_section(scratch));
    scratch.clear();
    valid.ok_or(H2Error::Protocol)
}

/// A header block left undecoded leaves the HPACK table out of step with the client's, so RFC 9113
/// ends the connection rather than the stream.
fn undecoded_header_block<S: Write, T>(stream: &mut S, last_stream: u32) -> Result<T, H2Error> {
    send_goaway(stream, last_stream, error_code::COMPRESSION_ERROR)?;
    Err(H2Error::Protocol)
}

/// GET decodes the base64url `dns` parameter; POST uses the body as is. `None` means the handler
/// chose not to answer.
fn process_request<H>(
    st: &mut StreamState,
    expected_path: &str,
    handler: &H,
    oblivious: Option<&dyn Oblivious>,
    ohttp: Option<&dyn ObliviousHttp>,
    web: Option<&dyn Web>,
) -> Result<Option<AppResponse>, H2Error>
where
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
{
    if !st.have_headers {
        return Err(H2Error::Protocol);
    }
    if let (Some(web), Some(body)) = (web, st.web.take()) {
        return Ok(Some(
            match web_request(&st.headers, body, web.requests().limit()) {
                Ok(request) => relayed(&web.answer(request)),
                Err(NotRelayed::Refused(refusal)) => relayed(&web.refuse(refusal)),
                Err(NotRelayed::Malformed) => AppResponse::Status(STATUS_BAD_REQUEST),
            },
        ));
    }
    let (method, path, media) = match valid_doh_request_headers(&st.headers, st.body.len()) {
        Ok(head) => head,
        Err(status) => return Ok(Some(AppResponse::Status(status))),
    };
    let path_only = path.split(|&b| b == b'?').next().unwrap_or(b"");
    let body_of = |kind| (media == Some(kind)).then_some(st.body.as_slice());
    match route_ohttp(method, path, body_of(Media::OhttpRequest), ohttp) {
        Route::Doh => {}
        Route::Respond(response) => return Ok(Some(response)),
        Route::Drop => return Ok(None),
    }
    match route_oblivious(
        method,
        path,
        body_of(Media::Oblivious),
        expected_path,
        oblivious,
    ) {
        Route::Doh => {}
        Route::Respond(response) => return Ok(Some(response)),
        Route::Drop => return Ok(None),
    }
    let token = match match_doh_path(path_only, expected_path) {
        Some(token) => token,
        None => return Ok(Some(AppResponse::Status("404"))),
    };
    let query = match method {
        b"POST" => Some(Cow::Borrowed(st.body.as_slice())),
        b"GET" => get_dns_param(path).map(Cow::Owned),
        _ => None,
    };
    Ok(Some(match query {
        Some(q) if !q.is_empty() => match handler(&q, token) {
            Ok(Some(answer)) if answer.body.len() <= MAX_H2_RESPONSE => AppResponse::Dns(answer),
            // An answer that cannot be sent is a server problem, so it stays 5xx.
            Ok(Some(_)) => AppResponse::Status(STATUS_BAD_GATEWAY),
            Ok(None) => return Ok(None),
            Err(status) => AppResponse::Status(status),
        },
        _ => AppResponse::Status(STATUS_BAD_REQUEST),
    }))
}

#[cfg(test)]
mod tests;
