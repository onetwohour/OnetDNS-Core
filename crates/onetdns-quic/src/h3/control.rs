//! The streams each side opens once: the control stream (RFC 9114) and the QPACK encoder and
//! decoder streams (RFC 9204), with the settings and QPACK state they carry.

use std::collections::{HashMap, HashSet};

use super::frames::{
    encode_frame, is_reserved_http2_frame, single_varint, Frames, FRAME_CANCEL_PUSH, FRAME_DATA,
    FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID, FRAME_PUSH_PROMISE, FRAME_SETTINGS,
};
use super::{close_with, fits_connection_buffer, hash_map_retained_bytes, H3Error};
use crate::conn::{Connection, QuicError, Role};
use crate::{qpack, varint};

pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
pub const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;

pub(super) const QPACK_CAPACITY: u64 = 4096;
const QPACK_BLOCKED: u64 = 16;

const MAX_H3_UNI_STREAMS: usize = 16;
const MAX_H3_UNI_BUFFER: usize = 64 * 1024;

pub(super) const UNI_CONTROL: u64 = 0x00;
const UNI_PUSH: u64 = 0x01;
const UNI_QPACK_ENCODER: u64 = 0x02;
const UNI_QPACK_DECODER: u64 = 0x03;

#[derive(Default)]
pub(super) struct PeerControl {
    /// The latest GOAWAY ID. From a server it is the first request stream it will not process; from
    /// a client, the first push ID it will not accept. RFC 9114 forbids it to grow.
    pub(super) goaway: Option<u64>,
    /// Cannot decrease.
    max_push_id: Option<u64>,
}

impl PeerControl {
    /// This side neither allows nor sends server push, so every CANCEL_PUSH ID is invalid. A
    /// server's GOAWAY may only carry a client-initiated bidirectional stream ID.
    fn on_frame(&mut self, frame_type: u64, payload: &[u8], role: Role) -> Result<(), H3Error> {
        match frame_type {
            FRAME_DATA | FRAME_HEADERS | FRAME_SETTINGS | FRAME_PUSH_PROMISE => {
                Err(H3Error::FrameUnexpected)
            }
            FRAME_MAX_PUSH_ID if role == Role::Client => Err(H3Error::FrameUnexpected),
            t if is_reserved_http2_frame(t) => Err(H3Error::FrameUnexpected),
            FRAME_CANCEL_PUSH => {
                single_varint(payload)?;
                Err(H3Error::IdError)
            }
            FRAME_GOAWAY => {
                let id = single_varint(payload)?;
                let request_stream = id & 0x03 == 0;
                if (role == Role::Client && !request_stream)
                    || self.goaway.is_some_and(|last| id > last)
                {
                    return Err(H3Error::IdError);
                }
                self.goaway = Some(id);
                Ok(())
            }
            FRAME_MAX_PUSH_ID => {
                let id = single_varint(payload)?;
                if self.max_push_id.is_some_and(|last| id < last) {
                    return Err(H3Error::IdError);
                }
                self.max_push_id = Some(id);
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// A message whose header sections wait for the QPACK table.
pub(super) struct Blocked {
    pub(super) id: u64,
    /// The insert count the table must reach.
    pub(super) waits_for: u64,
    pub(super) buf: Vec<u8>,
}

/// RFC 9204 makes exceeding the advertised blocked stream count QPACK_DECOMPRESSION_FAILED.
pub(super) fn hold_blocked(
    blocked: &mut Vec<Blocked>,
    buffered: usize,
    message: Blocked,
) -> Result<(), QuicError> {
    if blocked.len() >= QPACK_BLOCKED as usize {
        return Err(H3Error::DecompressionFailed.into());
    }
    if !fits_connection_buffer(buffered, message.buf.len()) {
        return Err(H3Error::ExcessiveLoad.into());
    }
    blocked.push(message);
    Ok(())
}

/// The held messages the table has caught up with, in the order they were held. A message is read
/// again only then: reading every one on each datagram would let a peer holding a megabyte of them
/// make each datagram cost that megabyte.
pub(super) fn take_unblocked(blocked: &mut Vec<Blocked>, insert_count: u64) -> Vec<Blocked> {
    blocked
        .extract_if(.., |message| message.waits_for <= insert_count)
        .collect()
}

/// A repeated setting is rejected: which value applies is undefined, and implementations that pick
/// differently can be played against each other.
fn parse_settings(payload: &[u8]) -> Result<Vec<(u64, u64)>, H3Error> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        let (id, n1) = varint::read(&payload[pos..]).ok_or(H3Error::FrameError)?;
        pos += n1;
        let (v, n2) = varint::read(&payload[pos..]).ok_or(H3Error::FrameError)?;
        pos += n2;
        if matches!(id, 0x02..=0x05) || !seen.insert(id) {
            return Err(H3Error::SettingsError);
        }
        out.push((id, v));
    }
    Ok(out)
}

pub(super) fn our_settings() -> Vec<u8> {
    let mut s = Vec::new();
    varint::write(&mut s, SETTINGS_QPACK_MAX_TABLE_CAPACITY);
    varint::write(&mut s, QPACK_CAPACITY);
    varint::write(&mut s, SETTINGS_QPACK_BLOCKED_STREAMS);
    varint::write(&mut s, QPACK_BLOCKED);
    varint::write(&mut s, SETTINGS_MAX_FIELD_SECTION_SIZE);
    varint::write(&mut s, qpack::MAX_FIELD_SECTION as u64);
    s
}

#[derive(Default)]
struct UniIn {
    buf: Vec<u8>,
    stype: Option<u64>,
    settings_seen: bool,
}

pub(super) struct QpackCtx {
    /// Decides which frames and streams the peer may send.
    role: Role,
    pub(super) enc: qpack::Encoder,
    pub(super) dec: qpack::Decoder,

    pub(super) ctrl_sid: Option<u64>,
    pub(super) enc_sid: Option<u64>,
    pub(super) dec_sid: Option<u64>,
    ctrl_sent: bool,
    enc_sent: bool,
    pub(super) dec_sent: bool,
    peer_ctrl_sid: Option<u64>,
    peer_enc_sid: Option<u64>,
    peer_dec_sid: Option<u64>,
    uni_in: HashMap<u64, UniIn>,
    pub(super) peer_control: PeerControl,
}

impl QpackCtx {
    pub(super) fn new(role: Role) -> Self {
        QpackCtx {
            role,
            enc: qpack::Encoder::new(),
            dec: qpack::Decoder::new(QPACK_CAPACITY as usize),
            ctrl_sid: None,
            enc_sid: None,
            dec_sid: None,
            ctrl_sent: false,
            enc_sent: false,
            dec_sent: false,
            peer_ctrl_sid: None,
            peer_enc_sid: None,
            peer_dec_sid: None,
            uni_in: HashMap::new(),
            peer_control: PeerControl::default(),
        }
    }

    pub(super) fn retained_payload_bytes(&self) -> usize {
        self.enc
            .retained_payload_bytes()
            .saturating_add(self.dec.retained_payload_bytes())
            .saturating_add(hash_map_retained_bytes(&self.uni_in))
            .saturating_add(self.uni_in.values().fold(0usize, |total, stream| {
                total.saturating_add(stream.buf.capacity())
            }))
    }

    pub(super) fn send_setup(&mut self, conn: &mut Connection) -> Result<(), QuicError> {
        if self.ctrl_sid.is_none() {
            self.ctrl_sid = Some(conn.open_uni_stream()?);
        }
        if self.enc_sid.is_none() {
            self.enc_sid = Some(conn.open_uni_stream()?);
        }
        if self.dec_sid.is_none() {
            self.dec_sid = Some(conn.open_uni_stream()?);
        }

        if !self.ctrl_sent {
            let mut data = Vec::new();
            varint::write(&mut data, UNI_CONTROL);
            encode_frame(&mut data, FRAME_SETTINGS, &our_settings());
            send_critical(conn, self.ctrl_sid.ok_or(QuicError::StreamLimit)?, &data)?;
            self.ctrl_sent = true;
        }
        if !self.enc_sent {
            let mut data = Vec::new();
            varint::write(&mut data, UNI_QPACK_ENCODER);
            send_critical(conn, self.enc_sid.ok_or(QuicError::StreamLimit)?, &data)?;
            self.enc_sent = true;
        }
        if !self.dec_sent {
            let mut data = Vec::new();
            varint::write(&mut data, UNI_QPACK_DECODER);
            send_critical(conn, self.dec_sid.ok_or(QuicError::StreamLimit)?, &data)?;
            self.dec_sent = true;
        }
        Ok(())
    }

    /// There is one control stream per connection; a second one, or one not starting with SETTINGS,
    /// closes the connection.
    pub(super) fn on_uni(&mut self, id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
        if !self.uni_in.contains_key(&id) && self.uni_in.len() >= MAX_H3_UNI_STREAMS {
            return Err(H3Error::ExcessiveLoad);
        }
        let critical = {
            let u = self.uni_in.entry(id).or_default();
            if u.buf.len().saturating_add(data.len()) > MAX_H3_UNI_BUFFER {
                return Err(H3Error::ExcessiveLoad);
            }
            u.buf.extend_from_slice(data);
            if u.stype.is_none() {
                match varint::read(&u.buf) {
                    Some((UNI_PUSH, _)) => {
                        return Err(match self.role {
                            Role::Server => H3Error::StreamCreation,
                            Role::Client => H3Error::IdError,
                        });
                    }
                    Some((t, n)) => {
                        let peer_sid = match t {
                            UNI_CONTROL => Some(&mut self.peer_ctrl_sid),
                            UNI_QPACK_ENCODER => Some(&mut self.peer_enc_sid),
                            UNI_QPACK_DECODER => Some(&mut self.peer_dec_sid),
                            _ => None,
                        };
                        if let Some(peer_sid) = peer_sid {
                            match *peer_sid {
                                Some(existing) if existing != id => {
                                    return Err(H3Error::StreamCreation)
                                }
                                None => *peer_sid = Some(id),
                                Some(_) => {}
                            }
                        }
                        u.stype = Some(t);
                        u.buf.drain(..n);
                    }
                    None if !fin => return Ok(()),
                    None => {}
                }
            }
            match u.stype {
                Some(UNI_CONTROL) => {
                    let mut frames = Frames::new(&u.buf);
                    for (t, payload) in frames.by_ref() {
                        if u.settings_seen {
                            self.peer_control.on_frame(t, payload, self.role)?;
                            continue;
                        }
                        if t != FRAME_SETTINGS {
                            return Err(H3Error::MissingSettings);
                        }
                        u.settings_seen = true;
                        for (id, v) in parse_settings(payload)? {
                            if id == SETTINGS_QPACK_MAX_TABLE_CAPACITY {
                                let cap = usize::try_from(v).unwrap_or(usize::MAX);
                                self.enc
                                    .set_peer_max_capacity(cap.min(QPACK_CAPACITY as usize));
                            }
                        }
                    }
                    let read = u.buf.len() - frames.unread();
                    u.buf.drain(..read);
                }
                Some(UNI_QPACK_ENCODER) => {
                    let bytes = std::mem::take(&mut u.buf);
                    self.dec
                        .on_encoder_stream(&bytes)
                        .map_err(|()| H3Error::EncoderStream)?;
                }
                Some(UNI_QPACK_DECODER) => {
                    let bytes = std::mem::take(&mut u.buf);
                    self.enc
                        .on_decoder_stream(&bytes)
                        .map_err(|()| H3Error::DecoderStream)?;
                }
                _ => u.buf.clear(),
            }
            matches!(
                u.stype,
                Some(UNI_CONTROL | UNI_QPACK_ENCODER | UNI_QPACK_DECODER)
            )
        };
        if fin {
            self.uni_in.remove(&id);
            if critical {
                return Err(H3Error::ClosedCriticalStream);
            }
        }
        Ok(())
    }

    /// Resetting the control stream or a QPACK stream is a connection error.
    pub(super) fn on_reset(&mut self, id: u64) -> Result<(), H3Error> {
        let critical = self.peer_ctrl_sid == Some(id)
            || self.peer_enc_sid == Some(id)
            || self.peer_dec_sid == Some(id)
            || self.uni_in.get(&id).is_some_and(|stream| {
                matches!(
                    stream.stype,
                    Some(UNI_CONTROL | UNI_QPACK_ENCODER | UNI_QPACK_DECODER)
                )
            });
        self.uni_in.remove(&id);
        if critical {
            Err(H3Error::ClosedCriticalStream)
        } else {
            Ok(())
        }
    }

    pub(super) fn encode_headers(
        &mut self,
        conn: &mut Connection,
        headers: &[(&[u8], &[u8])],
    ) -> Result<Vec<u8>, QuicError> {
        let (section, enc_bytes) = self.enc.encode_field_section(headers);
        if !enc_bytes.is_empty() {
            if let Some(sid) = self.enc_sid {
                if let Err(error) = send_critical(conn, sid, &enc_bytes) {
                    self.enc.restore_encoder_stream(enc_bytes);
                    return Err(error);
                }
            } else {
                self.enc.restore_encoder_stream(enc_bytes);
                return Err(QuicError::StreamLimit);
            }
        }
        Ok(section)
    }

    /// Instructions wait until the decoder stream is open and its type has been sent; sent earlier,
    /// the peer would misread the stream type.
    pub(super) fn flush_decoder_stream(&mut self, conn: &mut Connection) -> Result<(), QuicError> {
        let Some(sid) = self.dec_sid.filter(|_| self.dec_sent) else {
            return Ok(());
        };
        let out = self.dec.take_decoder_stream();
        if out.is_empty() {
            return Ok(());
        }
        if let Err(error) = send_critical(conn, sid, &out) {
            self.dec.restore_decoder_stream(out);
            return Err(error);
        }
        Ok(())
    }
}

/// Losing one of these streams ends HTTP/3. A STOP_SENDING returned as a stream error would keep
/// the connection up while QPACK updates no longer reach the peer, so it becomes a connection error
/// and closes the connection with that code.
pub(super) fn send_critical(conn: &mut Connection, id: u64, data: &[u8]) -> Result<(), QuicError> {
    match conn.send_stream(id, data, false) {
        Err(QuicError::StreamClosed) => Err(close_with(conn, H3Error::ClosedCriticalStream)),
        other => other,
    }
}

#[cfg(test)]
mod tests;
