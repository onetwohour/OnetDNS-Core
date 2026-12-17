//! The unidirectional streams: this side's control stream, and the control and QPACK streams the
//! peer opens. Neither side uses a QPACK dynamic table, and RFC 9204 lets an endpoint without one
//! open no QPACK stream.

use std::collections::{HashMap, HashSet};

use super::frames::{
    encode_frame, is_reserved_http2_frame, single_varint, Frames, FRAME_CANCEL_PUSH, FRAME_DATA,
    FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID, FRAME_PUSH_PROMISE, FRAME_SETTINGS,
};
use super::{close_with, hash_map_retained_bytes, H3Error};
use crate::conn::{Connection, QuicError, Role};
use crate::{qpack, varint};

pub const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;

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

/// A repeated setting is rejected: which value applies is undefined, and implementations that pick
/// differently can be played against each other. No value is kept, since none changes what this
/// side does.
fn check_settings(payload: &[u8]) -> Result<(), H3Error> {
    let mut seen = HashSet::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        let (id, n1) = varint::read(&payload[pos..]).ok_or(H3Error::FrameError)?;
        pos += n1;
        let (_, n2) = varint::read(&payload[pos..]).ok_or(H3Error::FrameError)?;
        pos += n2;
        if matches!(id, 0x02..=0x05) || !seen.insert(id) {
            return Err(H3Error::SettingsError);
        }
    }
    Ok(())
}

/// The QPACK settings stay at their default of zero: no dynamic table and no blocked streams.
pub(super) fn our_settings() -> Vec<u8> {
    let mut s = Vec::new();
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

/// This side's control stream and the unidirectional streams the peer opens.
pub(super) struct Control {
    /// Decides which frames and streams the peer may send.
    role: Role,
    sid: Option<u64>,
    /// SETTINGS is on the control stream, so other frames may follow it.
    sent: bool,
    peer_ctrl_sid: Option<u64>,
    peer_enc_sid: Option<u64>,
    peer_dec_sid: Option<u64>,
    decoder_instructions: qpack::DecoderInstructions,
    uni_in: HashMap<u64, UniIn>,
    pub(super) peer: PeerControl,
}

impl Control {
    pub(super) fn new(role: Role) -> Self {
        Control {
            role,
            sid: None,
            sent: false,
            peer_ctrl_sid: None,
            peer_enc_sid: None,
            peer_dec_sid: None,
            decoder_instructions: qpack::DecoderInstructions::default(),
            uni_in: HashMap::new(),
            peer: PeerControl::default(),
        }
    }

    pub(super) fn retained_payload_bytes(&self) -> usize {
        hash_map_retained_bytes(&self.uni_in).saturating_add(
            self.uni_in.values().fold(0usize, |total, stream| {
                total.saturating_add(stream.buf.capacity())
            }),
        )
    }

    /// Opens the control stream and sends SETTINGS on it, once. A full send buffer leaves SETTINGS
    /// for the next call, on the stream already opened.
    pub(super) fn send_setup(&mut self, conn: &mut Connection) -> Result<(), QuicError> {
        if self.sent {
            return Ok(());
        }
        let sid = match self.sid {
            Some(sid) => sid,
            None => *self.sid.insert(conn.open_uni_stream()?),
        };
        let mut data = Vec::new();
        varint::write(&mut data, UNI_CONTROL);
        encode_frame(&mut data, FRAME_SETTINGS, &our_settings());
        match send_critical(conn, sid, &data) {
            Ok(()) => self.sent = true,
            Err(QuicError::FlowControl) => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// The control stream once SETTINGS is on it.
    pub(super) fn stream(&self) -> Option<u64> {
        self.sid.filter(|_| self.sent)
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
                            self.peer.on_frame(t, payload, self.role)?;
                            continue;
                        }
                        if t != FRAME_SETTINGS {
                            return Err(H3Error::MissingSettings);
                        }
                        u.settings_seen = true;
                        check_settings(payload)?;
                    }
                    let read = u.buf.len() - frames.unread();
                    u.buf.drain(..read);
                }
                Some(UNI_QPACK_ENCODER) => {
                    if !qpack::valid_encoder_instructions(&u.buf) {
                        return Err(H3Error::EncoderStream);
                    }
                    u.buf.clear();
                }
                Some(UNI_QPACK_DECODER) => {
                    self.decoder_instructions
                        .read(&u.buf)
                        .map_err(|()| H3Error::DecoderStream)?;
                    u.buf.clear();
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
}

/// Losing the control stream ends HTTP/3. A STOP_SENDING returned as a stream error would keep the
/// connection up while GOAWAY no longer reaches the peer, so it becomes a connection error and
/// closes the connection with that code.
pub(super) fn send_critical(conn: &mut Connection, id: u64, data: &[u8]) -> Result<(), QuicError> {
    match conn.send_stream(id, data, false) {
        Err(QuicError::StreamClosed) => Err(close_with(conn, H3Error::ClosedCriticalStream)),
        other => other,
    }
}

#[cfg(test)]
mod tests;
