//! The unidirectional streams: this side's control stream, and the control and QPACK streams the
//! peer opens. Neither side uses a QPACK dynamic table, and RFC 9204 lets an endpoint without one
//! open no QPACK stream.

use onetdns_core::memory::CountedMap;

use super::frames::{
    encode_frame, frame_header, is_reserved_http2_frame, single_varint, FRAME_CANCEL_PUSH,
    FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID, FRAME_PUSH_PROMISE, FRAME_SETTINGS,
};
use super::{close_with, H3Error};
use crate::conn::{Connection, QuicError, Role};
use crate::{qpack, varint};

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
    /// Whether this side reads the value a frame of this type carries; false for a frame it
    /// ignores. This side neither allows nor sends server push, so only a client may send
    /// MAX_PUSH_ID.
    fn reads(frame_type: u64, role: Role) -> Result<bool, H3Error> {
        match frame_type {
            FRAME_DATA | FRAME_HEADERS | FRAME_SETTINGS | FRAME_PUSH_PROMISE => {
                Err(H3Error::FrameUnexpected)
            }
            FRAME_MAX_PUSH_ID if role == Role::Client => Err(H3Error::FrameUnexpected),
            t if is_reserved_http2_frame(t) => Err(H3Error::FrameUnexpected),
            FRAME_CANCEL_PUSH | FRAME_GOAWAY | FRAME_MAX_PUSH_ID => Ok(true),
            _ => Ok(false),
        }
    }

    /// Every CANCEL_PUSH ID is invalid, and a server's GOAWAY may only carry a client-initiated
    /// bidirectional stream ID.
    fn on_value(&mut self, frame_type: u64, payload: &[u8], role: Role) -> Result<(), H3Error> {
        let id = single_varint(payload)?;
        match frame_type {
            FRAME_CANCEL_PUSH => Err(H3Error::IdError),
            FRAME_GOAWAY => {
                let request_stream = id & 0x03 == 0;
                if (role == Role::Client && !request_stream)
                    || self.goaway.is_some_and(|last| id > last)
                {
                    return Err(H3Error::IdError);
                }
                self.goaway = Some(id);
                Ok(())
            }
            _ => {
                if self.max_push_id.is_some_and(|last| id < last) {
                    return Err(H3Error::IdError);
                }
                self.max_push_id = Some(id);
                Ok(())
            }
        }
    }
}

/// RFC 9114 reserves the HTTP/2 settings. A repeated setting of RFC 9114 or RFC 9204 is rejected,
/// since which value applies is undefined. An unknown setting is ignored, so its IDs are not kept.
/// No value is kept, since none changes what this side does.
fn check_setting(id: u64, seen: &mut u8) -> Result<(), H3Error> {
    let bit = match id {
        0x02..=0x05 => return Err(H3Error::SettingsError),
        // QPACK_MAX_TABLE_CAPACITY, MAX_FIELD_SECTION_SIZE, QPACK_BLOCKED_STREAMS.
        0x01 => 1,
        0x06 => 2,
        0x07 => 4,
        _ => return Ok(()),
    };
    if *seen & bit != 0 {
        return Err(H3Error::SettingsError);
    }
    *seen |= bit;
    Ok(())
}

/// Where the peer's control stream is.
#[derive(Clone, Copy, Default)]
enum ControlIn {
    /// SETTINGS must come first.
    #[default]
    Start,
    Frame,
    Settings {
        left: u64,
        seen: u8,
    },
    /// In a frame whose payload is one value of `len` bytes.
    Value {
        frame_type: u64,
        len: usize,
    },
    /// In a frame this side ignores, with this many bytes to drop.
    Skip(u64),
}

impl ControlIn {
    fn settings(len: u64) -> Self {
        match len {
            0 => ControlIn::Frame,
            left => ControlIn::Settings { left, seen: 0 },
        }
    }

    fn skip(len: u64) -> Self {
        match len {
            0 => ControlIn::Frame,
            left => ControlIn::Skip(left),
        }
    }

    /// Reads the whole pieces at the start of `buf` and returns the bytes they take.
    fn read(&mut self, buf: &[u8], peer: &mut PeerControl, role: Role) -> Result<usize, H3Error> {
        let mut at = 0;
        while let Some(used) = self.step(&buf[at..], peer, role)? {
            at += used;
        }
        Ok(at)
    }

    /// Reads one piece at the start of `buf`: a frame header, a setting, a value, or bytes to
    /// drop. None when `buf` ends first.
    fn step(
        &mut self,
        buf: &[u8],
        peer: &mut PeerControl,
        role: Role,
    ) -> Result<Option<usize>, H3Error> {
        let (next, used) = match *self {
            ControlIn::Start | ControlIn::Frame => {
                let Some((frame_type, len, used)) = frame_header(buf) else {
                    return Ok(None);
                };
                (self.after_header(frame_type, len, role)?, used)
            }
            ControlIn::Settings { left, mut seen } => {
                let payload = &buf[..buf.len().min(usize::try_from(left).unwrap_or(usize::MAX))];
                let Some((id, used)) = setting(payload) else {
                    if payload.len() as u64 == left {
                        return Err(H3Error::FrameError);
                    }
                    return Ok(None);
                };
                check_setting(id, &mut seen)?;
                let next = match left - used as u64 {
                    0 => ControlIn::Frame,
                    left => ControlIn::Settings { left, seen },
                };
                (next, used)
            }
            ControlIn::Value { frame_type, len } => {
                let Some(value) = buf.get(..len) else {
                    return Ok(None);
                };
                peer.on_value(frame_type, value, role)?;
                (ControlIn::Frame, len)
            }
            ControlIn::Skip(left) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                let dropped = left.min(buf.len() as u64);
                (ControlIn::skip(left - dropped), dropped as usize)
            }
        };
        *self = next;
        Ok(Some(used))
    }

    /// Where the stream is after the header of a frame with `len` payload bytes. A value longer
    /// than a varint is a frame error, so it is not held.
    fn after_header(self, frame_type: u64, len: u64, role: Role) -> Result<Self, H3Error> {
        match self {
            ControlIn::Start if frame_type == FRAME_SETTINGS => Ok(ControlIn::settings(len)),
            ControlIn::Start => Err(H3Error::MissingSettings),
            _ if !PeerControl::reads(frame_type, role)? => Ok(ControlIn::skip(len)),
            _ => match usize::try_from(len) {
                Ok(len) if len <= varint::MAX_LEN => Ok(ControlIn::Value { frame_type, len }),
                _ => Err(H3Error::FrameError),
            },
        }
    }
}

/// The ID and the bytes of the setting at the start of `buf`; None when it is cut short.
fn setting(buf: &[u8]) -> Option<(u64, usize)> {
    let (id, id_len) = varint::read(buf)?;
    let (_, value_len) = varint::read(&buf[id_len..])?;
    Some((id, id_len + value_len))
}

/// The longest piece read whole: a frame header or a setting, two varints.
const MAX_PIECE: usize = 2 * varint::MAX_LEN;

#[derive(Default)]
struct UniIn {
    stype: Option<u64>,
    control: ControlIn,
    /// The start of a piece the last data cut short. Every other byte is read where it arrives,
    /// so a stream keeps no more than this whatever the peer sends.
    held: [u8; MAX_PIECE],
    held_len: usize,
}

impl UniIn {
    /// Hands `data` to `read`, after the bytes held from the last call. `read` takes whole pieces
    /// and returns the bytes they take; what it leaves is held.
    fn feed(
        &mut self,
        mut data: &[u8],
        mut read: impl FnMut(&mut Self, &[u8]) -> Result<usize, H3Error>,
    ) -> Result<(), H3Error> {
        // A byte at a time, the held piece is read exactly when its last byte comes.
        while self.held_len > 0 {
            let Some((&byte, rest)) = data.split_first() else {
                return Ok(());
            };
            data = rest;
            self.held[self.held_len] = byte;
            self.held_len += 1;
            let held = self.held;
            if read(self, &held[..self.held_len])? > 0 {
                self.held_len = 0;
            }
        }
        let used = read(self, data)?;
        let rest = &data[used..];
        self.held[..rest.len()].copy_from_slice(rest);
        self.held_len = rest.len();
        Ok(())
    }
}

/// This side's control stream and the unidirectional streams the peer opens.
pub(super) struct Control {
    /// Decides which frames and streams the peer may send.
    role: Role,
    /// Set once SETTINGS is on the control stream, so other frames may follow it.
    sid: Option<u64>,
    peer_ctrl_sid: Option<u64>,
    peer_enc_sid: Option<u64>,
    peer_dec_sid: Option<u64>,
    decoder_instructions: qpack::DecoderInstructions,
    uni_in: CountedMap<u64, UniIn>,
    pub(super) peer: PeerControl,
}

impl Control {
    pub(super) fn new(role: Role) -> Self {
        Control {
            role,
            sid: None,
            peer_ctrl_sid: None,
            peer_enc_sid: None,
            peer_dec_sid: None,
            decoder_instructions: qpack::DecoderInstructions::default(),
            uni_in: CountedMap::default(),
            peer: PeerControl::default(),
        }
    }

    pub(super) fn retained_payload_bytes(&self) -> usize {
        self.uni_in.held()
    }

    /// Opens the control stream and sends SETTINGS on it, once. Every setting keeps its default:
    /// no QPACK table, and no limit on field sections.
    pub(super) fn send_setup(&mut self, conn: &mut Connection) -> Result<(), QuicError> {
        if self.sid.is_some() {
            return Ok(());
        }
        let sid = conn.open_uni_stream()?;
        let mut data = Vec::new();
        varint::write(&mut data, UNI_CONTROL);
        encode_frame(&mut data, FRAME_SETTINGS, &[]);
        send_critical(conn, sid, &data)?;
        self.sid = Some(sid);
        Ok(())
    }

    /// The control stream once SETTINGS is on it.
    pub(super) fn stream(&self) -> Option<u64> {
        self.sid
    }

    /// There is one control stream per connection; a second one, or one not starting with SETTINGS,
    /// closes the connection.
    pub(super) fn on_uni(&mut self, id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
        let role = self.role;
        let stream = self.uni_in.entry(id).or_default();
        stream.feed(data, |stream, buf| {
            let mut at = 0;
            if stream.stype.is_none() {
                let Some((stype, len)) = varint::read(buf) else {
                    return Ok(0);
                };
                let peer_sid = match stype {
                    UNI_PUSH if role == Role::Server => return Err(H3Error::StreamCreation),
                    UNI_PUSH => return Err(H3Error::IdError),
                    UNI_CONTROL => Some(&mut self.peer_ctrl_sid),
                    UNI_QPACK_ENCODER => Some(&mut self.peer_enc_sid),
                    UNI_QPACK_DECODER => Some(&mut self.peer_dec_sid),
                    _ => None,
                };
                if let Some(peer_sid) = peer_sid {
                    if peer_sid.is_some_and(|existing| existing != id) {
                        return Err(H3Error::StreamCreation);
                    }
                    *peer_sid = Some(id);
                }
                stream.stype = Some(stype);
                at = len;
            }
            let rest = &buf[at..];
            at += match stream.stype {
                Some(UNI_CONTROL) => stream.control.read(rest, &mut self.peer, role)?,
                Some(UNI_QPACK_ENCODER) if !qpack::valid_encoder_instructions(rest) => {
                    return Err(H3Error::EncoderStream)
                }
                Some(UNI_QPACK_DECODER) => {
                    self.decoder_instructions
                        .read(rest)
                        .map_err(|()| H3Error::DecoderStream)?;
                    rest.len()
                }
                _ => rest.len(),
            };
            Ok(at)
        })?;
        let critical = matches!(
            stream.stype,
            Some(UNI_CONTROL | UNI_QPACK_ENCODER | UNI_QPACK_DECODER)
        );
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
#[path = "../../tests/unit/h3/control.rs"]
mod tests;
