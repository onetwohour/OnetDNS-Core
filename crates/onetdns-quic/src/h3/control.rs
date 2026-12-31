//! RFC 9204 lets an endpoint without a QPACK table open no QPACK stream.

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
    /// RFC 9114: it may not grow.
    pub(super) goaway: Option<u64>,
    max_push_id: Option<u64>,
}

impl PeerControl {
    /// Without server push, only a client may send MAX_PUSH_ID.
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

    /// A server's GOAWAY names a client-initiated bidirectional stream.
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

/// RFC 9114 reserves the HTTP/2 settings and forbids a repeated one.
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
    Value {
        frame_type: u64,
        len: usize,
    },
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

    fn read(&mut self, buf: &[u8], peer: &mut PeerControl, role: Role) -> Result<usize, H3Error> {
        let mut at = 0;
        while let Some(used) = self.step(&buf[at..], peer, role)? {
            at += used;
        }
        Ok(at)
    }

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

fn setting(buf: &[u8]) -> Option<(u64, usize)> {
    let (id, id_len) = varint::read(buf)?;
    let (_, value_len) = varint::read(&buf[id_len..])?;
    Some((id, id_len + value_len))
}

/// None is longer than two varints; every other byte is read where it arrives.
#[derive(Clone, Copy, Default)]
struct Cut {
    bytes: [u8; 2 * varint::MAX_LEN],
    len: u8,
}

impl Cut {
    fn push(&mut self, byte: u8) -> &[u8] {
        self.bytes[usize::from(self.len)] = byte;
        self.len += 1;
        &self.bytes[..usize::from(self.len)]
    }
}

#[derive(Default)]
struct ControlStream {
    at: ControlIn,
    cut: Cut,
}

impl ControlStream {
    fn read(&mut self, mut data: &[u8], peer: &mut PeerControl, role: Role) -> Result<(), H3Error> {
        // A byte at a time, the held piece is read exactly when its last byte comes.
        while self.cut.len > 0 {
            let Some((&byte, rest)) = data.split_first() else {
                return Ok(());
            };
            data = rest;
            if self.at.read(self.cut.push(byte), peer, role)? > 0 {
                self.cut = Cut::default();
            }
        }
        let used = self.at.read(data, peer, role)?;
        for &byte in &data[used..] {
            self.cut.push(byte);
        }
        Ok(())
    }
}

enum Other {
    Start(Cut),
    Unknown,
}

pub(super) struct Control {
    role: Role,
    sid: Option<u64>,
    peer_ctrl_sid: Option<u64>,
    peer_enc_sid: Option<u64>,
    peer_dec_sid: Option<u64>,
    control_stream: ControlStream,
    decoder_instructions: qpack::DecoderInstructions,
    others: CountedMap<u64, Other>,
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
            control_stream: ControlStream::default(),
            decoder_instructions: qpack::DecoderInstructions::default(),
            others: CountedMap::default(),
            peer: PeerControl::default(),
        }
    }

    pub(super) fn retained_payload_bytes(&self) -> usize {
        self.others.held()
    }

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

    pub(super) fn stream(&self) -> Option<u64> {
        self.sid
    }

    /// RFC 9114 and RFC 9204: neither may end.
    fn is_critical(&self, id: u64) -> bool {
        [self.peer_ctrl_sid, self.peer_enc_sid, self.peer_dec_sid].contains(&Some(id))
    }

    pub(super) fn on_uni(&mut self, id: u64, data: &[u8], fin: bool) -> Result<(), H3Error> {
        let data = if self.is_critical(id) {
            data
        } else {
            self.read_type(id, data)?
        };
        if self.peer_ctrl_sid == Some(id) {
            self.control_stream.read(data, &mut self.peer, self.role)?;
        } else if self.peer_enc_sid == Some(id) {
            if !qpack::valid_encoder_instructions(data) {
                return Err(H3Error::EncoderStream);
            }
        } else if self.peer_dec_sid == Some(id) {
            let read = self.decoder_instructions.read(data);
            read.map_err(|()| H3Error::DecoderStream)?;
        }
        if fin {
            return self.on_end(id);
        }
        Ok(())
    }

    fn read_type<'a>(&mut self, id: u64, data: &'a [u8]) -> Result<&'a [u8], H3Error> {
        let mut start = match self.others.get(&id) {
            Some(Other::Unknown) => return Ok(&[]),
            Some(Other::Start(start)) => *start,
            None => Cut::default(),
        };
        for (at, &byte) in data.iter().enumerate() {
            if let Some((stype, _)) = varint::read(start.push(byte)) {
                self.open(id, stype)?;
                return Ok(&data[at + 1..]);
            }
        }
        self.others.insert(id, Other::Start(start));
        Ok(&[])
    }

    /// RFC 9114 and RFC 9204: one stream of each kind.
    fn open(&mut self, id: u64, stype: u64) -> Result<(), H3Error> {
        let sid = match stype {
            UNI_PUSH if self.role == Role::Server => return Err(H3Error::StreamCreation),
            UNI_PUSH => return Err(H3Error::IdError),
            UNI_CONTROL => &mut self.peer_ctrl_sid,
            UNI_QPACK_ENCODER => &mut self.peer_enc_sid,
            UNI_QPACK_DECODER => &mut self.peer_dec_sid,
            _ => {
                self.others.insert(id, Other::Unknown);
                return Ok(());
            }
        };
        if sid.is_some() {
            return Err(H3Error::StreamCreation);
        }
        *sid = Some(id);
        self.others.remove(&id);
        Ok(())
    }

    pub(super) fn on_end(&mut self, id: u64) -> Result<(), H3Error> {
        if self.is_critical(id) {
            return Err(H3Error::ClosedCriticalStream);
        }
        self.others.remove(&id);
        Ok(())
    }
}

/// Losing the control stream ends HTTP/3, so its errors are connection errors.
pub(super) fn send_critical(conn: &mut Connection, id: u64, data: &[u8]) -> Result<(), QuicError> {
    match conn.send_stream(id, data, false) {
        Err(QuicError::StreamClosed) => Err(close_with(conn, H3Error::ClosedCriticalStream)),
        other => other,
    }
}

#[cfg(test)]
#[path = "../../tests/unit/h3/control.rs"]
mod tests;
