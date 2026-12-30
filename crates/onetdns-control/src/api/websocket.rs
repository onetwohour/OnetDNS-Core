//! RFC 6455 as the dashboard's stream uses it: the handshake and the frames.

use sha1::{Digest, Sha1};

const WEBSOCKET_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// The longest payload a browser frame may carry. RFC 6455 holds control frames to 125 bytes, and
/// the one message the dashboard sends, a history request, is shorter.
const MAX_BROWSER_PAYLOAD: usize = 125;
/// Two header bytes and the mask: a payload that short needs no extended length.
const BROWSER_HEADER: usize = 2 + 4;

pub(super) const TEXT: u8 = 0x1;
pub(super) const CLOSE: u8 = 0x8;
pub(super) const PING: u8 = 0x9;
pub(super) const PONG: u8 = 0xA;

pub(super) const CLOSE_NORMAL: u16 = 1000;
pub(super) const CLOSE_GOING_AWAY: u16 = 1001;
pub(super) const CLOSE_PROTOCOL_ERROR: u16 = 1002;
pub(super) const CLOSE_POLICY_VIOLATION: u16 = 1008;
pub(super) const CLOSE_INTERNAL_ERROR: u16 = 1011;

/// The request header fields a WebSocket upgrade reads.
#[derive(Default)]
pub(super) struct Handshake {
    pub(super) upgrade: String,
    pub(super) connection: String,
    pub(super) key: String,
    pub(super) version: String,
    /// Every `Sec-WebSocket-Protocol` value, joined with commas.
    pub(super) protocols: String,
}

impl Handshake {
    /// The subprotocols offered, when the request is a WebSocket upgrade this side accepts.
    pub(super) fn accepted_protocols(&self) -> Option<Vec<&str>> {
        let offered: Vec<&str> = self
            .protocols
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .collect();
        let connection_upgrade = self
            .connection
            .split(',')
            .map(str::trim)
            .any(|value| value.eq_ignore_ascii_case("upgrade"));
        let accepted = self.upgrade.eq_ignore_ascii_case("websocket")
            && connection_upgrade
            && websocket_key_valid(&self.key)
            && self.version == "13"
            && offered.contains(&"onetdns.v1");
        accepted.then_some(offered)
    }

    /// The response that ends the handshake and HTTP on the connection.
    pub(super) fn switch_protocols(&self) -> Vec<u8> {
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: onetdns.v1\r\n\r\n",
            websocket_accept(&self.key)
        )
        .into_bytes()
    }
}

/// The Sec-WebSocket-Accept value answering `key`.
fn websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WEBSOCKET_GUID);
    base64_standard(&hasher.finalize())
}

/// A frame no dashboard sends.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct InvalidFrame;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct BrowserFrame<'a> {
    pub(super) opcode: u8,
    pub(super) payload: &'a [u8],
    /// The bytes of the input it took.
    pub(super) len: usize,
}

/// The frame at the start of `input`, unmasked where it is; None until all of it has arrived.
/// Client frames must be masked; unmasked ones can be used to poison intermediaries.
pub(super) fn read_frame(input: &mut [u8]) -> Result<Option<BrowserFrame<'_>>, InvalidFrame> {
    let &mut [first, second, ..] = input else {
        return Ok(None);
    };
    let opcode = first & 0x0f;
    let length = usize::from(second & 0x7f);
    // FIN without RSV bits, and the mask bit.
    if first & 0xf0 != 0x80
        || second & 0x80 == 0
        || !matches!(opcode, TEXT | CLOSE | PING | PONG)
        || length > MAX_BROWSER_PAYLOAD
    {
        return Err(InvalidFrame);
    }
    let len = BROWSER_HEADER + length;
    let Some(frame) = input.get_mut(..len) else {
        return Ok(None);
    };
    let (mask, payload) = frame[2..].split_at_mut(4);
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    let payload = &*payload;
    let valid = match opcode {
        TEXT => std::str::from_utf8(payload).is_ok(),
        CLOSE => valid_close(payload),
        _ => true,
    };
    if !valid {
        return Err(InvalidFrame);
    }
    Ok(Some(BrowserFrame {
        opcode,
        payload,
        len,
    }))
}

fn valid_close(payload: &[u8]) -> bool {
    match payload {
        [] => true,
        [_] => false,
        [high, low, reason @ ..] => {
            let code = u16::from_be_bytes([*high, *low]);
            matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
                && std::str::from_utf8(reason).is_ok()
        }
    }
}

pub(super) fn write_text(out: &mut Vec<u8>, text: &str) {
    write_frame(out, TEXT, text.as_bytes());
}

/// Server frames are not masked.
pub(super) fn write_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8]) {
    let mut header = [0x80 | opcode, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let header_len = match payload.len() {
        length @ 0..=125 => {
            header[1] = length as u8;
            2
        }
        length @ 126..=65_535 => {
            header[1] = 126;
            header[2..4].copy_from_slice(&(length as u16).to_be_bytes());
            4
        }
        length => {
            header[1] = 127;
            header[2..].copy_from_slice(&(length as u64).to_be_bytes());
            10
        }
    };
    out.reserve(header_len + payload.len());
    out.extend_from_slice(&header[..header_len]);
    out.extend_from_slice(payload);
}

/// A close frame, always a message of its own.
pub(super) fn close_frame(code: u16) -> Vec<u8> {
    let mut frame = Vec::new();
    write_frame(&mut frame, CLOSE, &code.to_be_bytes());
    frame
}

pub(super) fn is_close(message: &[u8]) -> bool {
    message.first() == Some(&(0x80 | CLOSE))
}

/// Sec-WebSocket-Key must be 16 bytes in standard base64: 24 characters ending in `==`, with
/// the low 4 bits of the last data character zero. Without this check any string completes the
/// handshake.
fn websocket_key_valid(key: &str) -> bool {
    fn sextet(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = key.as_bytes();
    bytes.len() == 24
        && bytes.ends_with(b"==")
        && bytes[..22].iter().all(|&byte| sextet(byte).is_some())
        && sextet(bytes[21]).is_some_and(|last| last & 0x0f == 0)
}

/// For the WebSocket handshake response.
fn base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        output.push(TABLE[(a >> 2) as usize] as char);
        output.push(TABLE[(((a & 0x03) << 4) | (b >> 4)) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[(((b & 0x0f) << 2) | (c >> 6)) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(c & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

#[cfg(test)]
#[path = "../../tests/unit/api/websocket.rs"]
mod tests;
