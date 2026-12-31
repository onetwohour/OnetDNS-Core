use sha1::{Digest, Sha1};

const WEBSOCKET_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// RFC 6455's limit for control frames; the dashboard sends nothing longer.
const MAX_BROWSER_PAYLOAD: usize = 125;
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

#[derive(Default)]
pub(super) struct Handshake {
    pub(super) upgrade: String,
    pub(super) connection: String,
    pub(super) key: String,
    pub(super) version: String,
    pub(super) protocols: String,
}

impl Handshake {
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

    pub(super) fn switch_protocols(&self) -> Vec<u8> {
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: onetdns.v1\r\n\r\n",
            websocket_accept(&self.key)
        )
        .into_bytes()
    }
}

fn websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WEBSOCKET_GUID);
    onetdns_core::to_base64(&hasher.finalize())
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct InvalidFrame;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct BrowserFrame<'a> {
    pub(super) opcode: u8,
    pub(super) payload: &'a [u8],
    pub(super) len: usize,
}

/// RFC 6455: unmasked client frames can poison intermediaries, so they are refused.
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

pub(super) fn close_frame(code: u16) -> Vec<u8> {
    let mut frame = Vec::new();
    write_frame(&mut frame, CLOSE, &code.to_be_bytes());
    frame
}

pub(super) fn is_close(message: &[u8]) -> bool {
    message.first() == Some(&(0x80 | CLOSE))
}

/// RFC 6455: 16 bytes in base64.
fn websocket_key_valid(key: &str) -> bool {
    key.len() == 24
        && key.ends_with("==")
        && onetdns_core::from_base64(key).is_some_and(|bytes| bytes.len() == 16)
}

#[cfg(test)]
#[path = "../../tests/unit/api/websocket.rs"]
mod tests;
