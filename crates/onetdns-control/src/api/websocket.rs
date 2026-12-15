//! The dashboard's live WebSocket stream.

use std::io::{Read, Write};
use std::sync::Arc;

use onetdns_core::json;
use sha1::{Digest, Sha1};

use super::admission::{acquire_stream_slot, SharedTcp};
use super::audit::audit_actor;
use super::caller::Caller;
use super::failures::record_control_error;
use super::http::write_simple;
use super::serve::{ConnectionEnd, CONTROL_CONNECTION_STACK_BYTES, CONTROL_WRITE_TIMEOUT_SECS};
use super::stats::{event_json, metrics_only_json, stats_history_json, top_json};
use super::AppState;

const WEBSOCKET_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WEBSOCKET_PAYLOAD: usize = 1024 * 1024;

/// Requests the dashboard sends over the WebSocket.
enum DashboardCommand {
    /// Records after this point.
    History(u64),
    Pong(Vec<u8>),
    Close,
}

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

/// Pushes metrics and top lists periodically and query events as they come. These connections
/// stay open, so their slots are capped to keep a few tabs from taking the whole control plane.
#[expect(clippy::too_many_lines)]
pub(super) fn handle_dashboard_websocket(
    mut stream: SharedTcp,
    auth: &str,
    session: &str,
    handshake: &Handshake,
    caller: &Caller,
    st: &AppState,
    end: &ConnectionEnd,
) -> std::io::Result<()> {
    let Handshake {
        upgrade,
        connection,
        key,
        version,
        protocols,
    } = handshake;
    let offered = protocols
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    let protocol_ok = offered.contains(&"onetdns.v1");
    let connection_upgrade = connection
        .split(',')
        .map(str::trim)
        .any(|value| value.eq_ignore_ascii_case("upgrade"));
    if !upgrade.eq_ignore_ascii_case("websocket")
        || !connection_upgrade
        || !websocket_key_valid(key)
        || version != "13"
        || !protocol_ok
    {
        return write_simple(
            stream,
            "400 Bad Request",
            "text/plain",
            "Sec-WebSocket-Version: 13\r\n",
            "WebSocket handshake failed",
        );
    }

    if offered.iter().any(|value| value.starts_with("bearer64.")) {
        return write_simple(
            stream,
            "400 Bad Request",
            "text/plain",
            "",
            "WebSocket subprotocol cannot carry credentials",
        );
    }
    let token = auth
        .strip_prefix("Bearer ")
        .filter(|value| !value.is_empty())
        .unwrap_or("");
    let resume = offered
        .iter()
        .find_map(|value| value.strip_prefix("resume."))
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0);
    let peer_s = caller.label();
    let Some(role) = st.auth.resolve(token, session) else {
        st.audit.record_actor(
            "none",
            &audit_actor(&st.auth, token, session),
            "GET",
            "/v1/dashboard/ws",
            &peer_s,
            401,
        );
        return write_simple(
            stream,
            "401 Unauthorized",
            "text/plain",
            "",
            "Authentication required",
        );
    };
    let actor = audit_actor(&st.auth, token, session);
    let Some(_stream_slot) = acquire_stream_slot() else {
        st.audit.record_actor(
            role.as_str(),
            &actor,
            "GET",
            "/v1/dashboard/ws",
            &peer_s,
            503,
        );
        record_control_error("stream_limit", caller.peer, "Too many live log connections");
        return write_simple(
            stream,
            "503 Service Unavailable",
            "text/plain",
            "Retry-After: 1\r\n",
            "Too many live log connections. Try again shortly",
        );
    };

    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WEBSOCKET_GUID);
    let accept = base64_standard(&hasher.finalize());
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: onetdns.v1\r\n\r\n"
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()?;
    st.audit.record_actor(
        role.as_str(),
        &actor,
        "GET",
        "/v1/dashboard/ws",
        &peer_s,
        101,
    );

    let mut subscription = st.stats.subscribe_after(resume);
    let hello = format!(
        "{{\"type\":\"hello\",\"replay_gap\":{},\"version\":\"{}\"}}",
        if subscription.replay_gap {
            "true"
        } else {
            "false"
        },
        env!("CARGO_PKG_VERSION")
    );
    ws_write_text(&mut stream, &hello)?;
    while subscription.replaying() {
        let Some(events) = subscription.read(std::time::Duration::ZERO) else {
            break;
        };
        for event in events {
            ws_write_text(
                &mut stream,
                &format!(
                    "{{\"type\":\"query\",\"replay\":true,\"event\":{}}}",
                    event_json(&event)
                ),
            )?;
        }
    }
    ws_write_text(&mut stream, &dashboard_snapshot_json(st))?;
    ws_write_text(&mut stream, &dashboard_top_json(st))?;
    ws_write_text(&mut stream, &dashboard_jobs_json(st))?;

    let reader = DashboardReader::spawn(&stream)?;

    let mut history_range = 60u64;
    let now = std::time::Instant::now();
    let mut next_snapshot = now + std::time::Duration::from_secs(1);
    let mut next_top = now + std::time::Duration::from_secs(5);
    let mut next_jobs = now + std::time::Duration::from_secs(2);
    let mut next_history = now;
    let mut closed = false;
    let mut auth_expired = false;
    let mut going_away = false;
    while !closed {
        while let Ok(command) = reader.commands().try_recv() {
            match command {
                DashboardCommand::History(range) => {
                    history_range = range;
                    next_history = std::time::Instant::now();
                }
                DashboardCommand::Pong(payload) => ws_write_frame(&mut stream, 0xA, &payload)?,
                DashboardCommand::Close => closed = true,
            }
        }
        if closed {
            break;
        }
        if st.auth.resolve(token, session).is_none() {
            auth_expired = true;
            break;
        }
        if end.ending() {
            going_away = true;
            break;
        }

        let now = std::time::Instant::now();
        if now >= next_snapshot {
            ws_write_text(&mut stream, &dashboard_snapshot_json(st))?;
            next_snapshot = now + std::time::Duration::from_secs(1);
        }
        if now >= next_top {
            ws_write_text(&mut stream, &dashboard_top_json(st))?;
            next_top = now + std::time::Duration::from_secs(5);
        }
        if now >= next_jobs {
            ws_write_text(&mut stream, &dashboard_jobs_json(st))?;
            next_jobs = now + std::time::Duration::from_secs(2);
        }
        if history_range > 300 && now >= next_history {
            let history = stats_history_json(st, history_range);
            ws_write_text(
                &mut stream,
                &format!("{{\"type\":\"history\",\"data\":{history}}}"),
            )?;
            next_history = now + std::time::Duration::from_secs(5);
        }

        let Some(events) = subscription.read(std::time::Duration::from_millis(100)) else {
            break;
        };
        for event in events {
            ws_write_text(
                &mut stream,
                &format!("{{\"type\":\"query\",\"event\":{}}}", event_json(&event)),
            )?;
        }
    }
    let close_code = if auth_expired {
        1008u16
    } else if going_away {
        1001
    } else {
        1000
    };
    let close_payload = close_code.to_be_bytes();
    let _ = ws_write_frame(&mut stream, 0x8, &close_payload);
    Ok(())
}

/// The thread reading browser frames on the dashboard WebSocket, and its cleanup. The thread
/// shares the socket and does not end while it is open, so every drop path signals stop, shuts
/// the socket down, drops the command receiver and joins, in that order; a handler leaving early
/// on a write error leaves no thread or socket behind. The receiver must go before the join: a
/// reader blocked sending Close into a full channel keeps the join waiting while it lives.
struct DashboardReader {
    stop: Arc<std::sync::atomic::AtomicBool>,
    stream: SharedTcp,
    commands: Option<std::sync::mpsc::Receiver<DashboardCommand>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DashboardReader {
    /// On failure, leaves no thread or socket clone behind.
    fn spawn(stream: &SharedTcp) -> std::io::Result<Self> {
        let mut read_stream = stream.clone();
        read_stream.set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_t = stop.clone();
        let (command_tx, commands) = std::sync::mpsc::sync_channel::<DashboardCommand>(64);
        let thread = std::thread::Builder::new()
            .name("onetdns-dashboard-ws-read".to_string())
            .stack_size(CONTROL_CONNECTION_STACK_BYTES)
            .spawn(move || loop {
                if stop_t.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                match ws_read_frame(&mut read_stream) {
                    Ok((0x1, payload)) => {
                        let Ok(text) = String::from_utf8(payload) else {
                            continue;
                        };
                        let Some(value) = json::parse(&text).ok() else {
                            continue;
                        };
                        if value.get("type").and_then(|value| value.as_str()) == Some("history") {
                            let range = value
                                .get("range")
                                .and_then(|value| value.as_u64())
                                .unwrap_or(60)
                                .clamp(60, crate::metrics::LONGEST_RANGE_SECS);
                            let _ = command_tx.try_send(DashboardCommand::History(range));
                        }
                    }
                    Ok((0x8, _)) => {
                        let _ = command_tx.send(DashboardCommand::Close);
                        break;
                    }
                    Ok((0x9, payload)) => {
                        let _ = command_tx.try_send(DashboardCommand::Pong(payload));
                    }
                    Ok(_) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => {
                        let _ = command_tx.send(DashboardCommand::Close);
                        break;
                    }
                }
            })?;
        Ok(Self {
            stop,
            stream: stream.clone(),
            commands: Some(commands),
            thread: Some(thread),
        })
    }

    fn commands(&self) -> &std::sync::mpsc::Receiver<DashboardCommand> {
        self.commands
            .as_ref()
            .expect("commands are released only in drop")
    }
}

impl Drop for DashboardReader {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        drop(self.commands.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn dashboard_snapshot_json(st: &AppState) -> String {
    format!(
        "{{\"type\":\"snapshot\",\"data\":{}}}",
        metrics_only_json(st)
    )
}

fn dashboard_top_json(st: &AppState) -> String {
    format!("{{\"type\":\"top\",\"data\":{}}}", top_json(st))
}

fn dashboard_jobs_json(st: &AppState) -> String {
    format!(
        "{{\"type\":\"jobs\",\"data\":{}}}",
        (st.controls.jobs_list)()
    )
}

/// Client frames must be masked; unmasked ones can be used to poison intermediaries.
fn ws_read_frame(stream: &mut SharedTcp) -> std::io::Result<(u8, Vec<u8>)> {
    let invalid =
        |message: &'static str| std::io::Error::new(std::io::ErrorKind::InvalidData, message);
    let mut header = [0u8; 2];
    stream.read_exact(&mut header)?;
    let fin = header[0] & 0x80 != 0;
    let rsv = header[0] & 0x70;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    if !fin {
        return Err(invalid("Fragmented WebSocket messages are not supported"));
    }
    if rsv != 0 {
        return Err(invalid("Invalid WebSocket RSV bits"));
    }
    if !matches!(opcode, 0x1 | 0x8 | 0x9 | 0xA) {
        return Err(invalid("Unsupported WebSocket message type"));
    }
    if !masked {
        return Err(invalid("Rejected unmasked WebSocket frame"));
    }

    let length_code = header[1] & 0x7f;
    let mut length = length_code as u64;
    if length_code == 126 {
        let mut extended = [0u8; 2];
        stream.read_exact(&mut extended)?;
        length = u16::from_be_bytes(extended) as u64;
        if length < 126 {
            return Err(invalid("WebSocket frame length is not minimally encoded"));
        }
    } else if length_code == 127 {
        let mut extended = [0u8; 8];
        stream.read_exact(&mut extended)?;
        if extended[0] & 0x80 != 0 {
            return Err(invalid("Invalid WebSocket message length"));
        }
        length = u64::from_be_bytes(extended);
        if length <= u16::MAX as u64 {
            return Err(invalid("WebSocket frame length is not minimally encoded"));
        }
    }
    let control = matches!(opcode, 0x8..=0xA);
    if control && length > 125 {
        return Err(invalid("WebSocket control frame is too large"));
    }
    if length > MAX_WEBSOCKET_PAYLOAD as u64 {
        return Err(invalid("WebSocket frame is too large"));
    }

    let mut mask = [0u8; 4];
    stream.read_exact(&mut mask)?;
    let mut payload = vec![0u8; length as usize];
    stream.read_exact(&mut payload)?;
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    if opcode == 0x8 {
        if payload.len() == 1 {
            return Err(invalid("Invalid WebSocket close body"));
        }
        if payload.len() >= 2 {
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            let valid_code = matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999);
            if !valid_code {
                return Err(invalid("Invalid WebSocket close code"));
            }
            if std::str::from_utf8(&payload[2..]).is_err() {
                return Err(invalid("WebSocket close reason is not valid UTF-8"));
            }
        }
    }
    if opcode == 0x1 && std::str::from_utf8(&payload).is_err() {
        return Err(invalid("WebSocket text message is not valid UTF-8"));
    }
    Ok((opcode, payload))
}

fn ws_write_text(stream: &mut SharedTcp, text: &str) -> std::io::Result<()> {
    ws_write_frame(stream, 0x1, text.as_bytes())
}

/// Server frames are not masked.
fn ws_write_frame(stream: &mut SharedTcp, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0f));
    match payload.len() {
        length @ 0..=125 => header.push(length as u8),
        length @ 126..=65_535 => {
            header.push(126);
            header.extend_from_slice(&(length as u16).to_be_bytes());
        }
        length => {
            header.push(127);
            header.extend_from_slice(&(length as u64).to_be_bytes());
        }
    }
    stream.set_write_deadline(
        std::time::Instant::now() + std::time::Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS),
    );
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()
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
/// Decodes the token carried in the WebSocket subprotocol.
fn base64_url_decode(value: &str) -> Option<Vec<u8>> {
    fn sextet(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let mut output = Vec::with_capacity(value.len() * 3 / 4);
    let bytes = value.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        let remaining = bytes.len() - index;
        if remaining == 1 {
            return None;
        }
        let a = sextet(bytes[index])?;
        let b = sextet(bytes[index + 1])?;
        output.push((a << 2) | (b >> 4));
        if remaining > 2 {
            let c = sextet(bytes[index + 2])?;
            output.push((b << 4) | (c >> 2));
            if remaining > 3 {
                let d = sextet(bytes[index + 3])?;
                output.push((c << 6) | d);
            }
        }
        index += remaining.min(4);
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    use crate::api::testing::{accept_before_deadline, handle_conn, test_state};
    use crate::metrics::{channel, PersistOpts, RecorderOpts};

    #[test]
    /// A dashboard stays open for hours, so each frame gets the write limit from when it starts.
    fn every_frame_has_until_the_write_limit_to_go_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut stream = SharedTcp::new(server);
        let limit = Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS);
        ws_write_text(&mut stream, "first").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let before = Instant::now();
        ws_write_text(&mut stream, "second").unwrap();
        let deadline = stream.write_deadline().expect("프레임에 쓰기 기한이 없음");
        assert!(
            deadline >= before + limit && deadline <= Instant::now() + limit,
            "프레임마다 쓰기 기한을 새로 정하지 않음"
        );
    }

    #[test]
    /// Control tokens are API-only: they must not become browser credentials, yet API clients
    /// still need live subscriptions.
    fn a_control_token_authenticates_the_websocket_without_becoming_a_cookie() {
        let st = test_state("adm", "ro");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let addr = listener.local_addr().expect("test listener address");
        listener
            .set_nonblocking(false)
            .expect("blocking test listener");

        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                for _ in 0..2 {
                    let Ok((stream, _)) = accept_before_deadline(&listener) else {
                        return;
                    };
                    match handle_conn(stream, &st) {
                        Ok(()) => {}

                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::BrokenPipe
                                    | std::io::ErrorKind::ConnectionAborted
                            ) => {}
                        Err(e) => panic!("handle test request: {e:?}"),
                    }
                }
            });

            let mut auth_client = TcpStream::connect(addr).expect("connect auth client");
            let auth_request = concat!(
                "GET /v1/auth HTTP/1.1\r\n",
                "Host: localhost\r\n",
                "Authorization: Bearer adm\r\n",
                "Connection: close\r\n",
                "\r\n"
            );
            std::io::Write::write_all(&mut auth_client, auth_request.as_bytes())
                .expect("write auth request");
            let mut auth_response = String::new();
            std::io::Read::read_to_string(&mut auth_client, &mut auth_response)
                .expect("read auth response");
            assert!(
                auth_response.starts_with("HTTP/1.1 200 OK"),
                "{auth_response}"
            );
            assert!(
                auth_response.contains("\"authenticated\":true"),
                "API 호출자에게 역할은 알려 줍니다: {auth_response}"
            );
            assert!(
                !auth_response.contains("Set-Cookie:"),
                "제어 토큰은 브라우저 세션으로 바뀌면 안 됩니다: {auth_response}"
            );

            let mut ws_client = TcpStream::connect(addr).expect("connect websocket client");
            ws_client
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .expect("set websocket read timeout");
            let ws_request = concat!(
                "GET /v1/dashboard/ws HTTP/1.1\r\n",
                "Host: localhost\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                "Sec-WebSocket-Version: 13\r\n",
                "Sec-WebSocket-Protocol: onetdns.v1\r\n",
                "Authorization: Bearer adm\r\n",
                "\r\n"
            )
            .to_string();
            std::io::Write::write_all(&mut ws_client, ws_request.as_bytes())
                .expect("write websocket request");

            let mut header = Vec::new();
            let mut byte = [0u8; 1];
            while !header.ends_with(b"\r\n\r\n") {
                std::io::Read::read_exact(&mut ws_client, &mut byte)
                    .expect("read websocket response header");
                header.push(byte[0]);
                assert!(header.len() < 8192, "oversized websocket response header");
            }
            let header = String::from_utf8(header).expect("websocket header UTF-8");
            assert!(
                header.starts_with("HTTP/1.1 101 Switching Protocols"),
                "{header}"
            );
            assert!(
                header.contains("Sec-WebSocket-Protocol: onetdns.v1"),
                "{header}"
            );

            std::io::Write::write_all(
                &mut ws_client,
                &[0x88, 0x82, 0x01, 0x02, 0x03, 0x04, 0x02, 0xEA],
            )
            .expect("write websocket close frame");
            drop(ws_client);

            server.join().expect("join test server");
        });
    }

    /// The payload of the next text frame the server sends.
    fn next_text_frame(stream: &mut TcpStream) -> String {
        loop {
            let mut head = [0u8; 2];
            stream
                .read_exact(&mut head)
                .expect("프레임 헤더를 읽지 못했다");
            let len = match head[1] & 0x7f {
                126 => {
                    let mut len = [0u8; 2];
                    stream.read_exact(&mut len).expect("프레임 길이");
                    u16::from_be_bytes(len) as usize
                }
                127 => {
                    let mut len = [0u8; 8];
                    stream.read_exact(&mut len).expect("프레임 길이");
                    u64::from_be_bytes(len) as usize
                }
                len => len as usize,
            };
            let mut payload = vec![0u8; len];
            stream.read_exact(&mut payload).expect("프레임 본문");
            if head[0] & 0x0f == 0x1 {
                return String::from_utf8(payload).expect("텍스트 프레임이 UTF-8이 아니다");
            }
        }
    }

    #[test]
    /// The dashboard first gets what it missed as replay, then queries as they come.
    fn the_dashboard_websocket_replays_then_follows_the_query_log() {
        let mut st = test_state("adm", "ro");
        let (recorder, stats) = channel(8, 100, 0, RecorderOpts::default(), PersistOpts::default());
        st.stats = stats;
        let record = |name: &str| {
            recorder.record(
                onetdns_core::Transport::Do53Udp,
                crate::metrics::Action::Resolved,
                "192.0.2.9".parse().unwrap(),
                Some(&onetdns_proto::Name::from_str(name).unwrap()),
                Some(onetdns_proto::RecordType::A),
                true,
                true,
            );
        };
        record("before.example");
        let deadline = Instant::now() + Duration::from_secs(5);
        while st.stats.recent(1).is_empty() {
            assert!(Instant::now() < deadline, "기록이 최근 로그에 닿지 않았다");
            std::thread::sleep(Duration::from_millis(5));
        }
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let addr = listener.local_addr().expect("test listener address");

        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                let (stream, _) = accept_before_deadline(&listener).expect("accept websocket");
                let _ = handle_conn(stream, &st);
            });
            let mut ws = TcpStream::connect(addr).expect("connect websocket client");
            ws.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set websocket read timeout");
            ws.write_all(
                concat!(
                    "GET /v1/dashboard/ws HTTP/1.1\r\n",
                    "Host: localhost\r\n",
                    "Upgrade: websocket\r\n",
                    "Connection: Upgrade\r\n",
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                    "Sec-WebSocket-Version: 13\r\n",
                    "Sec-WebSocket-Protocol: onetdns.v1\r\n",
                    "Authorization: Bearer adm\r\n",
                    "\r\n"
                )
                .as_bytes(),
            )
            .expect("write websocket request");
            let mut header = Vec::new();
            let mut byte = [0u8; 1];
            while !header.ends_with(b"\r\n\r\n") {
                ws.read_exact(&mut byte)
                    .expect("read websocket response header");
                header.push(byte[0]);
            }
            assert!(header.starts_with(b"HTTP/1.1 101 "));

            let hello = next_text_frame(&mut ws);
            assert!(
                hello.contains("\"type\":\"hello\",\"replay_gap\":false"),
                "{hello}"
            );
            let replay = next_text_frame(&mut ws);
            assert!(
                replay.starts_with("{\"type\":\"query\",\"replay\":true,")
                    && replay.contains("before.example"),
                "{replay}"
            );
            record("after.example");
            let live = loop {
                let text = next_text_frame(&mut ws);
                if text.starts_with("{\"type\":\"query\"") {
                    break text;
                }
            };
            assert!(
                live.starts_with("{\"type\":\"query\",\"event\":")
                    && live.contains("after.example"),
                "{live}"
            );

            ws.write_all(&[0x88, 0x82, 0x01, 0x02, 0x03, 0x04, 0x02, 0xEA])
                .expect("write websocket close frame");
            drop(ws);
            server.join().expect("join test server");
        });
    }

    #[test]
    fn websocket_accept_matches_rfc_example() {
        let mut hasher = Sha1::new();
        hasher.update(b"dGhlIHNhbXBsZSBub25jZQ==");
        hasher.update(WEBSOCKET_GUID);
        assert_eq!(
            base64_standard(&hasher.finalize()),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn websocket_bearer_protocol_decodes_base64url() {
        assert_eq!(
            String::from_utf8(base64_url_decode("dG9rZW4tMTIz").unwrap()).unwrap(),
            "token-123"
        );
    }

    #[test]
    /// Fills the command channel and sends Close so the reader blocks in `send`; unless the guard
    /// drops the receiver before joining, the drop never ends.
    fn dropping_the_dashboard_reader_joins_a_blocked_reader() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let mut client =
            TcpStream::connect(listener.local_addr().unwrap()).expect("connect test client");
        let (server, _) = listener.accept().expect("accept test connection");
        let reader = DashboardReader::spawn(&SharedTcp::new(server)).expect("spawn reader");

        let mut frames = Vec::new();
        for _ in 0..80 {
            frames.extend_from_slice(&[0x89, 0x80, 1, 2, 3, 4]);
        }
        frames.extend_from_slice(&[0x88, 0x80, 1, 2, 3, 4]);
        std::io::Write::write_all(&mut client, &frames).expect("write frames");
        std::thread::sleep(Duration::from_millis(200));

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(reader);
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("dropping the reader joins its thread");

        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut rest = Vec::new();
        assert_eq!(
            std::io::Read::read_to_end(&mut client, &mut rest).expect("socket is shut down"),
            0
        );
    }

    #[test]
    fn websocket_keys_must_encode_sixteen_bytes() {
        assert!(websocket_key_valid("dGhlIHNhbXBsZSBub25jZQ=="));
        for key in [
            "",
            "x",
            "dGhlIHNhbXBsZSBub25jZQ",
            "dGhlIHNhbXBsZSBub25jZR==",
            "dGhlIHNhbXBsZSBub25jZQ=x",
            "dGhlIHNhbXBsZSBub25j-Q==",
            "dGhlIHNhbXBsZSBub25jZSBh",
        ] {
            assert!(!websocket_key_valid(key), "{key}");
        }
    }
}
