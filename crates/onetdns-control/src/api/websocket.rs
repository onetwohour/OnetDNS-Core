//! The dashboard's live WebSocket stream.

use std::io::{BufWriter, Read, Write};
use std::time::{Duration, Instant};

use onetdns_core::{json, unix_now};
use sha1::{Digest, Sha1};

use super::admission::{acquire_stream_slot, SharedTcp};
use super::audit::audit_actor;
use super::auth::Role;
use super::caller::Caller;
use super::failures::record_control_error;
use super::http::write_simple;
use super::serve::{ConnectionEnd, CONTROL_CONNECTION_STACK_BYTES, CONTROL_WRITE_TIMEOUT_SECS};
use super::stats::{event_json, metrics_only_json, stats_history_json, top_json};
use super::AppState;
use crate::metrics::{GraphRange, LastRead, QuerySubscription};

const WEBSOCKET_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// The longest payload a browser frame may carry. RFC 6455 holds control frames to 125 bytes, and
/// the one message the dashboard sends, a history request, is shorter.
const MAX_BROWSER_PAYLOAD: usize = 125;
/// Two header bytes and the mask: a payload that short needs no extended length.
const BROWSER_HEADER: usize = 2 + 4;
const CLOSE_NORMAL: u16 = 1000;
const CLOSE_GOING_AWAY: u16 = 1001;
const CLOSE_POLICY_VIOLATION: u16 = 1008;
/// A graph with wider bins is sent this often, as its last bin fills.
const HISTORY_SECS: u64 = 5;

/// Requests the dashboard sends over the WebSocket.
enum DashboardCommand {
    /// The graph on the screen, whose history is sent until the next request.
    History(Option<GraphRange>),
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

impl Handshake {
    /// The subprotocols offered, when the request is a WebSocket upgrade this side accepts.
    fn accepted_protocols(&self) -> Option<Vec<&str>> {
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
}

/// Pushes metrics and top lists periodically and query events as they come. These connections
/// stay open, so their slots are capped to keep a few tabs from taking the whole control plane.
pub(super) fn handle_dashboard_websocket(
    mut stream: SharedTcp,
    auth: &str,
    session: &str,
    handshake: &Handshake,
    caller: &Caller,
    st: &AppState,
    end: &ConnectionEnd,
) -> std::io::Result<()> {
    let Some(offered) = handshake.accepted_protocols() else {
        return write_simple(
            stream,
            "400 Bad Request",
            "text/plain",
            "Sec-WebSocket-Version: 13\r\n",
            "WebSocket handshake failed",
        );
    };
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
        .and_then(|value| {
            let (id, ts_ms) = value.split_once('.')?;
            Some(LastRead {
                id: id.parse().ok()?,
                ts_ms: ts_ms.parse().ok()?,
            })
        });
    let peer = caller.label();
    let audit = |role: Option<Role>, status: u16| {
        let actor = audit_actor(&st.auth, token, session);
        st.audit
            .record_actor(role, &actor, "GET", "/v1/dashboard/ws", &peer, status);
    };
    let Some(role) = st.auth.resolve(token, session) else {
        audit(None, 401);
        return write_simple(
            stream,
            "401 Unauthorized",
            "text/plain",
            "",
            "Authentication required",
        );
    };
    let Some(_stream_slot) = acquire_stream_slot() else {
        audit(Some(role), 503);
        record_control_error("stream_limit", caller.peer, "Too many live log connections");
        return write_simple(
            stream,
            "503 Service Unavailable",
            "text/plain",
            "Retry-After: 1\r\n",
            "Too many live log connections. Try again shortly",
        );
    };

    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: onetdns.v1\r\n\r\n",
        websocket_accept(&handshake.key)
    );
    // Covers the replay's writes too, until its first send.
    stream.set_write_deadline(Instant::now() + Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS));
    stream.write_all(response.as_bytes())?;
    stream.flush()?;
    audit(Some(role), 101);

    // A full buffer fills one TLS record.
    let mut out = BufWriter::with_capacity(onetdns_tls::MAX_FRAGMENT, &mut stream);
    let mut subscription = st.stats.subscribe_after(resume);
    send_replay(&mut out, &mut subscription, st)?;
    let reader = DashboardReader::spawn(out.get_ref())?;
    let interrupted = || {
        if st.auth.resolve(token, session).is_none() {
            Some(CLOSE_POLICY_VIOLATION)
        } else if end.ending() {
            Some(CLOSE_GOING_AWAY)
        } else {
            None
        }
    };
    let code = follow(&mut out, &reader, &mut subscription, st, &interrupted)?;
    let _ = ws_write_frame(&mut out, 0x8, &code.to_be_bytes()).and_then(|()| send(&mut out));
    Ok(())
}

/// Sends the frames written so far. A dashboard stays open for hours, so this and every write
/// until the next send get the write limit anew.
fn send(out: &mut BufWriter<&mut SharedTcp>) -> std::io::Result<()> {
    out.get_ref()
        .set_write_deadline(Instant::now() + Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS));
    out.flush()
}

/// The hello, the queries the dashboard missed, and the current snapshot, top lists, and jobs.
fn send_replay(
    out: &mut BufWriter<&mut SharedTcp>,
    subscription: &mut QuerySubscription,
    st: &AppState,
) -> std::io::Result<()> {
    let hello = format!(
        "{{\"type\":\"hello\",\"replay_gap\":{},\"version\":\"{}\"}}",
        subscription.replay_gap,
        env!("CARGO_PKG_VERSION")
    );
    ws_write_text(out, &hello)?;
    while subscription.replaying() {
        let Some(events) = subscription.read(Duration::ZERO) else {
            break;
        };
        for event in events {
            let event = format!(
                "{{\"type\":\"query\",\"replay\":true,\"event\":{}}}",
                event_json(&event)
            );
            ws_write_text(out, &event)?;
        }
        send(out)?;
    }
    ws_write_text(out, &dashboard_snapshot_json(st))?;
    ws_write_text(out, &dashboard_top_json(st))?;
    ws_write_text(out, &dashboard_jobs_json(st))?;
    send(out)
}

/// Sends what falls due and the queries as they come, until the browser closes or `interrupted`
/// gives a close code. Returns the code to close with.
fn follow(
    out: &mut BufWriter<&mut SharedTcp>,
    reader: &DashboardReader,
    subscription: &mut QuerySubscription,
    st: &AppState,
    interrupted: &dyn Fn() -> Option<u16>,
) -> std::io::Result<u16> {
    let mut schedule = Schedule::after_replay(Instant::now());
    loop {
        let mut closed = false;
        while let Ok(command) = reader.commands().try_recv() {
            match command {
                DashboardCommand::History(graph) => schedule.show_graph(graph),
                DashboardCommand::Pong(payload) => ws_write_frame(out, 0xA, &payload)?,
                DashboardCommand::Close => closed = true,
            }
        }
        if closed {
            return Ok(CLOSE_NORMAL);
        }
        if let Some(code) = interrupted() {
            return Ok(code);
        }
        schedule.write_due(out, st)?;
        send(out)?;
        let Some(events) = subscription.read(Duration::from_millis(100)) else {
            return Ok(CLOSE_NORMAL);
        };
        for event in events {
            let event = format!("{{\"type\":\"query\",\"event\":{}}}", event_json(&event));
            ws_write_text(out, &event)?;
        }
    }
}

/// When each periodic dashboard message is next due.
struct Schedule {
    snapshot: Instant,
    top: Instant,
    jobs: Instant,
    graph: Option<GraphRange>,
    /// Which period of the wall clock the graph's history was last sent in.
    history_period: Option<u64>,
}

impl Schedule {
    /// The replay ends with a snapshot, the top lists, and the jobs.
    fn after_replay(now: Instant) -> Self {
        Self {
            snapshot: now + Duration::from_secs(1),
            top: now + Duration::from_secs(5),
            jobs: now + Duration::from_secs(2),
            graph: None,
            history_period: None,
        }
    }

    /// The history goes out at once, then in every period.
    fn show_graph(&mut self, graph: Option<GraphRange>) {
        self.graph = graph;
        self.history_period = None;
    }

    /// The graph whose history is due. Periods start with the bins, so that every bin goes out
    /// once it is whole.
    fn history_due(&mut self, now_sec: u64) -> Option<GraphRange> {
        let graph = self.graph?;
        let period = Some(now_sec / graph.bin_secs.min(HISTORY_SECS));
        (std::mem::replace(&mut self.history_period, period) != period).then_some(graph)
    }

    fn write_due(&mut self, out: &mut impl Write, st: &AppState) -> std::io::Result<()> {
        let now = Instant::now();
        if now >= self.snapshot {
            ws_write_text(out, &dashboard_snapshot_json(st))?;
            self.snapshot = now + Duration::from_secs(1);
        }
        if now >= self.top {
            ws_write_text(out, &dashboard_top_json(st))?;
            self.top = now + Duration::from_secs(5);
        }
        if now >= self.jobs {
            ws_write_text(out, &dashboard_jobs_json(st))?;
            self.jobs = now + Duration::from_secs(2);
        }
        if let Some(graph) = self.history_due(unix_now()) {
            let history = stats_history_json(st, graph);
            ws_write_text(out, &format!("{{\"type\":\"history\",\"data\":{history}}}"))?;
        }
        Ok(())
    }
}

/// The Sec-WebSocket-Accept value answering `key`.
fn websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WEBSOCKET_GUID);
    base64_standard(&hasher.finalize())
}

/// The thread reading browser frames on the dashboard WebSocket, and its cleanup. The thread
/// shares the socket and does not end while it is open, so every drop path shuts the socket down,
/// drops the command receiver and joins, in that order; a handler leaving early on a write error
/// leaves no thread or socket behind. The receiver must go before the join: a reader blocked
/// sending Close into a full channel keeps the join waiting while it lives.
struct DashboardReader {
    stream: SharedTcp,
    commands: Option<std::sync::mpsc::Receiver<DashboardCommand>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DashboardReader {
    /// On failure, leaves no thread or socket clone behind.
    fn spawn(stream: &SharedTcp) -> std::io::Result<Self> {
        let mut read_stream = stream.clone();
        // On Windows a shutdown does not wake a read already waiting on the socket. The wait ends
        // within a second instead, and the next read fails on the shut-down socket.
        read_stream.set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
        let (command_tx, commands) = std::sync::mpsc::sync_channel::<DashboardCommand>(64);
        let thread = std::thread::Builder::new()
            .name("onetdns-dashboard-ws-read".to_string())
            .stack_size(CONTROL_CONNECTION_STACK_BYTES)
            .spawn(move || {
                let mut frames = BrowserFrames::new();
                loop {
                    match frames.read(&mut read_stream) {
                        Ok((0x1, payload)) => {
                            if let Some(graph) = requested_graph(payload) {
                                let _ = command_tx.try_send(DashboardCommand::History(graph));
                            }
                        }
                        Ok((0x8, _)) => {
                            let _ = command_tx.send(DashboardCommand::Close);
                            break;
                        }
                        Ok((0x9, payload)) => {
                            let _ = command_tx.try_send(DashboardCommand::Pong(payload.to_vec()));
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
                }
            })?;
        Ok(Self {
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

/// The graph a `history` request asks for. One without a range the dashboard offers asks for none.
fn requested_graph(payload: &[u8]) -> Option<Option<GraphRange>> {
    let request = json::parse(std::str::from_utf8(payload).ok()?).ok()?;
    let history = request.get("type")?.as_str()? == "history";
    let range = request.get("range").and_then(|range| range.as_u64());
    history.then(|| range.and_then(GraphRange::of))
}

/// The frames the browser sends. The bytes of a frame read so far stay here, so a read that times
/// out part way through one loses nothing and the next call carries on. Reads stop at the end of
/// the frame, so this never holds more than one.
struct BrowserFrames {
    frame: [u8; BROWSER_HEADER + MAX_BROWSER_PAYLOAD],
    /// How many bytes of `frame` have arrived.
    filled: usize,
}

impl BrowserFrames {
    fn new() -> Self {
        Self {
            frame: [0; BROWSER_HEADER + MAX_BROWSER_PAYLOAD],
            filled: 0,
        }
    }

    /// Client frames must be masked; unmasked ones can be used to poison intermediaries.
    fn read(&mut self, stream: &mut impl Read) -> std::io::Result<(u8, &[u8])> {
        let invalid =
            |message: &'static str| std::io::Error::new(std::io::ErrorKind::InvalidData, message);
        self.fill(stream, 2)?;
        let fin = self.frame[0] & 0x80 != 0;
        let rsv = self.frame[0] & 0x70;
        let opcode = self.frame[0] & 0x0f;
        let masked = self.frame[1] & 0x80 != 0;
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
        let length = usize::from(self.frame[1] & 0x7f);
        if length > MAX_BROWSER_PAYLOAD {
            return Err(invalid("WebSocket frame is too large"));
        }

        let end = BROWSER_HEADER + length;
        self.fill(stream, end)?;
        self.filled = 0;
        let (mask, payload) = self.frame[2..end].split_at_mut(4);
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
        let payload = &self.frame[BROWSER_HEADER..end];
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
        if opcode == 0x1 && std::str::from_utf8(payload).is_err() {
            return Err(invalid("WebSocket text message is not valid UTF-8"));
        }
        Ok((opcode, payload))
    }

    /// Reads until the first `len` bytes of the frame have arrived. A failed read keeps the bytes
    /// that came before it.
    fn fill(&mut self, stream: &mut impl Read, len: usize) -> std::io::Result<()> {
        while self.filled < len {
            match stream.read(&mut self.frame[self.filled..len]) {
                Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                Ok(read) => self.filled += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

fn ws_write_text(out: &mut impl Write, text: &str) -> std::io::Result<()> {
    ws_write_frame(out, 0x1, text.as_bytes())
}

/// Server frames are not masked.
fn ws_write_frame(out: &mut impl Write, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut header = [0x80 | (opcode & 0x0f), 0, 0, 0, 0, 0, 0, 0, 0, 0];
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
    out.write_all(&header[..header_len])?;
    out.write_all(payload)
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
mod tests {
    use super::*;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use onetdns_core::test_sockets::{deadline_accept, deadline_connect};
    use onetdns_core::SecretString;

    use crate::api::testing::{handle_conn, handle_conn_until, test_state};
    use crate::metrics::{channel, PersistOpts, RecorderOpts};

    #[test]
    /// A dashboard stays open for hours, so each send gets the write limit from when it starts.
    fn every_send_has_until_the_write_limit_to_go_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut stream = SharedTcp::new(server);
        let mut out = BufWriter::new(&mut stream);
        let limit = Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS);
        ws_write_text(&mut out, "first").unwrap();
        send(&mut out).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let before = Instant::now();
        ws_write_text(&mut out, "second").unwrap();
        send(&mut out).unwrap();
        let deadline = out
            .get_ref()
            .write_deadline()
            .expect("보낸 뒤에 쓰기 기한이 없음");
        assert!(
            deadline >= before + limit && deadline <= Instant::now() + limit,
            "보낼 때마다 쓰기 기한을 새로 정하지 않음"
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
                    match handle_conn(deadline_accept(&listener), &st) {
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

            let mut auth_client = deadline_connect(addr);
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

    /// Sends the upgrade request with the admin token and `protocols`, and reads the 101 response.
    fn open_dashboard(addr: SocketAddr, protocols: &str) -> TcpStream {
        let mut ws = TcpStream::connect(addr).expect("connect websocket client");
        ws.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set websocket read timeout");
        ws.write_all(
            format!(
                "GET /v1/dashboard/ws HTTP/1.1\r\n\
                 Host: localhost\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Protocol: {protocols}\r\n\
                 Authorization: Bearer adm\r\n\
                 \r\n"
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
        ws
    }

    /// The opcode and payload of the next frame the server sends.
    fn next_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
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
        (head[0] & 0x0f, payload)
    }

    #[test]
    /// A write per frame costs a system call, and over TLS a record, for every query event.
    fn frames_wait_for_the_send_and_leave_together() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut stream = SharedTcp::new(server);
        let mut out = BufWriter::with_capacity(onetdns_tls::MAX_FRAGMENT, &mut stream);
        ws_write_text(&mut out, "first").unwrap();
        ws_write_text(&mut out, "second").unwrap();

        client
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(
            client.read(&mut [0u8; 1]).is_err(),
            "보내기 전에 프레임이 나감"
        );
        send(&mut out).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(next_text_frame(&mut client), "first");
        assert_eq!(next_text_frame(&mut client), "second");
    }

    /// Sends a text frame as a browser does, masked.
    fn send_text_frame(stream: &mut TcpStream, text: &str) {
        let mask = [1, 2, 3, 4];
        let mut frame = vec![0x81, 0x80 | u8::try_from(text.len()).unwrap()];
        frame.extend_from_slice(&mask);
        let masked = text.bytes().zip(mask.iter().cycle());
        frame.extend(masked.map(|(byte, key)| byte ^ key));
        stream.write_all(&frame).expect("write websocket frame");
    }

    #[test]
    /// A wait of one bin from the last send drifts, and then skips one.
    fn every_bin_of_the_graph_goes_out_once_it_is_whole() {
        let mut schedule = Schedule::after_replay(Instant::now());
        let mut due = |graph: Option<u64>, seconds: std::ops::Range<u64>| -> Vec<u64> {
            schedule.show_graph(graph.and_then(GraphRange::of));
            seconds
                .flat_map(|second| [second; 10])
                .filter(|second| schedule.history_due(*second).is_some())
                .collect()
        };
        assert_eq!(due(None, 1_003..1_020), []);
        assert_eq!(due(Some(60), 1_003..1_007), [1_003, 1_004, 1_005, 1_006]);
        for range in [300, 604_800] {
            assert_eq!(due(Some(range), 1_003..1_013), [1_003, 1_005, 1_010]);
        }
    }

    #[test]
    fn a_history_request_names_the_graph_or_none() {
        let asked = |text: &str| requested_graph(text.as_bytes());
        assert_eq!(
            asked(r#"{"type":"history","range":3600}"#),
            Some(GraphRange::of(3_600))
        );
        assert_eq!(asked(r#"{"type":"history"}"#), Some(None));
        assert_eq!(asked(r#"{"type":"history","range":61}"#), Some(None));
        assert_eq!(asked(r#"{"type":"other","range":60}"#), None);
        assert_eq!(asked("history"), None);
    }

    /// The payload of the next text frame the server sends.
    fn next_text_frame(stream: &mut TcpStream) -> String {
        loop {
            let (opcode, payload) = next_frame(stream);
            if opcode == 0x1 {
                return String::from_utf8(payload).expect("텍스트 프레임이 UTF-8이 아니다");
            }
        }
    }

    #[test]
    /// The dashboard first gets what it missed as replay, then queries as they come. Reconnecting
    /// with the last query it read, it gets only those after.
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
        let before = st.stats.recent(1).remove(0);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let addr = listener.local_addr().expect("test listener address");
        let close = |mut ws: TcpStream| {
            ws.write_all(&[0x88, 0x82, 0x01, 0x02, 0x03, 0x04, 0x02, 0xEA])
                .expect("write websocket close frame");
        };

        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                let _ = handle_conn(deadline_accept(&listener), &st);
            });
            let mut ws = open_dashboard(addr, "onetdns.v1");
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
            send_text_frame(&mut ws, r#"{"type":"history","range":300}"#);
            let history = loop {
                let text = next_text_frame(&mut ws);
                if text.starts_with("{\"type\":\"history\"") {
                    break text;
                }
            };
            assert!(history.contains("\"range_secs\":300"), "{history}");
            close(ws);
            server.join().expect("join test server");

            let server = scope.spawn(|| {
                let _ = handle_conn(deadline_accept(&listener), &st);
            });
            let resume = format!("onetdns.v1, resume.{}.{}", before.id, before.ts_ms);
            let mut ws = open_dashboard(addr, &resume);
            let hello = next_text_frame(&mut ws);
            assert!(hello.contains("\"replay_gap\":false"), "{hello}");
            let replay = next_text_frame(&mut ws);
            assert!(
                replay.contains("after.example"),
                "읽은 기록 다음부터 보내지 않았다: {replay}"
            );
            close(ws);
            server.join().expect("join test server");
        });
    }

    #[test]
    /// The dashboard asks for a new sign-in on 1008 and reconnects on any other code.
    fn the_server_says_why_it_closes_the_dashboard() {
        let cases: [(fn(&AppState, &AtomicBool), u16, &str); 2] = [
            (
                |st, _| {
                    st.auth
                        .replace_tokens(vec![SecretString::from("other")], Vec::new());
                },
                CLOSE_POLICY_VIOLATION,
                "토큰이 바뀌면 1008 로 닫아야 한다",
            ),
            (
                |_, drain| drain.store(true, Ordering::Relaxed),
                CLOSE_GOING_AWAY,
                "서버가 멈추면 1001 로 닫아야 한다",
            ),
        ];
        for (interrupt, code, expectation) in cases {
            let st = test_state("adm", "ro");
            let drain = Arc::new(AtomicBool::new(false));
            let end = ConnectionEnd {
                drain: Some(Arc::clone(&drain)),
                stop: Vec::new(),
            };
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
            let addr = listener.local_addr().expect("test listener address");
            std::thread::scope(|scope| {
                let server = scope.spawn(|| {
                    let _ = handle_conn_until(deadline_accept(&listener), &st, &end);
                });
                let mut ws = open_dashboard(addr, "onetdns.v1");
                next_text_frame(&mut ws);
                interrupt(&st, &drain);
                let deadline = Instant::now() + Duration::from_secs(5);
                let close = loop {
                    assert!(Instant::now() < deadline, "{expectation}");
                    let (opcode, payload) = next_frame(&mut ws);
                    if opcode == 0x8 {
                        break payload;
                    }
                };
                assert_eq!(close, code.to_be_bytes(), "{expectation}");
                drop(ws);
                server.join().expect("join test server");
            });
        }
    }

    #[test]
    fn websocket_accept_matches_rfc_example() {
        assert_eq!(
            websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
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
    /// The browser sends nothing for as long as it only watches. On Windows the shutdown in drop
    /// leaves the read waiting, so without a read timeout the handler waits on the join until the
    /// connection itself times out.
    fn dropping_the_dashboard_reader_ends_a_waiting_read() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let _client =
            TcpStream::connect(listener.local_addr().unwrap()).expect("connect test client");
        let (server, _) = listener.accept().expect("accept test connection");
        let reader = DashboardReader::spawn(&SharedTcp::new(server)).expect("spawn reader");
        std::thread::sleep(Duration::from_millis(100));

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(reader);
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("dropping the reader ends its read");
    }

    /// Hands out one byte per read, and times out before each.
    struct Trickle {
        bytes: std::vec::IntoIter<u8>,
        timed_out: bool,
    }

    impl Read for Trickle {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.timed_out = !self.timed_out;
            if self.timed_out {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            let Some(byte) = self.bytes.next() else {
                return Ok(0);
            };
            out[0] = byte;
            Ok(1)
        }
    }

    #[test]
    /// The read gives up each second, so a frame can straddle a timeout anywhere: in its header,
    /// its mask or its payload. The frame after it starts clean.
    fn frames_straddling_read_timeouts_are_read_whole() {
        let text = br#"{"type":"history","range":3600}"#;
        let mask = [1, 2, 3, 4];
        let mut wire = vec![0x81, 0x80 | text.len() as u8];
        wire.extend_from_slice(&mask);
        wire.extend(
            text.iter()
                .zip(mask.iter().cycle())
                .map(|(byte, key)| byte ^ key),
        );
        wire.extend_from_slice(&[0x89, 0x82, 5, 6, 7, 8, b'h' ^ 5, b'i' ^ 6]);
        let mut trickle = Trickle {
            bytes: wire.into_iter(),
            timed_out: false,
        };

        let mut frames = BrowserFrames::new();
        let mut read = Vec::new();
        while read.len() < 2 {
            match frames.read(&mut trickle) {
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {}
                frame => {
                    let (opcode, payload) = frame.expect("a whole frame");
                    read.push((opcode, payload.to_vec()));
                }
            }
        }
        assert_eq!(read, [(0x1, text.to_vec()), (0x9, b"hi".to_vec())]);
    }

    #[test]
    /// Nothing the dashboard sends needs more than the 125 bytes of a control frame, so a frame
    /// that declares more is refused before any of it is read.
    fn browser_frames_end_at_the_control_frame_limit() {
        let mut wire = vec![0x89, 0x80 | 125, 0, 0, 0, 0];
        wire.extend_from_slice(&[b'p'; 125]);
        wire.extend_from_slice(&[0x81, 0x80 | 126, 0, 126]);
        let mut wire = wire.as_slice();

        let mut frames = BrowserFrames::new();
        let (opcode, payload) = frames.read(&mut wire).expect("a 125-byte ping");
        assert_eq!((opcode, payload), (0x9, &[b'p'; 125][..]));
        let refused = frames
            .read(&mut wire)
            .expect_err("a longer frame is refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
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
