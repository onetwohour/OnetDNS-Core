//! The dashboard's live WebSocket stream.

use std::io::{BufWriter, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::{json, unix_now, MutexExt};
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

/// The browser's latest requests; RFC 6455 lets a pong answer only the most recent ping.
#[derive(Default)]
struct Asked {
    graph: Option<Option<GraphRange>>,
    ping: Option<([u8; MAX_BROWSER_PAYLOAD], usize)>,
    closed: bool,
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
        let asked = std::mem::take(&mut *reader.asked.lock_recover());
        if let Some(graph) = asked.graph {
            schedule.show_graph(graph);
        }
        if let Some((ping, len)) = asked.ping {
            ws_write_frame(out, 0xA, &ping[..len])?;
        }
        if asked.closed {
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

/// Reads browser frames on its own thread; dropping it shuts the socket down and joins.
struct DashboardReader {
    stream: SharedTcp,
    asked: Arc<Mutex<Asked>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DashboardReader {
    /// On failure, leaves no thread or socket clone behind.
    fn spawn(stream: &SharedTcp) -> std::io::Result<Self> {
        let mut read_stream = stream.clone();
        // On Windows a shutdown does not wake a read already waiting on the socket. The wait ends
        // within a second instead, and the next read fails on the shut-down socket.
        read_stream.set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
        let asked = Arc::new(Mutex::new(Asked::default()));
        let mailbox = asked.clone();
        let thread = std::thread::Builder::new()
            .name("onetdns-dashboard-ws-read".to_string())
            .stack_size(CONTROL_CONNECTION_STACK_BYTES)
            .spawn(move || {
                let mut frames = BrowserFrames::new();
                loop {
                    match frames.read(&mut read_stream) {
                        Ok((0x1, payload)) => {
                            if let Some(graph) = requested_graph(payload) {
                                mailbox.lock_recover().graph = Some(graph);
                            }
                        }
                        Ok((0x9, payload)) => {
                            let mut ping = [0; MAX_BROWSER_PAYLOAD];
                            ping[..payload.len()].copy_from_slice(payload);
                            mailbox.lock_recover().ping = Some((ping, payload.len()));
                        }
                        Ok((0x8, _)) => break,
                        Ok(_) => {}
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => break,
                    }
                }
                mailbox.lock_recover().closed = true;
            })?;
        Ok(Self {
            stream: stream.clone(),
            asked,
            thread: Some(thread),
        })
    }
}

impl Drop for DashboardReader {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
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
#[path = "../../tests/unit/api/websocket.rs"]
mod tests;
