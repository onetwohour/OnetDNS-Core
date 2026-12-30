//! DoT listener: length-prefixed DNS messages over TLS. After the handshake, queries go through the
//! same handler and pipeline as other transports.
//!
//! Connection count and deadlines are capped; otherwise connections that start a handshake and then
//! do nothing could take every slot.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::tcp::DeadlineTcp;
use onetdns_proto::{Message, Writer};
use onetdns_runtime::{Handler, RequestCtx, Transmit, Transport as RtTransport};
use onetdns_tls::{server_handshake, ServerConfig, TlsConnection, TlsError};

use super::connection_limit::{
    spawn_bounded_connection_thread, AdmissionProtocol, AdmittedConnection, ConnectionLimiter,
    ConnectionSignals, EncryptedTcpListener, PrefixedTcp,
};
use super::observe;
use crate::native::NativeServer;

/// Time for one handshake, or for one query and its answer from the query's first byte; also the
/// idle limit between queries when the handler sets none. A connection silent this long is idle and
/// closed.
const DOT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Serves DoT on `listener`, already bound.
pub fn serve_dot(
    listener: TcpListener,
    tls: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    handler: Arc<NativeServer>,
    admission: Arc<ConnectionLimiter>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<EncryptedTcpListener> {
    let drops = handler.clone();
    EncryptedTcpListener::spawn(
        listener,
        "dot",
        AdmissionProtocol::Tls,
        admission,
        move |source| drops.drops_source(source),
        Some(shutdown),
        move |connection: AdmittedConnection| {
            let peer = connection.peer;
            let tls = tls.clone();
            let handler = handler.clone();
            let spawned = spawn_bounded_connection_thread("dot-connection", move || {
                let AdmittedConnection {
                    stream,
                    signals,
                    hold: _hold,
                    ..
                } = connection;
                let result = onetdns_core::isolation::catch_request(|| {
                    let tls = tls.load().as_arc().clone();
                    serve_conn(stream, tls, &handler, &signals, DOT_IO_TIMEOUT)
                });
                if let Ok(Err(error)) = result {
                    if !signals.stopping() {
                        match error {
                            ConnError::Tls(error) => {
                                observe::record_error("dot", "connection", Some(peer), error)
                            }
                            ConnError::Dns(stage, detail) => {
                                observe::record_error("dot", stage, Some(peer), detail)
                            }
                        }
                    }
                }
            });
            match spawned {
                Ok(thread) => drop(thread),
                Err(error) => observe::record_error("dot", "thread_spawn", Some(peer), error),
            }
        },
    )
}

/// On a TLS failure, the TLS layer has already sent its alert. A broken DNS exchange is still fine
/// as TLS, so close_notify goes out before closing, as on a clean close.
enum ConnError {
    Tls(TlsError),
    /// Stage name for error counts, and the reason to log.
    Dns(&'static str, &'static str),
}

impl From<TlsError> for ConnError {
    fn from(error: TlsError) -> Self {
        ConnError::Tls(error)
    }
}

/// `io_timeout` bounds the handshake and each query, and is the idle limit between queries unless
/// the handler sets one.
fn serve_conn(
    stream: PrefixedTcp,
    tls: Arc<ServerConfig>,
    handler: &NativeServer,
    signals: &ConnectionSignals,
    io_timeout: Duration,
) -> Result<(), ConnError> {
    let src = stream.peer_addr().map_err(TlsError::from)?;

    let mut stream = signals.watch(DeadlineTcp::new(stream, Instant::now() + io_timeout));
    let mut conn = server_handshake(&mut stream, tls)?;
    let served = serve_queries(&mut conn, &mut stream, handler, src, io_timeout);
    send_close_notify_without_waiting(&mut conn, &mut stream.into_inner());
    served
}

/// Writes close_notify once, without waiting, before closing. RFC 8446 requires it from a side that
/// closes its writes without an error alert; without it, the client cannot tell this from a
/// truncated response. The TLS layer skips it after an alert or when records were not fully sent.
///
/// It is also sent when an idle deadline passes and when the listener stops, so it writes to a
/// socket without the deadline and stop signals, and does not wait, so shutdown is never delayed.
/// With a full send buffer, the connection closes without it.
pub(super) fn send_close_notify_without_waiting(
    conn: &mut TlsConnection,
    socket: &mut PrefixedTcp,
) {
    if socket.set_nonblocking(true).is_ok() {
        let _ = conn.send_close_notify(socket);
    }
}

/// Ok when no query was lost: the peer closed between messages, the deadline passed with no next
/// query, or the handler chose not to answer. With ConnError::Dns, the TLS connection is still
/// sound.
fn serve_queries(
    conn: &mut TlsConnection,
    stream: &mut DeadlineTcp<PrefixedTcp>,
    handler: &NativeServer,
    src: SocketAddr,
    io_timeout: Duration,
) -> Result<(), ConnError> {
    let tls_auth_identity = conn.client_auth_identity().map(|s| s.to_string());

    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let mut writer = Writer::new();
    let mut framed = Vec::with_capacity(2050);
    loop {
        if buf.is_empty() {
            let idle = handler.stream_idle_timeout().unwrap_or(io_timeout);
            stream.await_request(Instant::now() + idle, io_timeout);
        } else {
            // The record that carried the last query also carried part of this one.
            stream.set_deadline(Instant::now() + io_timeout);
        }
        let len_bytes = match read_n(conn, stream, &mut buf, 2) {
            Ok(bytes) => bytes,
            // Closed between length-prefixed messages, so no query was lost. Many clients close
            // without close_notify after their answer, so this is not an error.
            Err(TlsError::CloseNotify | TlsError::Eof) if buf.is_empty() => return Ok(()),
            // The deadline passed before the next query's first byte: an idle connection. Unlike
            // one that stalled mid-query, it lost nothing.
            Err(TlsError::Io(_)) if buf.is_empty() && stream.idle_expired() => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
        if len < 12 {
            return Err(ConnError::Dns(
                "dns_short_message",
                "DNS message shorter than its header",
            ));
        }
        let msg_bytes = read_n(conn, stream, &mut buf, len)?;
        let request = match Message::parse(&msg_bytes) {
            Ok(m) => m,
            Err(error) => {
                observe::record_error("dot", "dns_parse", Some(src), error);
                // An unreadable message still gets an answer, and the connection stays open. The
                // framing is the same as Do53 over TCP, so message boundaries are already known;
                // closing on one bad message would cost a pipelining client its connection and TLS
                // handshake.
                let ctx = RequestCtx {
                    src,
                    transport: RtTransport::DoT,
                    raw: Some(msg_bytes.as_slice()),
                    auth_identity: tls_auth_identity.as_deref(),
                };
                if msg_bytes[2] & 0x80 == 0 {
                    if let Some(response) = handler.handle_unparsable(&msg_bytes, &ctx) {
                        writer.clear();
                        if response.try_encode_into(&mut writer).is_ok() {
                            if let Ok(n) = u16::try_from(writer.buf.len()) {
                                framed.clear();
                                framed.extend_from_slice(&n.to_be_bytes());
                                framed.extend_from_slice(&writer.buf);
                                conn.write_app(stream, &framed)?;
                            }
                        }
                    }
                }
                continue;
            }
        };
        if request.header.response {
            return Err(ConnError::Dns(
                "dns_response_as_query",
                "unsolicited DNS response",
            ));
        }
        let ctx = RequestCtx {
            src,
            transport: RtTransport::DoT,
            raw: Some(msg_bytes.as_slice()),
            auth_identity: tls_auth_identity.as_deref(),
        };

        let mut out = Frames {
            conn,
            stream,
            writer: &mut writer,
            framed: &mut framed,
            error: None,
        };
        let completed = handler.handle_stream(&request, &ctx, &mut out);
        if let Some(error) = out.error {
            return Err(error);
        }
        if !completed {
            // The handler chose not to answer. That is policy, not a transport error. The
            // connection is closed so the client does not wait out its deadline for an answer that
            // will never come.
            return Ok(());
        }
    }
}

/// Sends each response as a length-prefixed message in TLS records. The error that stopped a send
/// is kept: the connection ends with it, unlike a query the handler chose not to answer.
struct Frames<'a> {
    conn: &'a mut TlsConnection,
    stream: &'a mut DeadlineTcp<PrefixedTcp>,
    writer: &'a mut Writer,
    framed: &'a mut Vec<u8>,
    error: Option<ConnError>,
}

impl Frames<'_> {
    fn write(&mut self, response: &Message) -> Result<(), ConnError> {
        self.writer.clear();
        response
            .try_encode_into(self.writer)
            .map_err(|_| ConnError::Dns("dns_encode", "response could not be encoded"))?;
        let n = u16::try_from(self.writer.buf.len())
            .map_err(|_| ConnError::Dns("dns_encode", "response exceeds the 65535-byte frame"))?;
        self.framed.clear();
        self.framed.extend_from_slice(&n.to_be_bytes());
        self.framed.extend_from_slice(&self.writer.buf);
        self.conn.write_app(self.stream, self.framed)?;
        Ok(())
    }
}

impl Transmit for Frames<'_> {
    fn send(&mut self, response: &Message) -> Option<&[u8]> {
        if let Err(error) = self.write(response) {
            self.error = Some(error);
            return None;
        }
        Some(&self.writer.buf)
    }
}

fn read_n<S: Read + Write>(
    conn: &mut TlsConnection,
    stream: &mut S,
    buf: &mut Vec<u8>,
    n: usize,
) -> Result<Vec<u8>, TlsError> {
    while buf.len() < n {
        buf.extend_from_slice(&conn.read_app(stream)?);
    }
    let out = buf[..n].to_vec();
    buf.drain(..n);
    Ok(out)
}

#[cfg(test)]
#[path = "../../tests/unit/transport/dot.rs"]
mod tests;
