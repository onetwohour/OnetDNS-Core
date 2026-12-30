//! DoH3 listener: DNS over HTTP/3 over QUIC. quic_listener accepts and keeps connections; this
//! checks request paths, hands queries to workers, says how they frame an answer, and writes what
//! they made to streams.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use onetdns_http2::server::STATUS_BAD_REQUEST;
use onetdns_proto::Message;
use onetdns_quic::{h3, H3Connection, H3Error, QuicError};
use onetdns_runtime::Transport as RtTransport;
use onetdns_tls::ServerConfig;

use super::quic_listener::{self, Abandon, Intake, QuicCommon, QuicListener, QuicService};
use super::qworker::{Codec, QueryJob, Refusal};
use crate::native::NativeServer;

/// Serves DoH3 on `socket`, already bound.
pub(crate) fn serve_doh3(
    socket: UdpSocket,
    tls: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    handler: Arc<NativeServer>,
    doh_path: String,
    shutdown: Arc<AtomicBool>,
    common: QuicCommon,
) -> io::Result<QuicListener> {
    quic_listener::serve(
        Doh3 {
            doh_path,
            handler: Arc::clone(&handler),
        },
        socket,
        tls,
        handler,
        shutdown,
        common,
    )
}

/// The HTTP/1.1 and HTTP/2 rule, so a client's token reads the same on every transport.
fn match_doh_path<'p>(path: &'p [u8], expected: &str) -> Option<Option<&'p str>> {
    let path_only = path.split(|&b| b == b'?').next().unwrap_or(path);
    onetdns_http2::server::match_doh_path(path_only, expected)
}

pub(crate) struct Doh3 {
    doh_path: String,
    /// Knows which path tokens a client entry lists.
    handler: Arc<NativeServer>,
}

impl Codec for Doh3 {
    fn refusal(_: &Message) -> Option<Refusal> {
        None
    }

    fn frame(head: &mut Vec<u8>, dns: &mut [u8], max_age: u32) -> bool {
        h3::answer_head(head, dns.len(), max_age);
        true
    }
}

impl QuicService for Doh3 {
    type Conn = H3Connection;
    const NAME: &'static str = "doh3";

    fn dispatch(&self, h3: &mut H3Connection, intake: &mut Intake<'_, Self>) {
        while let Some(r) = h3.next_request() {
            let Some(token) = match_doh_path(r.path(), &self.doh_path) else {
                if !send_status(h3, intake.peer(), r.stream_id, b"404") {
                    return;
                }
                continue;
            };
            let token = match token {
                None => None,
                Some(token) => {
                    match super::doh::path_token(&self.handler, Self::NAME, intake.peer(), token) {
                        Some(identity) => Some(identity),
                        None => {
                            if !send_status(h3, intake.peer(), r.stream_id, b"403") {
                                return;
                            }
                            continue;
                        }
                    }
                }
            };
            let job = QueryJob {
                conn_key: intake.key(),
                epoch: intake.epoch(),
                stream_id: r.stream_id,
                query: r.into_wire(),
                peer: intake.peer(),
                transport: RtTransport::DoH3,
                auth_identity: h3.client_auth_identity().cloned(),
                token,
                charge: intake.charge(),
            };
            if !intake.submit(h3, job) {
                return;
            }
        }
    }

    fn send_answer(
        h3: &mut H3Connection,
        stream_id: u64,
        answer: Vec<u8>,
    ) -> Result<(), QuicError> {
        h3.send_encoded_response(stream_id, answer)
    }

    /// An unreadable body, or a response sent as a query, is the request's fault. Sending nothing
    /// would leave the stream hanging until the client's deadline.
    fn refuse(h3: &mut H3Connection, stream_id: u64, _: &'static str) -> Result<(), QuicError> {
        h3.send_status(stream_id, STATUS_BAD_REQUEST.as_bytes())
    }

    fn cancel(h3: &mut H3Connection, stream_id: u64) -> Result<(), QuicError> {
        h3.cancel_request(stream_id)
    }

    fn go_away(h3: &mut H3Connection) -> Result<(), QuicError> {
        h3.go_away()
    }

    fn abandon(h3: &mut H3Connection, why: Abandon) {
        h3.close(match why {
            Abandon::Shutdown => H3Error::NoError,
            Abandon::Internal => H3Error::Internal,
            Abandon::ExcessiveLoad => H3Error::ExcessiveLoad,
        });
    }
}

/// True when the connection is still usable; otherwise it is already closed.
fn send_status(h3: &mut H3Connection, peer: SocketAddr, stream_id: u64, status: &[u8]) -> bool {
    let sent = h3.send_status(stream_id, status);
    quic_listener::connection_survives::<Doh3>(h3, peer, sent)
}

#[cfg(test)]
#[path = "../../tests/unit/transport/doh3.rs"]
mod tests;
