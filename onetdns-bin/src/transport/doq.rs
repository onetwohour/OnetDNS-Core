//! DoQ listener: one query per QUIC stream. quic_listener accepts and keeps connections; this
//! hands queries to workers, says how they check a query and frame its answer, and writes what
//! they made to streams.

use std::io;
use std::net::UdpSocket;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use onetdns_proto::Message;
use onetdns_quic::{doq, Connection, QuicError};
use onetdns_runtime::Transport as RtTransport;
use onetdns_tls::ServerConfig;

use super::quic_listener::{self, Abandon, Intake, QuicCommon, QuicListener, QuicService};
use super::qworker::{Codec, QueryJob, Refusal};
use crate::native::NativeServer;

/// Serves DoQ on `socket`, already bound.
pub(crate) fn serve_doq(
    socket: UdpSocket,
    tls: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    handler: Arc<NativeServer>,
    shutdown: Arc<AtomicBool>,
    common: QuicCommon,
) -> io::Result<QuicListener> {
    quic_listener::serve(Doq, socket, tls, handler, shutdown, common)
}

/// The reason to close the connection with DOQ_PROTOCOL_ERROR, or None. RFC 9250 makes a non-zero
/// message ID and the edns-tcp-keepalive option fatal: streams already pair queries with responses,
/// and keepalive belongs to TCP and conflicts with QUIC's own connection management.
fn doq_protocol_error(req: &Message) -> Option<&'static str> {
    if req.header.id != 0 {
        return Some("DNS message ID over QUIC must be zero");
    }
    let carries_keepalive = req
        .opt()
        .and_then(onetdns_proto::Edns::from_record)
        .is_some_and(|edns| edns.has_option(onetdns_proto::EDNS_TCP_KEEPALIVE));
    if carries_keepalive {
        return Some("edns-tcp-keepalive is not allowed over QUIC");
    }
    None
}

pub(crate) struct Doq;

impl Codec for Doq {
    fn refusal(request: &Message) -> Option<Refusal> {
        let reason = doq_protocol_error(request)?;
        Some(Refusal {
            stage: "doq_protocol_error",
            reason,
        })
    }

    fn frame(head: &mut Vec<u8>, dns: &mut [u8], _max_age: u32) -> bool {
        let Some(length) = doq::length_prefix(dns) else {
            return false;
        };
        // Forced on every answer, so no path can send a non-zero ID.
        if let Some(id) = dns.get_mut(..2) {
            id.fill(0);
        }
        head.extend_from_slice(&length);
        true
    }
}

impl QuicService for Doq {
    type Conn = Connection;
    const NAME: &'static str = "doq";

    fn dispatch(&self, conn: &mut Connection, intake: &mut Intake<'_, Self>) {
        while conn.next_reset().is_some() {}
        while let Some((stream_id, query)) = conn.next_stream_request() {
            let job = QueryJob {
                conn_key: intake.key(),
                epoch: intake.epoch(),
                stream_id,
                query,
                peer: intake.peer(),
                transport: RtTransport::DoQ,
                auth_identity: conn.client_auth_identity().cloned(),
                token: None,
                charge: intake.charge(),
            };
            if !intake.submit(conn, job) {
                return;
            }
        }
    }

    fn send_answer(
        conn: &mut Connection,
        stream_id: u64,
        answer: Vec<u8>,
    ) -> Result<(), QuicError> {
        conn.send_stream_owned(stream_id, answer, true)
    }

    /// RFC 9250 makes a query that breaks its rules fatal to the connection.
    fn refuse(conn: &mut Connection, _: u64, reason: &'static str) -> Result<(), QuicError> {
        conn.close(doq::PROTOCOL_ERROR, reason);
        Ok(())
    }

    /// A query the server chose not to answer is no internal error, so its stream ends with
    /// DOQ_UNSPECIFIED_ERROR.
    fn cancel(conn: &mut Connection, stream_id: u64) -> Result<(), QuicError> {
        conn.reset_stream(stream_id, doq::UNSPECIFIED_ERROR)
    }

    fn abandon(conn: &mut Connection, why: Abandon) {
        let (code, reason) = match why {
            Abandon::Shutdown => (doq::NO_ERROR, ""),
            Abandon::Internal => (doq::INTERNAL_ERROR, "Could not send a DNS response"),
            Abandon::ExcessiveLoad => (doq::EXCESSIVE_LOAD, "Server resource limit exceeded"),
        };
        conn.close(code, reason);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/doq.rs"]
mod tests;
