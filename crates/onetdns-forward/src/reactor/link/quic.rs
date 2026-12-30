//! The QUIC side of a link: a DoQ or DoH3 connection, driven by the datagrams its socket receives
//! and by its timers.

use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

use onetdns_core::poll::Interest;
use onetdns_quic::{
    doq, Connection, DoqClient, DoqResponse, H3Client, H3Error, H3Response, QuicError,
    MAX_RECV_UDP_PAYLOAD,
};
use onetdns_tls::TrustStore;

use super::{Close, LinkServer, Peer, Protocol, Reply};
use crate::quicdrive::{
    check_liveness, feed, flush_out, handshake_failed, harvest_sessions, liveness_due_ms,
    new_client_connection, QuicDriven, QuicSocket, READS_PER_PUMP,
};
use crate::trust::TlsCacheScope;
use crate::{io_err, ForwardError};

enum Client {
    Doq(Box<DoqClient>),
    Doh3(Box<H3Client>),
}

impl Client {
    /// Queues `query` on a new stream and returns the stream.
    fn send(&mut self, query: &[u8], server: LinkServer<'_>) -> Result<u64, QuicError> {
        match self {
            Client::Doq(doq) => doq.send_query(query),
            Client::Doh3(h3) => h3.send_request(server.name, server.path, query),
        }
    }

    fn cancel(&mut self, stream: u64) {
        match self {
            Client::Doq(doq) => doq.cancel(stream),
            Client::Doh3(h3) => h3.cancel(stream),
        }
    }

    /// Whether the server asked for no new queries here, with an HTTP/3 GOAWAY.
    fn going_away(&self) -> bool {
        matches!(self, Client::Doh3(h3) if h3.is_going_away())
    }

    /// Hands each reply that came since the last call to `each`.
    fn replies(&mut self, mut each: impl FnMut(u64, Reply)) {
        match self {
            Client::Doq(doq) => {
                while let Some((stream, response)) = doq.next_response() {
                    let reply = match response {
                        DoqResponse::Dns(message) => Reply::Dns { message, age: 0 },
                        DoqResponse::Unanswered => Reply::Reset,
                    };
                    each(stream, reply);
                }
            }
            Client::Doh3(h3) => {
                while let Some((stream, response)) = h3.next_response() {
                    let reply = match response {
                        H3Response::Dns { body, age } => Reply::Dns { message: body, age },
                        H3Response::NotDns(status) => Reply::Status(status),
                        H3Response::Unprocessed => Reply::Refused,
                        H3Response::Reset => Reply::Reset,
                        H3Response::NoRoom => Reply::NoRoom,
                    };
                    each(stream, reply);
                }
            }
        }
    }

    fn close(&mut self, why: Close) {
        match self {
            Client::Doq(doq) => {
                let (code, reason) = match why {
                    Close::NoError => (doq::NO_ERROR, ""),
                    Close::Protocol => (doq::PROTOCOL_ERROR, "Invalid DNS response"),
                    Close::Internal => (doq::INTERNAL_ERROR, "Could not send the DNS query"),
                };
                doq.conn_mut().close(code, reason);
            }
            Client::Doh3(h3) => h3.close(match why {
                Close::NoError => H3Error::NoError,
                Close::Protocol => H3Error::GeneralProtocol,
                Close::Internal => H3Error::Internal,
            }),
        }
    }
}

impl QuicDriven for Client {
    fn recv_datagram(&mut self, dg: &mut [u8]) -> Result<(), QuicError> {
        match self {
            Client::Doq(doq) => doq.conn_mut().recv_datagram(dg),
            Client::Doh3(h3) => h3.recv_datagram(dg),
        }
    }

    fn conn(&self) -> &Connection {
        match self {
            Client::Doq(doq) => doq.conn(),
            Client::Doh3(h3) => h3.conn(),
        }
    }

    fn conn_mut(&mut self) -> &mut Connection {
        match self {
            Client::Doq(doq) => doq.conn_mut(),
            Client::Doh3(h3) => h3.conn_mut(),
        }
    }
}

pub(super) struct QuicConn {
    sock: QuicSocket,
    client: Client,
    /// The zero of the connection's clock.
    created: Instant,
}

impl Drop for QuicConn {
    /// Tells the server the connection is going away; without the notice, the server holds it
    /// until its own idle deadline.
    fn drop(&mut self) {
        self.client.close(Close::NoError);
        let _ = flush_out(&mut self.sock, &mut self.client);
    }
}

impl QuicConn {
    /// A DoQ connection, or a DoH3 one for a DoH3 server.
    pub(super) fn open(
        server: LinkServer<'_>,
        scope: TlsCacheScope,
        trust: &TrustStore,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let doh3 = server.protocol == Protocol::Doh3;
        let uni = if doh3 {
            onetdns_quic::h3::PEER_UNI_STREAMS
        } else {
            doq::PEER_UNI_STREAMS
        };
        let alpn = server.protocol.alpn();
        let (sock, conn) =
            new_client_connection(server.addr, server.name, alpn, uni, None, trust, scope)?;
        let client = if doh3 {
            Client::Doh3(Box::new(H3Client::new(conn)))
        } else {
            Client::Doq(Box::new(DoqClient::new(conn)))
        };
        Ok(QuicConn {
            sock,
            client,
            created: now,
        })
    }

    fn clock(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.created).as_millis() as u64
    }

    pub(super) fn is_up(&self) -> bool {
        let conn = self.client.conn();
        conn.is_handshake_complete() && conn.can_send_app()
    }

    pub(super) fn handshake_complete(&self) -> bool {
        self.client.conn().is_handshake_complete()
    }

    pub(super) fn takes_queries(&self) -> bool {
        !self.client.going_away() && !self.client.conn().is_closed()
    }

    pub(super) fn polled(&self) -> (RawFd, Interest) {
        (self.sock.socket().as_raw_fd(), Interest::Read)
    }

    /// When the connection has something to do though no datagram arrives: its timers, which close
    /// an idle one at its idle deadline, and the check on the server while a query waits.
    pub(super) fn wake_by(&self, has_streams: bool) -> Option<Instant> {
        let conn = self.client.conn();
        let liveness = (self.is_up() && has_streams)
            .then(|| liveness_due_ms(conn))
            .flatten();
        let due = conn.next_timeout_ms().into_iter().chain(liveness).min()?;
        self.created.checked_add(Duration::from_millis(due))
    }

    /// Queues `query` on a new stream and returns the stream.
    pub(super) fn send(
        &mut self,
        query: &[u8],
        server: LinkServer<'_>,
        now: Instant,
    ) -> Result<u64, ForwardError> {
        let clock = self.clock(now);
        self.client.conn_mut().set_now(clock);
        self.client.send(query, server).map_err(|error| {
            let name = server.protocol.name();
            ForwardError::Io(format!("Could not send the {name} query: {error}"))
        })
    }

    /// Asks the server to stop on `stream`.
    pub(super) fn cancel(&mut self, stream: u64, now: Instant) {
        let clock = self.clock(now);
        self.client.conn_mut().set_now(clock);
        self.client.cancel(stream);
    }

    pub(super) fn close(&mut self, why: Close, now: Instant) {
        let clock = self.clock(now);
        self.client.conn_mut().set_now(clock);
        self.client.close(why);
    }

    /// Sends what the connection has queued.
    pub(super) fn flush(&mut self) -> Result<(), ForwardError> {
        flush_out(&mut self.sock, &mut self.client)
    }

    /// Reads what arrived, runs the timers that are due, checks on the server while a query waits,
    /// and sends what is queued. Hands each reply to `arrived`.
    pub(super) fn drive(
        &mut self,
        now: Instant,
        peer: &Peer,
        has_streams: bool,
        arrived: impl FnMut(u64, Reply),
    ) -> Result<(), ForwardError> {
        let clock = self.clock(now);
        let io = self.take_datagrams(clock);
        self.client.replies(arrived);
        let failure = io
            .err()
            .or_else(|| self.down(clock, peer.protocol, has_streams))
            .or_else(|| self.flush().err());
        if let Some(error) = failure {
            return Err(error);
        }
        let alpn = peer.protocol.alpn();
        harvest_sessions(
            self.client.conn_mut(),
            peer.addr,
            &peer.name,
            alpn,
            peer.scope,
        );
        Ok(())
    }

    /// Reads what arrived and runs the timers that are due.
    fn take_datagrams(&mut self, clock: u64) -> Result<(), ForwardError> {
        self.client.conn_mut().set_now(clock);
        let mut buf = [0u8; MAX_RECV_UDP_PAYLOAD as usize];
        for _ in 0..READS_PER_PUMP {
            let Some(n) = self.sock.try_recv(&mut buf).map_err(io_err)? else {
                break;
            };
            feed(&mut self.client, &mut buf[..n])?;
        }
        let conn = self.client.conn_mut();
        if conn.next_timeout_ms().is_some_and(|due| clock >= due) {
            conn.on_timeout(clock);
        }
        Ok(())
    }

    /// Why the connection can carry no more queries, if it cannot: closed, or its server gone while
    /// a query waits.
    fn down(&mut self, clock: u64, protocol: Protocol, has_streams: bool) -> Option<ForwardError> {
        let conn = self.client.conn();
        let name = protocol.name();
        if let Some(detail) = conn.close_detail() {
            if !conn.is_handshake_complete() {
                return Some(handshake_failed(conn));
            }
            return Some(ForwardError::Io(format!(
                "{name} connection closed: {detail}"
            )));
        }
        if !(self.is_up() && has_streams) || check_liveness(self.client.conn_mut(), clock) {
            return None;
        }
        Some(ForwardError::Io(format!(
            "No response on the {name} connection"
        )))
    }
}
