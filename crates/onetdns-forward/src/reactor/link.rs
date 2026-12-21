//! QUIC connections from one reactor to its DoQ and DoH3 upstreams. The queries to one server share
//! a link, each on a stream of its own, so the reactor holds one connection per server however
//! many queries are in flight.
//!
//! A query is queued as soon as it is asked: the connection holds it until the handshake has
//! authenticated the server. No link checks certificates for revocation, so a try under a policy
//! that does is left to the blocking path.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use onetdns_proto::Message;
use onetdns_quic::{
    doq, Connection, DoqClient, DoqResponse, H3Client, H3Error, H3Response, QuicError,
    MAX_RECV_UDP_PAYLOAD,
};
use onetdns_tls::TrustStore;

use super::{Ask, NotAsked};
use crate::quicdrive::{
    feed, flush_out, handshake_failed, harvest_sessions, new_client_connection, read_answer,
    silence_limit_ms, QuicDriven, QuicSocket, READS_PER_PUMP,
};
use crate::trust::{tls_cache_scope, TlsCacheScope};
use crate::upstream::{Endpoint, Transport, Upstream};
use crate::{io_err, note_upstream_connect_failure, ForwardError};

/// Marks a poll entry as a link's rather than an exchange's.
pub(super) const LINK: usize = 1 << (usize::BITS - 1);

/// A DoQ or DoH3 upstream asked straight at its address.
#[derive(Clone, Copy)]
struct QuicServer<'a> {
    addr: SocketAddr,
    name: &'a str,
    /// Where DoH3 requests go; empty for DoQ.
    path: &'a str,
    protocol: Protocol,
}

impl<'a> QuicServer<'a> {
    /// None for an upstream asked any other way.
    fn of(upstream: &'a Upstream) -> Option<Self> {
        let Endpoint::Direct(addr) = upstream.endpoint else {
            return None;
        };
        let (name, path, protocol) = match &upstream.transport {
            Transport::Doq { server_name } => (server_name, "", Protocol::Doq),
            Transport::Doh3 { server_name, path } => (server_name, path.as_str(), Protocol::Doh3),
            _ => return None,
        };
        Some(QuicServer {
            addr,
            name,
            path,
            protocol,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Doq,
    Doh3,
}

impl Protocol {
    fn alpn(self) -> &'static [u8] {
        match self {
            Protocol::Doq => b"doq",
            Protocol::Doh3 => b"h3",
        }
    }

    /// The transport as logs name it.
    fn label(self) -> &'static str {
        match self {
            Protocol::Doq => "doq",
            Protocol::Doh3 => "doh3",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Protocol::Doq => "DoQ",
            Protocol::Doh3 => "DoH3",
        }
    }
}

/// What a server sent back for one query.
enum Reply {
    /// A DNS message, not yet checked against the query.
    Dns(Vec<u8>),
    /// An HTTP status and no DNS message.
    Status(u16),
    /// The server reset the stream.
    Reset,
    /// The server is going away and left the query unprocessed, for another connection to take.
    Refused,
}

/// Why this side closes a link.
#[derive(Clone, Copy)]
enum Close {
    /// No query needs it any more.
    NoError,
    /// The server broke the protocol.
    Protocol,
    /// A query could not be queued on it.
    Internal,
}

enum Client {
    Doq(Box<DoqClient>),
    Doh3(Box<H3Client>),
}

impl Client {
    /// Queues `query` on a new stream and returns the stream.
    fn send(&mut self, query: &[u8], server: QuicServer<'_>) -> Result<u64, QuicError> {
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
                for (stream, response) in doq.take_responses() {
                    let reply = match response {
                        DoqResponse::Dns(message) => Reply::Dns(message),
                        DoqResponse::Unanswered => Reply::Reset,
                    };
                    each(stream, reply);
                }
            }
            Client::Doh3(h3) => {
                let refused = h3.is_going_away();
                for (stream, response) in h3.take_responses() {
                    let reply = match response {
                        H3Response::Dns(body) => Reply::Dns(body),
                        H3Response::NotDns(status) => Reply::Status(status),
                        H3Response::Unanswered if refused => Reply::Refused,
                        H3Response::Unanswered => Reply::Reset,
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
    fn recv_datagram(&mut self, dg: &[u8]) -> Result<(), QuicError> {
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

/// One QUIC connection to an upstream, shared by the queries the reactor asks it.
struct Link {
    addr: SocketAddr,
    name: Box<str>,
    protocol: Protocol,
    /// The policy the connection was made under.
    scope: TlsCacheScope,
    sock: QuicSocket,
    client: Client,
    /// The zero of the connection's clock.
    created: Instant,
    /// When a datagram last arrived, or when a query went out while none was in flight.
    heard: Instant,
    /// The queries in flight, and the replies not yet taken, by stream.
    streams: HashMap<u64, Stream>,
    /// Why the link takes no more queries. Every exchange on it was woken to learn so.
    failure: Option<ForwardError>,
    /// A failure to connect was logged; a link counts once however many queries waited on it.
    noted_connect_failure: bool,
}

struct Stream {
    /// The slot of the exchange the query is for.
    exchange: usize,
    reply: Option<Reply>,
}

impl Drop for Link {
    /// Tells the server the connection is going away; without the notice, the server holds it
    /// until its own idle deadline.
    fn drop(&mut self) {
        self.client.close(Close::NoError);
        let _ = flush_out(&self.sock, &mut self.client);
    }
}

impl Link {
    fn open(
        server: QuicServer<'_>,
        scope: TlsCacheScope,
        trust: &TrustStore,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let alpn = server.protocol.alpn();
        let (sock, conn) =
            new_client_connection(server.addr, server.name, alpn, None, trust, scope)?;
        let client = match server.protocol {
            Protocol::Doq => Client::Doq(Box::new(DoqClient::new(conn))),
            Protocol::Doh3 => Client::Doh3(Box::new(H3Client::new(conn))),
        };
        Ok(Link {
            addr: server.addr,
            name: server.name.into(),
            protocol: server.protocol,
            scope,
            sock,
            client,
            created: now,
            heard: now,
            streams: HashMap::new(),
            failure: None,
            noted_connect_failure: false,
        })
    }

    fn reaches(&self, server: QuicServer<'_>) -> bool {
        self.addr == server.addr && self.protocol == server.protocol && *self.name == *server.name
    }

    fn is_up(&self) -> bool {
        let conn = self.client.conn();
        conn.is_handshake_complete() && conn.can_send_app()
    }

    fn takes_queries(&self) -> bool {
        self.failure.is_none() && !self.client.going_away() && !self.client.conn().is_closed()
    }

    fn clock(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.created).as_millis() as u64
    }

    /// How long the server may stay silent while a query waits.
    fn silence(&self) -> Duration {
        Duration::from_millis(silence_limit_ms(self.client.conn().base_pto_ms()))
    }

    /// When the link has something to do though no datagram arrives: its connection's timers, which
    /// close an idle one at its idle deadline, and the silence limit while a query waits.
    fn wake_by(&self) -> Option<Instant> {
        if self.failure.is_some() {
            return None;
        }
        let timer = self.client.conn().next_timeout_ms();
        let timer = timer.and_then(|due| self.created.checked_add(Duration::from_millis(due)));
        let waiting = self.is_up() && !self.streams.is_empty();
        let silent = waiting.then(|| self.heard.checked_add(self.silence()));
        timer.into_iter().chain(silent.flatten()).min()
    }

    /// Queues `ask`'s query on a new stream. A query that cannot be queued closes the link.
    fn send(
        &mut self,
        ask: &Ask,
        server: QuicServer<'_>,
        now: Instant,
        woken: &mut Vec<usize>,
    ) -> Result<u64, ForwardError> {
        if self.streams.is_empty() {
            self.heard = now;
        }
        let clock = self.clock(now);
        self.client.conn_mut().set_now(clock);
        let stream = match self.client.send(&ask.query.wire, server) {
            Ok(stream) => stream,
            Err(error) => {
                self.client.close(Close::Internal);
                let name = self.protocol.name();
                let error = ForwardError::Io(format!("Could not send the {name} query: {error}"));
                self.flush(woken);
                self.fail(error.clone(), woken);
                return Err(error);
            }
        };
        self.streams.insert(
            stream,
            Stream {
                exchange: ask.slot,
                reply: None,
            },
        );
        self.flush(woken);
        Ok(stream)
    }

    /// Sends what the connection has queued. A socket that cannot send fails the link.
    fn flush(&mut self, woken: &mut Vec<usize>) {
        if let Err(error) = flush_out(&self.sock, &mut self.client) {
            self.fail(error, woken);
        }
    }

    /// Reads what arrived, runs the timers that are due, and sends what is queued. Wakes the
    /// exchanges a reply came for, or every exchange on the link once it fails.
    fn drive(&mut self, now: Instant, woken: &mut Vec<usize>) {
        if self.failure.is_some() {
            return;
        }
        let io = self.exchange_datagrams(now);
        let streams = &mut self.streams;
        self.client.replies(|stream, reply| {
            if let Some(entry) = streams.get_mut(&stream) {
                entry.reply = Some(reply);
                woken.push(entry.exchange);
            }
        });
        match io.err().or_else(|| self.down(now)) {
            Some(error) => self.fail(error, woken),
            None => {
                let alpn = self.protocol.alpn();
                let conn = self.client.conn_mut();
                harvest_sessions(conn, self.addr, &self.name, alpn, self.scope);
            }
        }
    }

    fn exchange_datagrams(&mut self, now: Instant) -> Result<(), ForwardError> {
        let clock = self.clock(now);
        self.client.conn_mut().set_now(clock);
        let mut buf = [0u8; MAX_RECV_UDP_PAYLOAD as usize];
        for _ in 0..READS_PER_PUMP {
            let Some(n) = self.sock.try_recv(&mut buf).map_err(io_err)? else {
                break;
            };
            feed(&mut self.client, &buf[..n])?;
            self.heard = now;
        }
        let conn = self.client.conn_mut();
        if conn.next_timeout_ms().is_some_and(|due| clock >= due) {
            conn.on_timeout(clock);
        }
        flush_out(&self.sock, &mut self.client)
    }

    /// Why the link can carry no more queries, if it cannot: closed, or silent while one waits.
    fn down(&self, now: Instant) -> Option<ForwardError> {
        let conn = self.client.conn();
        let name = self.protocol.name();
        if let Some(detail) = conn.close_detail() {
            if !conn.is_handshake_complete() {
                return Some(handshake_failed(conn));
            }
            return Some(ForwardError::Io(format!(
                "{name} connection closed: {detail}"
            )));
        }
        let waiting = self.is_up() && !self.streams.is_empty();
        (waiting && now.saturating_duration_since(self.heard) >= self.silence())
            .then(|| ForwardError::Io(format!("No response on the {name} connection")))
    }

    /// Takes no more queries, and wakes every exchange on the link to learn why.
    fn fail(&mut self, error: ForwardError, woken: &mut Vec<usize>) {
        if self.failure.is_some() {
            return;
        }
        self.note_connect_failure(&error);
        woken.extend(self.streams.values().map(|stream| stream.exchange));
        self.failure = Some(error);
    }

    /// Logs `error` as a failure to connect, if the handshake has not completed.
    fn note_connect_failure(&mut self, error: &ForwardError) {
        if self.noted_connect_failure || self.client.conn().is_handshake_complete() {
            return;
        }
        self.noted_connect_failure = true;
        note_upstream_connect_failure(self.protocol.label(), self.addr, &self.name, error);
    }
}

/// The links of one reactor.
#[derive(Default)]
pub(super) struct Links {
    links: Vec<Option<Link>>,
    /// Slots of the exchanges to drive because something happened on one of their links.
    woken: Vec<usize>,
}

/// Where a query went: the link, its stream, and whether the link was up already.
struct Sent {
    link: usize,
    stream: u64,
    reused: bool,
}

impl Links {
    /// Queues `ask`'s query on a link to `server` under `scope`: one up or starting, else a new
    /// one.
    fn send(
        &mut self,
        server: QuicServer<'_>,
        scope: TlsCacheScope,
        ask: &Ask,
        now: Instant,
    ) -> Result<Sent, ForwardError> {
        for index in 0..self.links.len() {
            let Some(link) = self.links[index]
                .as_mut()
                .filter(|link| link.scope == scope && link.reaches(server))
            else {
                continue;
            };
            if link.streams.is_empty() {
                // Catches up on what the server sent since the last poll, a close perhaps, before a
                // query rides an idle link.
                link.drive(now, &mut self.woken);
            }
            if link.takes_queries() {
                let reused = link.is_up();
                let stream = link.send(ask, server, now, &mut self.woken)?;
                return Ok(Sent {
                    link: index,
                    stream,
                    reused,
                });
            }
        }
        // An idle link to this server made under another policy will not be used again.
        for slot in &mut self.links {
            if slot
                .as_ref()
                .is_some_and(|link| link.streams.is_empty() && link.reaches(server))
            {
                *slot = None;
            }
        }
        let mut link = Link::open(server, scope, ask.forwarder.trust_store(), now)?;
        let stream = link.send(ask, server, now, &mut self.woken)?;
        let index = match self.links.iter().position(Option::is_none) {
            Some(index) => index,
            None => {
                self.links.push(None);
                self.links.len() - 1
            }
        };
        self.links[index] = Some(link);
        Ok(Sent {
            link: index,
            stream,
            reused: false,
        })
    }

    /// The reply on `stream`, or the failure of its link, once either is there.
    fn take(&mut self, link: usize, stream: u64) -> Option<Result<Reply, ForwardError>> {
        let link = self.links.get_mut(link)?.as_mut()?;
        let entry = link.streams.get_mut(&stream)?;
        let taken = match entry.reply.take() {
            Some(reply) => Ok(reply),
            None => Err(link.failure.clone()?),
        };
        link.streams.remove(&stream);
        Some(taken)
    }

    /// A try on `link` ran out of time. A link that has not connected by then failed to connect, as
    /// the blocking path counts a handshake that outlasts the query.
    fn time_out(&mut self, link: usize) {
        if let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) {
            link.note_connect_failure(&ForwardError::Timeout);
        }
    }

    /// Stops waiting for the reply on `stream`, and asks the server to stop too.
    fn leave(&mut self, link: usize, stream: u64, now: Instant) {
        let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) else {
            return;
        };
        if link.streams.remove(&stream).is_none() || link.failure.is_some() {
            return;
        }
        let clock = link.clock(now);
        link.client.conn_mut().set_now(clock);
        link.client.cancel(stream);
        link.flush(&mut self.woken);
    }

    /// Closes `link` after its server broke the protocol. Its other queries learn of it.
    fn reject(&mut self, link: usize, now: Instant) {
        let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) else {
            return;
        };
        if link.failure.is_some() {
            return;
        }
        let clock = link.clock(now);
        link.client.conn_mut().set_now(clock);
        link.client.close(Close::Protocol);
        link.flush(&mut self.woken);
        let name = link.protocol.name();
        let error = ForwardError::Io(format!("{name} server sent an invalid response"));
        link.fail(error, &mut self.woken);
    }

    /// The sockets of the links that have not failed, each `map` value the link's index tagged with
    /// LINK. An idle link is polled too, so it hears its server close it.
    pub(super) fn collect_pollfds(&self, fds: &mut Vec<libc::pollfd>, map: &mut Vec<usize>) {
        for (index, link) in self.links.iter().enumerate() {
            if let Some(link) = link.as_ref().filter(|link| link.failure.is_none()) {
                fds.push(libc::pollfd {
                    fd: link.sock.socket().as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                map.push(LINK | index);
            }
        }
    }

    /// Moves link `link` on after the poll found its socket ready.
    pub(super) fn drive(&mut self, link: usize, now: Instant) {
        if let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) {
            link.drive(now, &mut self.woken);
        }
    }

    /// Moves on the links whose timers are due or whose server has been silent too long.
    pub(super) fn on_tick(&mut self, now: Instant) {
        for link in self.links.iter_mut().flatten() {
            if link.wake_by().is_some_and(|at| at <= now) {
                link.drive(now, &mut self.woken);
            }
        }
    }

    pub(super) fn next_wake(&self) -> Option<Instant> {
        self.links.iter().flatten().filter_map(Link::wake_by).min()
    }

    pub(super) fn next_woken(&mut self) -> Option<usize> {
        self.woken.pop()
    }

    pub(super) fn has_woken(&self) -> bool {
        !self.woken.is_empty()
    }

    /// Drops the links no query uses that the next one could not use either: failed, closed,
    /// going away, or never up. Dropping one tells its server.
    pub(super) fn sweep(&mut self) {
        for slot in &mut self.links {
            if slot.as_ref().is_some_and(|link| {
                link.streams.is_empty() && !(link.takes_queries() && link.is_up())
            }) {
                *slot = None;
            }
        }
    }
}

/// A try over QUIC: the query rides a stream of a link other exchanges may share.
pub(super) struct QuicTry {
    link: usize,
    /// None once the reply is taken or the try left.
    stream: Option<u64>,
    protocol: Protocol,
    /// The policy the try started under. It is asked again only under that one: a policy since
    /// may check what no link does.
    scope: TlsCacheScope,
    /// The link was up when the query joined it. A connection kept idle may have died unnoticed,
    /// so when it fails the query is asked once more on a new one.
    reused: bool,
    retried: bool,
}

impl QuicTry {
    /// Elsewhere when the policy in force checks certificates for revocation.
    pub(super) fn start(
        upstream: &Upstream,
        ask: &Ask,
        links: &mut Links,
        now: Instant,
    ) -> Result<Self, NotAsked> {
        let server = QuicServer::of(upstream).ok_or(ForwardError::NoUpstream)?;
        let scope = tls_cache_scope(ask.forwarder.trust_store());
        if scope.checks_revocation() {
            return Err(NotAsked::Elsewhere);
        }
        let sent = links.send(server, scope, ask, now)?;
        Ok(QuicTry {
            link: sent.link,
            stream: Some(sent.stream),
            protocol: server.protocol,
            scope,
            reused: sent.reused,
            retried: false,
        })
    }

    /// Moves the try on after its link was driven or its time ran out. Some once it is over.
    pub(super) fn advance(
        &mut self,
        upstream: &Upstream,
        ask: &Ask,
        deadline: Instant,
        links: &mut Links,
        now: Instant,
    ) -> Option<Result<Message, ForwardError>> {
        let Some(taken) = self.stream.and_then(|stream| links.take(self.link, stream)) else {
            if now < deadline {
                return None;
            }
            links.time_out(self.link);
            self.leave(links, now);
            return Some(Err(ForwardError::Timeout));
        };
        self.stream = None;
        let (error, again) = match taken {
            Ok(Reply::Dns(message)) => {
                let answer = read_answer(&message, &ask.request);
                if answer.is_err() {
                    links.reject(self.link, now);
                }
                return Some(answer);
            }
            // RFC 8484 has a 200 response carry a DNS message.
            Ok(Reply::Status(200)) => {
                links.reject(self.link, now);
                return Some(Err(ForwardError::BadResponse));
            }
            // The server's answer to this query alone, which a new connection would not change.
            Ok(Reply::Status(status)) => {
                let error = format!("DoH3 non-200 status: {status}");
                return Some(Err(ForwardError::Io(error)));
            }
            Ok(Reply::Reset) => {
                let error = format!("{} server reset the request stream", self.protocol.name());
                return Some(Err(ForwardError::Io(error)));
            }
            Ok(Reply::Refused) => {
                let error = "DoH3 server refused the request with GOAWAY".to_string();
                (ForwardError::Io(error), true)
            }
            Err(error) => (error, self.reused),
        };
        let retry = again
            && !self.retried
            && now < deadline
            && tls_cache_scope(ask.forwarder.trust_store()) == self.scope;
        let Some(server) = QuicServer::of(upstream).filter(|_| retry) else {
            return Some(Err(error));
        };
        onetdns_core::debug!(event = "forward.conn_retry",
            transport = server.protocol.label(),
            addr = %server.addr,
            reason = ?error,
            "Could not reuse the existing connection; retrying on a new one"
        );
        self.retried = true;
        match links.send(server, self.scope, ask, now) {
            Ok(sent) => {
                self.link = sent.link;
                self.stream = Some(sent.stream);
                self.reused = sent.reused;
                None
            }
            Err(error) => Some(Err(error)),
        }
    }

    /// Stops waiting for the reply, if the try still does.
    pub(super) fn leave(&mut self, links: &mut Links, now: Instant) {
        if let Some(stream) = self.stream.take() {
            links.leave(self.link, stream, now);
        }
    }
}
