//! Connections from one reactor to its DoT, DoQ and DoH3 upstreams. The queries to one server share
//! a link, so the reactor holds one connection per server however many queries are in flight: over
//! QUIC each query rides a stream of its own, and over TLS the queries go out back to back.
//!
//! A query is queued as soon as it is asked: the link holds it until the connection has
//! authenticated the server. No QUIC link checks certificates for revocation, so a QUIC try under a
//! policy that does is left to the blocking path. A DoT link is made on a thread of its own, which
//! runs the check as the blocking path does.

mod quic;
mod tls;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::time::Instant;

use onetdns_proto::Message;

use super::{Ask, NotAsked};
use crate::deadline::bounded_first_try;
use crate::trust::{tls_cache_scope, TlsCacheScope};
use crate::upstream::{Endpoint, Transport, Upstream};
use crate::{note_upstream_connect_failure, validate_response, ForwardError};
use quic::QuicConn;
use tls::TlsConn;

/// Marks a poll entry as a link's rather than an exchange's.
pub(super) const LINK: usize = 1 << (usize::BITS - 1);

/// A DoT, DoQ or DoH3 upstream asked straight at its address.
#[derive(Clone, Copy)]
struct LinkServer<'a> {
    addr: SocketAddr,
    name: &'a str,
    /// Where DoH3 requests go; empty otherwise.
    path: &'a str,
    protocol: Protocol,
}

impl<'a> LinkServer<'a> {
    /// None for an upstream asked any other way.
    fn of(upstream: &'a Upstream) -> Option<Self> {
        let Endpoint::Direct(addr) = upstream.endpoint else {
            return None;
        };
        let (name, path, protocol) = match &upstream.transport {
            Transport::Dot { server_name } => (server_name, "", Protocol::Dot),
            Transport::Doq { server_name } => (server_name, "", Protocol::Doq),
            Transport::Doh3 { server_name, path } => (server_name, path.as_str(), Protocol::Doh3),
            _ => return None,
        };
        Some(LinkServer {
            addr,
            name,
            path,
            protocol,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Dot,
    Doq,
    Doh3,
}

impl Protocol {
    fn alpn(self) -> &'static [u8] {
        match self {
            Protocol::Dot => b"dot",
            Protocol::Doq => b"doq",
            Protocol::Doh3 => b"h3",
        }
    }

    /// The transport as logs name it.
    fn label(self) -> &'static str {
        match self {
            Protocol::Dot => "dot",
            Protocol::Doq => "doq",
            Protocol::Doh3 => "doh3",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Protocol::Dot => "DoT",
            Protocol::Doq => "DoQ",
            Protocol::Doh3 => "DoH3",
        }
    }

    /// The ID an answer must carry: QUIC queries go out with 0, and a DoT answer was matched to its
    /// query by ID already.
    fn answer_id(self) -> Option<u16> {
        (self != Protocol::Dot).then_some(0)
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

/// Who a link talks to, and the policy its connection was made under.
struct Peer {
    addr: SocketAddr,
    name: Box<str>,
    protocol: Protocol,
    scope: TlsCacheScope,
}

enum Conn {
    Quic(QuicConn),
    Tls(TlsConn),
}

/// One connection to an upstream, shared by the queries the reactor asks it.
struct Link {
    peer: Peer,
    conn: Conn,
    /// The queries in flight, and the replies not yet taken, by stream: the QUIC stream, or over
    /// TLS the DNS ID the query went out with.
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

impl Link {
    fn open(
        server: LinkServer<'_>,
        scope: TlsCacheScope,
        ask: &Ask,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let conn = match server.protocol {
            Protocol::Dot => Conn::Tls(TlsConn::open(&ask.forwarder, server, scope)?),
            Protocol::Doq | Protocol::Doh3 => {
                let trust = ask.forwarder.trust_store();
                Conn::Quic(QuicConn::open(server, scope, trust, now)?)
            }
        };
        Ok(Link {
            peer: Peer {
                addr: server.addr,
                name: server.name.into(),
                protocol: server.protocol,
                scope,
            },
            conn,
            streams: HashMap::new(),
            failure: None,
            noted_connect_failure: false,
        })
    }

    fn reaches(&self, server: LinkServer<'_>) -> bool {
        let peer = &self.peer;
        peer.addr == server.addr && peer.protocol == server.protocol && *peer.name == *server.name
    }

    fn is_up(&self) -> bool {
        match &self.conn {
            Conn::Quic(quic) => quic.is_up(),
            Conn::Tls(tls) => tls.is_up(),
        }
    }

    fn takes_queries(&self) -> bool {
        self.failure.is_none()
            && match &self.conn {
                Conn::Quic(quic) => quic.takes_queries(),
                Conn::Tls(tls) => tls.takes_queries(),
            }
    }

    /// Whether the next query could use the link: it takes queries and is up, or is a DoT link
    /// still connecting, whose thread connects whether or not a query waits.
    fn worth_keeping(&self) -> bool {
        self.takes_queries()
            && (self.is_up() || matches!(&self.conn, Conn::Tls(tls) if tls.connecting()))
    }

    fn polled(&self) -> (RawFd, i16) {
        match &self.conn {
            Conn::Quic(quic) => quic.polled(),
            Conn::Tls(tls) => tls.polled(),
        }
    }

    /// When the link has something to do though nothing arrives.
    fn wake_by(&self) -> Option<Instant> {
        match &self.conn {
            Conn::Quic(quic) if self.failure.is_none() => quic.wake_by(!self.streams.is_empty()),
            // Its thread hanging up, or its socket, wakes a DoT link.
            _ => None,
        }
    }

    /// Queues `ask`'s query on the link. A query that cannot be queued fails the link.
    fn send(
        &mut self,
        ask: &Ask,
        server: LinkServer<'_>,
        now: Instant,
        woken: &mut Vec<usize>,
    ) -> Result<u64, ForwardError> {
        let sent = match &mut self.conn {
            Conn::Quic(quic) => quic.send(&ask.query.wire, server, now),
            Conn::Tls(tls) => {
                let streams = &self.streams;
                tls.send(&ask.query.wire, |id| streams.contains_key(&u64::from(id)))
            }
        };
        let stream = match sent {
            Ok(stream) => stream,
            Err(error) => {
                self.close(Close::Internal, now, woken);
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
        let flushed = match &mut self.conn {
            Conn::Quic(quic) => quic.flush(),
            Conn::Tls(tls) => tls.flush(),
        };
        if let Err(error) = flushed {
            self.fail(error, woken);
        }
    }

    /// Tells a QUIC server why this side closes the connection. A DoT link tells its server with
    /// close_notify once it is dropped.
    fn close(&mut self, why: Close, now: Instant, woken: &mut Vec<usize>) {
        if let Conn::Quic(quic) = &mut self.conn {
            quic.close(why, now);
            self.flush(woken);
        }
    }

    /// Reads what arrived, runs what is due, and sends what is queued. Wakes the exchanges a reply
    /// came for, or every exchange on the link once it fails.
    fn drive(&mut self, now: Instant, woken: &mut Vec<usize>) {
        if self.failure.is_some() {
            return;
        }
        let has_streams = !self.streams.is_empty();
        let streams = &mut self.streams;
        let arrived = |stream: u64, reply: Reply| {
            if let Some(entry) = streams.get_mut(&stream) {
                entry.reply = Some(reply);
                woken.push(entry.exchange);
            }
        };
        let driven = match &mut self.conn {
            Conn::Quic(quic) => quic.drive(now, &self.peer, has_streams, arrived),
            Conn::Tls(tls) => tls.drive(now, arrived),
        };
        if let Err(error) = driven {
            self.fail(error, woken);
        }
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

    /// Logs `error` as a failure to connect, if the QUIC handshake has not completed. A DoT link's
    /// thread logs its own, as the blocking path does.
    fn note_connect_failure(&mut self, error: &ForwardError) {
        let Conn::Quic(quic) = &self.conn else {
            return;
        };
        if self.noted_connect_failure || quic.handshake_complete() {
            return;
        }
        self.noted_connect_failure = true;
        let peer = &self.peer;
        note_upstream_connect_failure(peer.protocol.label(), peer.addr, &peer.name, error);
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
        server: LinkServer<'_>,
        scope: TlsCacheScope,
        ask: &Ask,
        now: Instant,
    ) -> Result<Sent, ForwardError> {
        for index in 0..self.links.len() {
            let Some(link) = self.links[index]
                .as_mut()
                .filter(|link| link.peer.scope == scope && link.reaches(server))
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
        let mut link = Link::open(server, scope, ask, now)?;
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

    /// Fails `link` if its server has sent nothing since `since`. A kept TLS connection that went
    /// quiet may be dead, so its queries are asked again on a new one, as on the blocking path.
    fn fail_if_silent(&mut self, link: usize, since: Instant) {
        let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) else {
            return;
        };
        if matches!(&link.conn, Conn::Tls(tls) if !tls.heard_since(since)) {
            let name = link.peer.protocol.name();
            let error = ForwardError::Io(format!("No response on the {name} connection"));
            link.fail(error, &mut self.woken);
        }
    }

    /// Stops waiting for the reply on `stream`, and asks a QUIC server to stop too. A query sent
    /// over TLS cannot be called back; its answer is dropped when it comes.
    fn leave(&mut self, link: usize, stream: u64, now: Instant) {
        let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) else {
            return;
        };
        if link.streams.remove(&stream).is_none() || link.failure.is_some() {
            return;
        }
        if let Conn::Quic(quic) = &mut link.conn {
            quic.cancel(stream, now);
            link.flush(&mut self.woken);
        }
    }

    /// Closes `link` after its server broke the protocol. Its other queries learn of it.
    fn reject(&mut self, link: usize, now: Instant) {
        let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) else {
            return;
        };
        if link.failure.is_some() {
            return;
        }
        link.close(Close::Protocol, now, &mut self.woken);
        let name = link.peer.protocol.name();
        let error = ForwardError::Io(format!("{name} server sent an invalid response"));
        link.fail(error, &mut self.woken);
    }

    /// The descriptors of the links that have not failed, each `map` value the link's index tagged
    /// with LINK. An idle link is polled too, so it hears its server close it.
    pub(super) fn collect_pollfds(&self, fds: &mut Vec<libc::pollfd>, map: &mut Vec<usize>) {
        for (index, link) in self.links.iter().enumerate() {
            if let Some(link) = link.as_ref().filter(|link| link.failure.is_none()) {
                let (fd, events) = link.polled();
                fds.push(libc::pollfd {
                    fd,
                    events,
                    revents: 0,
                });
                map.push(LINK | index);
            }
        }
    }

    /// Moves link `link` on after the poll found its descriptor ready.
    pub(super) fn drive(&mut self, link: usize, now: Instant) {
        if let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) {
            link.drive(now, &mut self.woken);
        }
    }

    /// Moves on the links whose timers, or check on a quiet server, are due.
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

    /// Drops the links no query uses that the next one could not use either: failed, closed, going
    /// away, idle too long, or never up and not connecting. Dropping one tells its server.
    pub(super) fn sweep(&mut self) {
        for slot in &mut self.links {
            if slot
                .as_ref()
                .is_some_and(|link| link.streams.is_empty() && !link.worth_keeping())
            {
                *slot = None;
            }
        }
    }
}

/// A try on a link other exchanges may share.
pub(super) struct LinkTry {
    link: usize,
    /// None once the reply is taken or the try left.
    stream: Option<u64>,
    protocol: Protocol,
    /// The policy the try started under. It is asked again only under that one: a policy since
    /// may check what no QUIC link does.
    scope: TlsCacheScope,
    /// The link was up when the query joined it. A connection kept idle may have died unnoticed,
    /// so when it fails the query is asked once more on a new one.
    reused: bool,
    retried: bool,
    /// When the query went out.
    sent: Instant,
    /// When a try on a DoT link that was up already checks that the server has sent anything since
    /// the query went out. TLS cannot ask a server whether it is there, so silence that long is
    /// taken for a dead connection, as on the blocking path; QUIC checks on its server itself.
    check_by: Option<Instant>,
}

impl LinkTry {
    /// Elsewhere when the try would go over QUIC and the policy in force checks certificates for
    /// revocation.
    pub(super) fn start(
        upstream: &Upstream,
        ask: &Ask,
        deadline: Instant,
        links: &mut Links,
        now: Instant,
    ) -> Result<Self, NotAsked> {
        let server = LinkServer::of(upstream).ok_or(ForwardError::NoUpstream)?;
        let scope = tls_cache_scope(ask.forwarder.trust_store());
        if server.protocol != Protocol::Dot && scope.checks_revocation() {
            return Err(NotAsked::Elsewhere);
        }
        let sent = links.send(server, scope, ask, now)?;
        Ok(LinkTry {
            link: sent.link,
            stream: Some(sent.stream),
            protocol: server.protocol,
            scope,
            reused: sent.reused,
            retried: false,
            sent: now,
            check_by: check_by(server.protocol, sent.reused, deadline),
        })
    }

    /// When `advance` has something to do though the link stays quiet.
    pub(super) fn wake_by(&self, deadline: Instant) -> Instant {
        self.check_by.map_or(deadline, |at| at.min(deadline))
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
        if self.check_by.is_some_and(|at| at <= now) {
            self.check_by = None;
            links.fail_if_silent(self.link, self.sent);
        }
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
                let answer = read_answer(&message, &ask.request, self.protocol);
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
        let Some(server) = LinkServer::of(upstream).filter(|_| retry) else {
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
                self.sent = now;
                self.check_by = check_by(server.protocol, sent.reused, deadline);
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

/// When a try that joined a link checks that the link still hears from its server: only over TLS,
/// and only on a link that was up already, which may have died while kept.
fn check_by(protocol: Protocol, reused: bool, deadline: Instant) -> Option<Instant> {
    (protocol == Protocol::Dot && reused).then(|| bounded_first_try(deadline))
}

/// The answer in `body`: a DNS message that answers `request`, with the ID `protocol` sends.
fn read_answer(
    body: &[u8],
    request: &Message,
    protocol: Protocol,
) -> Result<Message, ForwardError> {
    let answer = Message::parse(body).map_err(|_| ForwardError::BadResponse)?;
    validate_response(request, &answer, protocol.answer_id())?;
    Ok(answer)
}
