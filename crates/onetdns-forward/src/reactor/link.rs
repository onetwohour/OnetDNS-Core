//! Connections from one reactor to its DoT, DoH, DoQ and DoH3 upstreams. The queries to one server
//! share a link, so the reactor holds one connection per server however many queries are in flight:
//! DoH, DoQ and DoH3 give each query a stream of its own, and DoT sends them back to back. A DoH
//! server that takes no more streams at once gets another link.
//!
//! A query is queued as soon as it is asked: the link holds it until the connection has verified
//! the server. Checking its certificate for revocation may wait on the network, so that alone runs
//! on a thread of its own.

mod tls;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

use onetdns_core::instant_after;
use onetdns_core::poll::{AsSocket, Interest, Pipe, Poller, Watch, WAITER};
use onetdns_proto::Message;

use super::Ask;
use crate::quic::{self, QuicConn};
use crate::reply::Reply;
use crate::trust::{tls_cache_scope, TlsCacheScope};
use crate::upstream::{Endpoint, Transport, Upstream};
use crate::{note_upstream_connect_failure, ForwardError, Lost};
use tls::TlsConn;

/// Marks the tag of a link's socket. The rest of the tag is its index; an exchange's is its slot.
pub(super) const LINK: u32 = WAITER >> 1;

/// A DoT, DoH, DoQ or DoH3 upstream asked straight at its address.
#[derive(Clone, Copy)]
struct LinkServer<'a> {
    addr: SocketAddr,
    name: &'a str,
    /// Where DoH and DoH3 requests go; empty otherwise.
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
            Transport::Doh { server_name, path } => (server_name, path.as_str(), Protocol::Doh),
            Transport::Doq { server_name } => {
                (server_name, "", Protocol::Quic(quic::Protocol::Doq))
            }
            Transport::Doh3 { server_name, path } => {
                let protocol = Protocol::Quic(quic::Protocol::Doh3);
                (server_name, path.as_str(), protocol)
            }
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
    Doh,
    Quic(quic::Protocol),
}

impl Protocol {
    /// The transport as logs name it.
    fn label(self) -> &'static str {
        match self {
            Protocol::Dot => "dot",
            Protocol::Doh => "doh",
            Protocol::Quic(quic) => quic.label(),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Protocol::Dot => "DoT",
            Protocol::Doh => "DoH",
            Protocol::Quic(quic) => quic.name(),
        }
    }

    /// The ID an answer must carry: the other protocols send queries with 0, and a DoT answer was
    /// matched to its query by ID already.
    fn answer_id(self) -> Option<u16> {
        (self != Protocol::Dot).then_some(0)
    }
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

impl Conn {
    fn handshaking(&self) -> bool {
        match self {
            Conn::Quic(quic) => quic.handshaking(),
            Conn::Tls(tls) => tls.handshaking(),
        }
    }

    /// The end of the running revocation check. The connection's socket stays unread until then.
    fn checking(&self) -> Option<&Pipe> {
        match self {
            Conn::Quic(quic) => quic.checking(),
            Conn::Tls(tls) => tls.checking(),
        }
    }

    fn is_up(&self) -> bool {
        match self {
            Conn::Quic(quic) => quic.is_up(),
            Conn::Tls(tls) => tls.is_up(),
        }
    }

    fn takes_queries(&self) -> bool {
        match self {
            Conn::Quic(quic) => quic.takes_queries(),
            Conn::Tls(tls) => tls.takes_queries(),
        }
    }

    fn socket(&self) -> &dyn AsSocket {
        match self {
            Conn::Quic(quic) => quic.socket(),
            Conn::Tls(tls) => tls.socket(),
        }
    }

    fn polled(&self) -> (&dyn AsSocket, Interest) {
        match self {
            Conn::Quic(quic) => (quic.socket(), Interest::Read),
            Conn::Tls(tls) => tls.polled(),
        }
    }
}

/// One connection to an upstream, shared by the queries the reactor asks it.
struct Link {
    peer: Peer,
    /// Once it failed, why; every exchange on it was woken then to learn so.
    conn: Result<Conn, ForwardError>,
    /// When a connection still shaking hands is given up. It has as long as a query has across all
    /// its upstreams, whether or not one still waits, so the next can use it.
    connect_by: Instant,
    watch: Watch,
    /// Of the running revocation check.
    check: Watch,
    /// The queries in flight, and the replies not yet taken, by stream: the QUIC stream, or over
    /// TLS the DNS ID the query went out with.
    streams: HashMap<u64, Stream>,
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
        let trust = ask.forwarder.trust_store();
        let conn = match server.protocol {
            Protocol::Dot | Protocol::Doh => Conn::Tls(TlsConn::open(server, scope, trust, now)?),
            Protocol::Quic(protocol) => {
                let key = quic::Key {
                    addr: server.addr,
                    name: server.name.to_string(),
                    protocol,
                    scope,
                };
                Conn::Quic(QuicConn::open(key, trust, now)?)
            }
        };
        Ok(Link {
            peer: Peer {
                addr: server.addr,
                name: server.name.into(),
                protocol: server.protocol,
                scope,
            },
            conn: Ok(conn),
            connect_by: instant_after(now, ask.forwarder.timeout()),
            watch: Watch::default(),
            check: Watch::default(),
            streams: HashMap::new(),
            noted_connect_failure: false,
        })
    }

    fn reaches(&self, server: LinkServer<'_>) -> bool {
        let peer = &self.peer;
        peer.addr == server.addr && peer.protocol == server.protocol && *peer.name == *server.name
    }

    fn is_up(&self) -> bool {
        self.conn.as_ref().is_ok_and(Conn::is_up)
    }

    /// Whether a query of `len` bytes fits on the link now. Only HTTP/2 limits what a connection
    /// carries at once.
    fn takes(&self, len: usize) -> bool {
        match &self.conn {
            Ok(Conn::Tls(tls)) => tls.takes_queries() && tls.has_room(len),
            Ok(Conn::Quic(quic)) => quic.takes_queries(),
            Err(_) => false,
        }
    }

    /// Readies the check of a link up from before, and returns when the query sent next checks that
    /// the link heard from its server. QUIC checks on its server itself.
    fn probe(&mut self, deadline: Instant) -> Option<Instant> {
        match &mut self.conn {
            Ok(Conn::Tls(tls)) => Some(tls.probe(deadline)),
            _ => None,
        }
    }

    /// Whether the next query could use the link.
    fn worth_keeping(&self) -> bool {
        self.conn.as_ref().is_ok_and(Conn::takes_queries)
    }

    /// When the link has something to do though nothing arrives.
    fn wake_by(&self) -> Option<Instant> {
        let conn = self.conn.as_ref().ok()?;
        let timers = match conn {
            Conn::Quic(quic) => quic.wake_by(),
            Conn::Tls(_) => None,
        };
        let connect = conn.handshaking().then_some(self.connect_by);
        timers.into_iter().chain(connect).min()
    }

    fn follow(&mut self, poller: &Poller, tag: u32, woken: &mut Vec<usize>) {
        let Ok(conn) = &self.conn else {
            return;
        };
        let followed = if let Some(check) = conn.checking() {
            let unread = self.watch.end(poller, conn.socket());
            unread.and_then(|()| self.check.follow(poller, check, Interest::Read, tag))
        } else {
            self.check = Watch::default();
            let (socket, interest) = conn.polled();
            self.watch.follow(poller, socket, interest, tag)
        };
        if let Err(error) = followed {
            self.fail(ForwardError::from(error), woken);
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
        let sent = match self.conn.as_mut().map_err(|error| error.clone())? {
            Conn::Quic(quic) => quic.send(&ask.query.wire, server.name, server.path),
            Conn::Tls(tls) => {
                let streams = &self.streams;
                tls.send(&ask.query.wire, server, |id| {
                    streams.contains_key(&u64::from(id))
                })
            }
        };
        let stream = sent.inspect_err(|error| self.fail(error.clone(), woken))?;
        self.streams.insert(
            stream,
            Stream {
                exchange: ask.slot,
                reply: None,
            },
        );
        self.flush(now, woken);
        Ok(stream)
    }

    /// Sends what the connection has queued. A socket that cannot send fails the link.
    fn flush(&mut self, now: Instant, woken: &mut Vec<usize>) {
        let flushed = match &mut self.conn {
            Ok(Conn::Quic(quic)) => quic.flush(now),
            Ok(Conn::Tls(tls)) => tls.flush(),
            Err(_) => return,
        };
        if let Err(error) = flushed {
            self.fail(error, woken);
        }
    }

    /// Reads what arrived, runs what is due, and sends what is queued. Wakes the exchanges a reply
    /// came for, or every exchange on the link once it fails.
    fn drive(&mut self, now: Instant, woken: &mut Vec<usize>) {
        let Ok(conn) = &mut self.conn else {
            return;
        };
        let streams = &mut self.streams;
        let arrived = |stream: u64, reply: Reply| {
            if let Some(entry) = streams.get_mut(&stream) {
                entry.reply = Some(reply);
                woken.push(entry.exchange);
            }
        };
        let driven = match conn {
            Conn::Quic(quic) => quic.drive(now, arrived),
            Conn::Tls(tls) => tls.drive(now, arrived),
        };
        let late = conn.handshaking() && self.connect_by <= now;
        let failed = driven.err().or(late.then_some(ForwardError::Timeout));
        if let Some(error) = failed {
            self.fail(error, woken);
        }
    }

    /// Closes the connection, and wakes every exchange on the link to learn why.
    fn fail(&mut self, error: ForwardError, woken: &mut Vec<usize>) {
        if self.conn.is_err() {
            return;
        }
        self.note_connect_failure(&error);
        woken.extend(self.streams.values().map(|stream| stream.exchange));
        self.conn = Err(error);
    }

    /// Logs `error` as a failure to connect, if the server is not verified yet.
    fn note_connect_failure(&mut self, error: &ForwardError) {
        if self.noted_connect_failure || self.is_up() {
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

/// Where a query went: the link, its stream, whether the link was up already, and when the try
/// checks that the link still hears from its server, if it found the link idle.
struct Sent {
    link: usize,
    stream: u64,
    reused: bool,
    check_by: Option<Instant>,
}

impl Links {
    /// Queues `ask`'s query, due by `deadline`, on a link to `server` other than `avoid`: one made
    /// under the policy in force, up or starting, with room for it, else a new one.
    fn send(
        &mut self,
        server: LinkServer<'_>,
        ask: &Ask,
        now: Instant,
        deadline: Instant,
        avoid: Option<usize>,
    ) -> Result<Sent, ForwardError> {
        let scope = tls_cache_scope(ask.forwarder.trust_store());
        for index in (0..self.links.len()).filter(|&index| avoid != Some(index)) {
            let Some(link) = self.links[index].as_mut().filter(|link| {
                link.peer.scope == scope && link.reaches(server) && link.takes(ask.query.wire.len())
            }) else {
                continue;
            };
            let reused = link.is_up();
            // A link that sat idle may have died unnoticed. One carrying queries is not checked: a
            // server that works on one request at a time says nothing until it answers them.
            let check_by = if reused && link.streams.is_empty() {
                link.probe(deadline)
            } else {
                None
            };
            let stream = link.send(ask, server, now, &mut self.woken)?;
            return Ok(Sent {
                link: index,
                stream,
                reused,
                check_by,
            });
        }
        // An idle link to this server that did not take the query will not take the next one
        // either: it was made under another policy, or takes no more queries. The one avoided
        // still takes others.
        for (index, slot) in self.links.iter_mut().enumerate() {
            if avoid != Some(index)
                && slot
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
            check_by: None,
        })
    }

    /// The reply on `stream`, or the failure of its link, once either is there.
    fn take(&mut self, link: usize, stream: u64) -> Option<Result<Reply, ForwardError>> {
        let link = self.links.get_mut(link)?.as_mut()?;
        let entry = link.streams.get_mut(&stream)?;
        let taken = match entry.reply.take() {
            Some(reply) => Ok(reply),
            None => Err(link.conn.as_ref().err()?.clone()),
        };
        link.streams.remove(&stream);
        Some(taken)
    }

    /// A try on `link`, sent at `sent`, ran out of time. A link that has not connected by then
    /// failed to connect, as the blocking path counts a handshake that outlasts the query. A link
    /// silent all that time is dead or stuck on a query ahead, so the queries left on it go to a
    /// new one.
    fn time_out(&mut self, link: usize, sent: Instant) {
        if let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) {
            link.note_connect_failure(&ForwardError::Timeout);
        }
        self.fail_if_silent(link, sent);
    }

    /// Fails `link` if its server has sent nothing since `since`. A kept TLS connection that went
    /// quiet may be dead, so its queries are asked again on a new one, as on the blocking path.
    fn fail_if_silent(&mut self, link: usize, since: Instant) {
        let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) else {
            return;
        };
        if matches!(&link.conn, Ok(Conn::Tls(tls)) if !tls.heard_since(since)) {
            let name = link.peer.protocol.name();
            let error = ForwardError::Io(format!("No response on the {name} connection"));
            link.fail(error, &mut self.woken);
        }
    }

    /// Stops waiting for the reply on `stream`, and asks the server to stop too where a stream can
    /// be reset. A DoT query cannot be called back; its answer is dropped when it comes.
    fn leave(&mut self, link: usize, stream: u64, now: Instant) {
        let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) else {
            return;
        };
        if link.streams.remove(&stream).is_none() {
            return;
        }
        match &mut link.conn {
            Ok(Conn::Quic(quic)) => quic.cancel(stream),
            Ok(Conn::Tls(tls)) => tls.cancel(stream),
            Err(_) => return,
        }
        link.flush(now, &mut self.woken);
    }

    /// Closes `link` after its server broke the protocol, which a QUIC server is told. Its other
    /// queries learn of it.
    fn reject(&mut self, link: usize) {
        let Some(link) = self.links.get_mut(link).and_then(Option::as_mut) else {
            return;
        };
        if let Ok(Conn::Quic(quic)) = &mut link.conn {
            quic.reject();
        }
        let name = link.peer.protocol.name();
        let error = ForwardError::Io(format!("{name} server sent an invalid response"));
        link.fail(error, &mut self.woken);
    }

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
    /// away, or idle too long. Dropping one tells its server. The rest stay watched, idle ones too,
    /// so those hear their server close them.
    pub(super) fn settle(&mut self, poller: &Poller) {
        for (index, slot) in self.links.iter_mut().enumerate() {
            match slot {
                Some(link) if link.streams.is_empty() && !link.worth_keeping() => *slot = None,
                Some(link) => link.follow(poller, LINK | index as u32, &mut self.woken),
                None => {}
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
    /// The link was up when the query joined it. A connection kept idle may have died unnoticed,
    /// so when it fails the query is asked once more on a new one.
    reused: bool,
    retried: bool,
    /// When the query went out.
    sent: Instant,
    /// When a try that found a TLS link up and idle checks that the server has sent anything since
    /// the query went out. A connection kept idle may have died unnoticed, so silence that long is
    /// taken for a dead one.
    check_by: Option<Instant>,
}

impl LinkTry {
    pub(super) fn start(
        upstream: &Upstream,
        ask: &Ask,
        deadline: Instant,
        links: &mut Links,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let server = LinkServer::of(upstream).ok_or(ForwardError::NoUpstream)?;
        let sent = links.send(server, ask, now, deadline, None)?;
        Ok(LinkTry {
            link: sent.link,
            stream: Some(sent.stream),
            protocol: server.protocol,
            reused: sent.reused,
            retried: false,
            sent: now,
            check_by: sent.check_by,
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
            links.time_out(self.link, self.sent);
            self.leave(links, now);
            return Some(Err(ForwardError::Timeout));
        };
        self.stream = None;
        let answer = taken.map_err(Lost::from).and_then(|reply| {
            let protocol = self.protocol;
            reply.read(&ask.request, protocol.answer_id(), protocol.name())
        });
        let lost = match answer {
            Ok(answer) => {
                if matches!(answer, Err(ForwardError::BadResponse)) {
                    links.reject(self.link);
                }
                return Some(answer);
            }
            Err(lost) => lost,
        };
        let retry = lost.asks_again(self.reused) && !self.retried && now < deadline;
        let Some(server) = LinkServer::of(upstream).filter(|_| retry) else {
            return Some(Err(lost.error));
        };
        onetdns_core::debug!(event = "forward.conn_retry",
            transport = server.protocol.label(),
            addr = %server.addr,
            reason = ?lost.error,
            "Could not reuse the existing connection; retrying on a new one"
        );
        self.retried = true;
        match links.send(server, ask, now, deadline, Some(self.link)) {
            Ok(sent) => {
                self.link = sent.link;
                self.stream = Some(sent.stream);
                self.reused = sent.reused;
                self.sent = now;
                self.check_by = sent.check_by;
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

#[cfg(test)]
#[path = "../../tests/unit/reactor/link.rs"]
mod tests;
