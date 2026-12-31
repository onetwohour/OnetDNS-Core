mod stream;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::instant_after;
use onetdns_core::poll::{AsSocket, Interest, Pipe, Poller, Watch, WAITER};
use onetdns_core::timers::Timers;
use onetdns_core::upstream::left;
use onetdns_http2::ObliviousMedia;

use super::Ask;
use crate::connect::outgoing_bind;
use crate::quic::{self, QuicConn};
use crate::reply::Reply;
use crate::stats::{UpstreamStat, Waited};
use crate::trust::{tls_cache_scope, TlsCacheScope};
use crate::upstream::{Endpoint, Transport, Upstream};
use crate::{note_upstream_connect_failure, ForwardError, Lost};
use stream::StreamConn;

/// The rest of the tag is the link's index; an exchange's is its slot.
pub(super) const LINK: u32 = WAITER >> 1;

#[derive(Clone, Copy)]
struct LinkServer<'a> {
    endpoint: &'a Endpoint,
    name: &'a str,
    path: &'a str,
    protocol: Protocol,
}

impl<'a> From<&'a Upstream> for LinkServer<'a> {
    fn from(upstream: &'a Upstream) -> Self {
        let (name, path, protocol) = match &upstream.transport {
            Transport::Udp | Transport::Tcp => ("", "", Protocol::Tcp),
            Transport::Dot { server_name } => (server_name.as_str(), "", Protocol::Dot),
            Transport::Doh { server_name, path } => {
                (server_name.as_str(), path.as_str(), Protocol::Doh)
            }
            Transport::Doq { server_name } => (
                server_name.as_str(),
                "",
                Protocol::Quic(quic::Protocol::Doq),
            ),
            Transport::Doh3 { server_name, path } => (
                server_name.as_str(),
                path.as_str(),
                Protocol::Quic(quic::Protocol::Doh3),
            ),
            Transport::Dnscrypt { provider_name, .. } => {
                (provider_name.as_str(), "", Protocol::Dnscrypt)
            }
            Transport::Odoh {
                server_name, path, ..
            } => (server_name.as_str(), path.as_str(), Protocol::Odoh),
            Transport::Ohttp {
                server_name, path, ..
            } => (server_name.as_str(), path.as_str(), Protocol::Ohttp),
        };
        LinkServer {
            endpoint: &upstream.endpoint,
            name,
            path,
            protocol,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Tcp,
    Dot,
    Doh,
    Quic(quic::Protocol),
    Dnscrypt,
    Odoh,
    Ohttp,
}

impl Protocol {
    fn label(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Dot => "dot",
            Protocol::Doh => "doh",
            Protocol::Quic(quic) => quic.label(),
            Protocol::Dnscrypt => "dnscrypt",
            Protocol::Odoh => "odoh",
            Protocol::Ohttp => "ohttp",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Dot => "DoT",
            Protocol::Doh => "DoH",
            Protocol::Quic(quic) => quic.name(),
            Protocol::Dnscrypt => "DNSCrypt",
            Protocol::Odoh => "ODoH",
            Protocol::Ohttp => "OHTTP",
        }
    }

    /// DoH and QUIC tell queries apart by stream and send them with ID 0.
    fn answer_id(self) -> Option<u16> {
        matches!(self, Protocol::Doh | Protocol::Quic(_)).then_some(0)
    }

    fn media(self) -> Option<ObliviousMedia> {
        match self {
            Protocol::Odoh => Some(ObliviousMedia::Odoh),
            Protocol::Ohttp => Some(ObliviousMedia::Ohttp),
            _ => None,
        }
    }
}

struct Peer {
    source: SocketAddr,
    endpoint: Endpoint,
    name: Box<str>,
    protocol: Protocol,
    scope: TlsCacheScope,
}

impl Peer {
    fn is_at(&self, endpoint: &Endpoint, protocol: Protocol, name: &str) -> bool {
        self.endpoint == *endpoint && self.protocol == protocol && *self.name == *name
    }
}

enum Conn {
    Quic(QuicConn),
    Stream(StreamConn),
}

impl Conn {
    fn handshaking(&self) -> bool {
        match self {
            Conn::Quic(quic) => quic.handshaking(),
            Conn::Stream(stream) => stream.handshaking(),
        }
    }

    /// The connection's socket stays unread until then.
    fn checking(&self) -> Option<&Pipe> {
        match self {
            Conn::Quic(quic) => quic.checking(),
            Conn::Stream(stream) => stream.checking(),
        }
    }

    fn is_up(&self) -> bool {
        match self {
            Conn::Quic(quic) => quic.is_up(),
            Conn::Stream(stream) => stream.is_up(),
        }
    }

    fn takes_queries(&self) -> bool {
        match self {
            Conn::Quic(quic) => quic.takes_queries(),
            Conn::Stream(stream) => stream.takes_queries(),
        }
    }

    fn has_room(&self, len: usize, in_flight: usize) -> bool {
        match self {
            Conn::Quic(_) => true,
            Conn::Stream(stream) => stream.has_room(len, in_flight),
        }
    }

    fn socket(&self) -> &dyn AsSocket {
        match self {
            Conn::Quic(quic) => quic.socket(),
            Conn::Stream(stream) => stream.socket(),
        }
    }

    fn polled(&self) -> (&dyn AsSocket, Interest) {
        match self {
            Conn::Quic(quic) => (quic.socket(), Interest::Read),
            Conn::Stream(stream) => stream.polled(),
        }
    }
}

struct Link {
    peer: Peer,
    stat: Arc<UpstreamStat>,
    conn: Result<Conn, ForwardError>,
    /// As long as a query has across its upstreams, so the next can use the connection.
    connect_by: Instant,
    /// Silence until then on a link that was idle is taken for a dead one.
    check_by: Option<Instant>,
    heard: Instant,
    answered: bool,
    streams: HashMap<u64, Stream>,
    pace: Pace,
    watch: Watch,
    check: Watch,
    noted_connect_failure: bool,
    touched: bool,
}

#[derive(Default)]
struct Pace {
    timed: Option<Instant>,
    last_sent: Option<Instant>,
}

impl Pace {
    fn sent(&mut self, now: Instant) {
        self.timed.get_or_insert(now);
        self.last_sent = Some(now);
    }

    fn answered(&mut self, sent: Instant) {
        if self.timed.is_some_and(|timed| timed <= sent) {
            self.timed = self.last_sent.filter(|&last| sent < last);
        }
    }

    fn is_behind(&self, now: Instant, patience: Duration) -> bool {
        self.timed
            .is_some_and(|sent| now.saturating_duration_since(sent) > patience)
    }
}

struct Stream {
    exchange: usize,
    sent: Instant,
    reply: Option<Reply>,
}

struct Sent {
    stream: u64,
    reused: bool,
    waited: Waited,
}

impl Link {
    fn open(
        server: LinkServer<'_>,
        stat: &Arc<UpstreamStat>,
        scope: TlsCacheScope,
        ask: &Ask,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let trust = ask.forwarder.trust_store();
        let source = outgoing_bind(server.endpoint.addr());
        let conn = match (server.endpoint, server.protocol) {
            (&Endpoint::Direct(addr), Protocol::Quic(protocol)) => {
                let key = quic::Key {
                    addr,
                    name: server.name.to_string(),
                    protocol,
                    scope,
                };
                Conn::Quic(QuicConn::open(key, trust, now)?)
            }
            (Endpoint::Direct(_), _) | (_, Protocol::Dot | Protocol::Doh) => {
                Conn::Stream(StreamConn::open(server, scope, trust)?)
            }
            // Sending these directly would go around the proxy the operator chose.
            (Endpoint::Socks5 { .. }, _) => {
                return Err(ForwardError::Io(
                    "Only DoT and DoH upstreams can go through a SOCKS5 proxy".into(),
                ))
            }
        };
        Ok(Link {
            peer: Peer {
                source,
                endpoint: server.endpoint.clone(),
                name: server.name.into(),
                protocol: server.protocol,
                scope,
            },
            stat: stat.clone(),
            conn: Ok(conn),
            connect_by: instant_after(now, ask.forwarder.timeout()),
            check_by: None,
            heard: now,
            answered: false,
            streams: HashMap::new(),
            pace: Pace::default(),
            watch: Watch::default(),
            check: Watch::default(),
            noted_connect_failure: false,
            touched: false,
        })
    }

    fn is_up(&self) -> bool {
        self.conn.as_ref().is_ok_and(Conn::is_up)
    }

    /// Some TCP servers answer one query a connection, so those that answer more have to show it.
    fn takes_more(&self) -> bool {
        self.conn.as_ref().is_ok_and(Conn::takes_queries)
            && (self.peer.protocol != Protocol::Tcp
                || self.stat.keeps_answering()
                || self.streams.is_empty() && !self.stat.answers_once())
    }

    /// A server may answer the queries of one connection in turn, each waiting for the last.
    fn is_behind(&self, now: Instant, patience: Duration) -> bool {
        self.answered && self.pace.is_behind(now, patience)
    }

    fn wake_by(&self) -> Option<Instant> {
        let conn = self.conn.as_ref().ok()?;
        let timer = match conn {
            Conn::Quic(quic) => quic.wake_by(),
            Conn::Stream(_) => None,
        };
        let connect = conn.handshaking().then_some(self.connect_by);
        [timer, connect, self.check_by].into_iter().flatten().min()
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

    fn send(
        &mut self,
        exchange: usize,
        server: LinkServer<'_>,
        packet: &[u8],
        now: Instant,
    ) -> Result<Sent, ForwardError> {
        let reused = self.is_up();
        let alone = reused && self.streams.is_empty();
        let stream = match self.conn.as_mut().map_err(|error| error.clone())? {
            Conn::Quic(quic) => quic.send(packet, server.name, server.path),
            Conn::Stream(stream) => {
                if alone {
                    self.check_by = Some(instant_after(now, stream.probe()));
                }
                let streams = &self.streams;
                stream.send(packet, server, |id| streams.contains_key(&u64::from(id)))
            }
        }?;
        self.streams.insert(
            stream,
            Stream {
                exchange,
                sent: now,
                reply: None,
            },
        );
        self.pace.sent(now);
        Ok(Sent {
            stream,
            reused,
            waited: if alone { Waited::Alone } else { Waited::Behind },
        })
    }

    fn end(&mut self, stream: u64) {
        self.streams.remove(&stream);
        if self.streams.is_empty() {
            self.pace = Pace::default();
        }
    }

    fn flush(&mut self, now: Instant, woken: &mut Vec<usize>) {
        let flushed = match &mut self.conn {
            Ok(Conn::Quic(quic)) => quic.flush(now),
            Ok(Conn::Stream(stream)) => stream.flush(),
            Err(_) => return,
        };
        if let Err(error) = flushed {
            self.fail(error, woken);
        }
    }

    fn drive(&mut self, now: Instant, woken: &mut Vec<usize>) {
        let Ok(conn) = &mut self.conn else {
            return;
        };
        let arrived = |stream: u64, reply: Reply| {
            if matches!(reply, Reply::Dns { .. }) {
                if self.answered {
                    self.stat.note_second_answer();
                }
                self.answered = true;
            }
            let Some(entry) = self.streams.get_mut(&stream) else {
                return;
            };
            self.pace.answered(entry.sent);
            entry.reply = Some(reply);
            woken.push(entry.exchange);
        };
        let driven = match conn {
            Conn::Quic(quic) => quic.drive(now, arrived).map(|()| true),
            Conn::Stream(stream) => stream.drive(arrived),
        };
        let late = conn.handshaking() && self.connect_by <= now;
        match driven {
            Err(error) => self.fail(error, woken),
            Ok(_) if late => self.fail(ForwardError::Timeout, woken),
            Ok(true) => {
                self.heard = now;
                self.check_by = None;
            }
            Ok(false) if self.check_by.is_some_and(|at| at <= now) => {
                if self.answered {
                    self.stat.note_no_second_answer();
                }
                self.fail_as_silent(woken);
            }
            Ok(false) => {}
        }
    }

    fn time_out(&mut self, stream: u64, woken: &mut Vec<usize>) {
        self.note_connect_failure(&ForwardError::Timeout);
        let sent = self.streams.get(&stream).map(|stream| stream.sent);
        let judged = matches!(&self.conn, Ok(Conn::Stream(stream)) if stream.is_up());
        if judged && sent.is_some_and(|sent| self.heard <= sent) {
            self.fail_as_silent(woken);
        }
    }

    fn fail_as_silent(&mut self, woken: &mut Vec<usize>) {
        let name = self.peer.protocol.name();
        let error = format!("No response on the {name} connection");
        self.fail(ForwardError::Io(error), woken);
    }

    fn fail(&mut self, error: ForwardError, woken: &mut Vec<usize>) {
        if self.conn.is_err() {
            return;
        }
        self.note_connect_failure(&error);
        woken.extend(self.streams.values().map(|stream| stream.exchange));
        self.conn = Err(error);
    }

    fn note_connect_failure(&mut self, error: &ForwardError) {
        if self.noted_connect_failure || self.is_up() {
            return;
        }
        self.noted_connect_failure = true;
        let peer = &self.peer;
        let label = peer.protocol.label();
        note_upstream_connect_failure(label, &peer.endpoint, &peer.name, error);
    }
}

pub(super) struct Links<'a> {
    poller: &'a Poller,
    links: Vec<Option<Link>>,
    free: Vec<usize>,
    taking: Vec<usize>,
    timers: Timers,
    touched: Vec<usize>,
    woken: Vec<usize>,
}

impl<'a> Links<'a> {
    pub(super) fn new(poller: &'a Poller) -> Self {
        Links {
            poller,
            links: Vec::new(),
            free: Vec::new(),
            taking: Vec::new(),
            timers: Timers::default(),
            touched: Vec::new(),
            woken: Vec::new(),
        }
    }

    fn link_for(
        &mut self,
        ask: &Ask,
        upstream: usize,
        len: usize,
        avoid: Option<usize>,
        now: Instant,
    ) -> Result<usize, ForwardError> {
        let server = LinkServer::from(&ask.forwarder.upstreams()[upstream]);
        let stat = ask.forwarder.stat(upstream);
        let scope = tls_cache_scope(ask.forwarder.trust_store());
        let source = outgoing_bind(server.endpoint.addr());
        let patience = stat.patience();
        let taking = self.taking.iter().filter(|&&index| avoid != Some(index));
        let found = taking.filter_map(|&index| {
            let link = self.links[index].as_ref()?;
            let waiting = link.streams.len();
            let fits = link.peer.scope == scope
                && link.peer.source == source
                && link
                    .peer
                    .is_at(server.endpoint, server.protocol, server.name)
                && link.takes_more()
                && link
                    .conn
                    .as_ref()
                    .is_ok_and(|conn| conn.has_room(len, waiting));
            fits.then(|| (link.is_behind(now, patience), waiting, index))
        });
        let best = found.min();
        if let Some((false, _, index)) = best {
            return Ok(index);
        }
        let link = match (Link::open(server, stat, scope, ask, now), best) {
            (Ok(link), _) => link,
            (Err(ForwardError::Busy), Some((_, _, index))) => return Ok(index),
            (Err(error), _) => return Err(error),
        };
        let index = self.free.pop().unwrap_or_else(|| {
            self.links.push(None);
            self.links.len() - 1
        });
        self.links[index] = Some(link);
        self.taking.push(index);
        Ok(index)
    }

    fn touch(&mut self, index: usize) -> Option<(&mut Link, &mut Vec<usize>)> {
        let link = self.links.get_mut(index)?.as_mut()?;
        if !std::mem::replace(&mut link.touched, true) {
            self.touched.push(index);
        }
        Some((link, &mut self.woken))
    }

    fn take(&mut self, link: usize, stream: u64) -> Option<Result<Reply, LinkLost>> {
        let held = self.links.get_mut(link)?.as_mut()?;
        let taken = match held.streams.get_mut(&stream)?.reply.take() {
            Some(reply) => Ok(reply),
            None => Err(LinkLost {
                error: held.conn.as_ref().err()?.clone(),
                answered: held.answered,
            }),
        };
        held.end(stream);
        self.touch(link);
        Some(taken)
    }

    fn time_out(&mut self, link: usize, stream: u64) {
        if let Some((link, woken)) = self.touch(link) {
            link.time_out(stream, woken);
        }
    }

    fn leave(&mut self, link: usize, stream: u64) {
        let Some((link, _)) = self.touch(link) else {
            return;
        };
        link.end(stream);
        match &mut link.conn {
            Ok(Conn::Quic(quic)) => quic.cancel(stream),
            Ok(Conn::Stream(conn)) => conn.cancel(stream),
            Err(_) => {}
        }
    }

    fn reject(&mut self, link: usize) {
        let Some((link, woken)) = self.touch(link) else {
            return;
        };
        if let Ok(Conn::Quic(quic)) = &mut link.conn {
            quic.reject();
        }
        let name = link.peer.protocol.name();
        let error = ForwardError::Io(format!("{name} server sent an invalid response"));
        link.fail(error, woken);
    }

    pub(super) fn drive(&mut self, link: usize, now: Instant) {
        if let Some((link, woken)) = self.touch(link) {
            link.drive(now, woken);
        }
    }

    pub(super) fn on_tick(&mut self, now: Instant) {
        while let Some(index) = self.timers.due(now) {
            if let Some((link, woken)) = self.touch(index) {
                if link.wake_by().is_some_and(|at| at <= now) {
                    link.drive(now, woken);
                }
            }
        }
    }

    pub(super) fn next_wake(&self) -> Option<Instant> {
        self.timers.next_due()
    }

    pub(super) fn next_woken(&mut self) -> Option<usize> {
        self.woken.pop()
    }

    pub(super) fn wake(&mut self, exchange: usize) {
        self.woken.push(exchange);
    }

    pub(super) fn has_woken(&self) -> bool {
        !self.woken.is_empty()
    }

    /// Idle links stay watched, so they hear their server close them.
    pub(super) fn settle(&mut self, now: Instant) {
        while let Some(index) = self.touched.pop() {
            let Some(link) = self.links[index].as_mut() else {
                continue;
            };
            link.touched = false;
            link.flush(now, &mut self.woken);
            link.follow(self.poller, LINK | index as u32, &mut self.woken);
            let (idle, takes) = (link.streams.is_empty(), link.takes_more());
            if idle && (!takes || left() == 0) {
                self.close(index);
                continue;
            }
            if let Some(at) = link.wake_by() {
                self.timers.arm(index, at);
            }
            self.list(index, takes);
            if idle {
                self.close_other_idle(index);
            }
        }
    }

    fn list(&mut self, index: usize, takes: bool) {
        let at = self.taking.iter().position(|&taking| taking == index);
        match at {
            None if takes => self.taking.push(index),
            Some(at) if !takes => {
                self.taking.swap_remove(at);
            }
            _ => {}
        }
    }

    fn close(&mut self, index: usize) {
        self.list(index, false);
        self.links[index] = None;
        self.free.push(index);
    }

    pub(super) fn close_idle(&mut self) -> bool {
        let is_idle =
            |link: &Option<Link>| link.as_ref().is_some_and(|link| link.streams.is_empty());
        let idle = self.links.iter().position(is_idle);
        idle.map(|index| self.close(index)).is_some()
    }

    fn close_other_idle(&mut self, index: usize) {
        let link = |index: usize| self.links[index].as_ref();
        let Some(kept) = link(index).map(|link| &link.peer) else {
            return;
        };
        let other = self.taking.iter().copied().find(|&other| {
            other != index
                && link(other).is_some_and(|link| {
                    link.streams.is_empty()
                        && link.peer.is_at(&kept.endpoint, kept.protocol, &kept.name)
                })
        });
        if let Some(other) = other {
            self.close(other);
        }
    }
}

struct LinkLost {
    error: ForwardError,
    answered: bool,
}

pub(super) struct LinkTry {
    link: usize,
    stream: Option<u64>,
    protocol: Protocol,
    /// A kept connection may have died unnoticed, so one failure asks again on a new one.
    reused: bool,
    retried: bool,
    waited: Waited,
}

impl LinkTry {
    pub(super) fn start(
        ask: &Ask,
        upstream: usize,
        packet: &[u8],
        avoid: Option<usize>,
        links: &mut Links,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let index = links.link_for(ask, upstream, packet.len(), avoid, now)?;
        let server = LinkServer::from(&ask.forwarder.upstreams()[upstream]);
        let (link, _) = links.touch(index).ok_or(ForwardError::NoUpstream)?;
        let sent = link.send(ask.slot, server, packet, now)?;
        Ok(LinkTry {
            link: index,
            stream: Some(sent.stream),
            protocol: server.protocol,
            reused: sent.reused,
            retried: avoid.is_some(),
            waited: sent.waited,
        })
    }

    pub(super) fn protocol(&self) -> &'static str {
        self.protocol.name()
    }

    pub(super) fn answer_id(&self) -> Option<u16> {
        self.protocol.answer_id()
    }

    pub(super) fn waited(&self) -> Waited {
        self.waited
    }

    pub(super) fn index(&self) -> usize {
        self.link
    }

    pub(super) fn advance(
        &mut self,
        deadline: Instant,
        links: &mut Links,
        now: Instant,
    ) -> Option<Result<Reply, Lost>> {
        let stream = self.stream?;
        let Some(taken) = links.take(self.link, stream) else {
            if now < deadline {
                return None;
            }
            links.time_out(self.link, stream);
            return Some(Err(ForwardError::Timeout.into()));
        };
        self.stream = None;
        Some(taken.map_err(|LinkLost { error, answered }| {
            // A server may end a connection after some answers, so each such loss is progress.
            if answered {
                (self.reused, self.retried) = (true, false);
            }
            error.into()
        }))
    }

    pub(super) fn asks_again(&self, lost: &Lost) -> bool {
        !self.retried && lost.asks_again(self.reused)
    }

    pub(super) fn reject(&self, links: &mut Links) {
        links.reject(self.link);
    }

    pub(super) fn leave(&mut self, links: &mut Links) {
        if let Some(stream) = self.stream.take() {
            links.leave(self.link, stream);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/reactor/link/mod.rs"]
mod tests;
