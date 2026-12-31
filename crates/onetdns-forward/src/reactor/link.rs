mod stream;

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::instant_after;
use onetdns_core::poll::{AsSocket, Interest, Pipe, Poller, Watch, WAITER};
use onetdns_core::timers::Timers;
use onetdns_core::upstream::{self, left};
use onetdns_core::{Hashed, HashedMap};
use onetdns_http2::ObliviousMedia;
use onetdns_tls::{TlsSession, TrustStore};

use crate::connect::outgoing_bind;
use crate::idle::{self, Idle, SharedIdle};
use crate::quic::{self, QuicConn};
use crate::reply::Reply;
use crate::stats::{UpstreamStat, Waited};
use crate::trust::{tls_cache_scope, TlsCacheScope};
use crate::upstream::{Endpoint, HttpServer, HttpVersion, Transport, Upstream};
use crate::{note_upstream_connect_failure, ForwardError, Lost};
use stream::StreamConn;

/// The rest of the tag is the link's index; an exchange's is its slot.
pub(super) const LINK: u32 = WAITER >> 1;

#[derive(Clone, Copy)]
pub(super) struct LinkServer<'a> {
    pub endpoint: &'a Endpoint,
    pub name: &'a str,
    pub path: &'a str,
    pub protocol: Protocol,
}

#[derive(Clone, Copy)]
pub(super) struct Destination<'a> {
    pub server: LinkServer<'a>,
    pub key: Hashed<()>,
    pub stat: &'a Arc<UpstreamStat>,
    pub trust: &'a Arc<TrustStore>,
    pub timeout: Duration,
    pub shared: bool,
}

impl LinkServer<'_> {
    pub(super) fn key(&self) -> Hashed<()> {
        static HASHER: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        let server = (self.endpoint, self.protocol, self.name);
        Hashed::by(&HASHER, server).map(|_| ())
    }
}

impl<'a> From<&'a Upstream> for LinkServer<'a> {
    fn from(upstream: &'a Upstream) -> Self {
        let http = |server: &'a HttpServer, sealed| {
            let protocol = match server.version {
                HttpVersion::Two => Protocol::Http2(sealed),
                HttpVersion::Three => Protocol::Quic(quic::Protocol::Http3(sealed)),
            };
            (server.name.as_str(), server.path.as_str(), protocol)
        };
        let (name, path, protocol) = match &upstream.transport {
            Transport::Udp | Transport::Tcp => ("", "", Protocol::Tcp),
            Transport::Dot { server_name } => (server_name.as_str(), "", Protocol::Dot),
            Transport::Doh(server) => http(server, None),
            Transport::Doq { server_name } => (
                server_name.as_str(),
                "",
                Protocol::Quic(quic::Protocol::Doq),
            ),
            Transport::Dnscrypt { provider_name, .. } => {
                (provider_name.as_str(), "", Protocol::Dnscrypt)
            }
            Transport::Odoh { proxy, .. } => http(proxy, Some(ObliviousMedia::Odoh)),
            Transport::Ohttp { relay, .. } => http(relay, Some(ObliviousMedia::Ohttp)),
        };
        LinkServer {
            endpoint: &upstream.endpoint,
            name,
            path,
            protocol,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Protocol {
    Tcp,
    Dot,
    Http2(Option<ObliviousMedia>),
    Quic(quic::Protocol),
    Dnscrypt,
}

impl Protocol {
    fn label(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Dot => "dot",
            Protocol::Http2(sealed) => HttpVersion::Two.label(sealed),
            Protocol::Quic(quic) => quic.label(),
            Protocol::Dnscrypt => "dnscrypt",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Dot => "DoT",
            Protocol::Http2(sealed) => HttpVersion::Two.name(sealed),
            Protocol::Quic(quic) => quic.name(),
            Protocol::Dnscrypt => "DNSCrypt",
        }
    }

    fn alpn(self) -> Option<&'static [u8]> {
        match self {
            Protocol::Dot => Some(b"dot"),
            Protocol::Http2(_) => Some(b"h2"),
            Protocol::Quic(quic) => Some(quic.alpn()),
            Protocol::Tcp | Protocol::Dnscrypt => None,
        }
    }

    /// DoH and QUIC tell queries apart by stream and send them with ID 0.
    fn answer_id(self) -> Option<u16> {
        use quic::Protocol::{Doq, Http3};
        matches!(
            self,
            Protocol::Http2(None) | Protocol::Quic(Doq | Http3(None))
        )
        .then_some(0)
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Peer {
    source: SocketAddr,
    endpoint: Endpoint,
    name: Arc<str>,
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

    fn reached(&self) -> Reached {
        match self {
            Conn::Quic(quic) if quic.is_up() => Reached::Service,
            Conn::Quic(_) => Reached::Nothing,
            Conn::Stream(stream) => stream.reached(),
        }
    }

    fn take_session(&mut self) -> Option<TlsSession> {
        if self.reached() != Reached::Service {
            return None;
        }
        match self {
            Conn::Quic(quic) => quic.take_session(),
            Conn::Stream(stream) => stream.take_session(),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reached {
    Nothing,
    Host,
    Service,
}

struct Link {
    peer: Peer,
    stat: Arc<UpstreamStat>,
    conn: Result<Conn, (ForwardError, Reached)>,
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
    shared: bool,
    key: Hashed<()>,
    listed: bool,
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
    fn open(to: Destination<'_>, peer: Peer, now: Instant) -> Result<Self, ForwardError> {
        let server = to.server;
        let tls = server.protocol.alpn().map(|alpn| {
            let (name, scope) = (&peer.name, peer.scope);
            let session = match to.shared {
                true => None,
                false => to.stat.resumption.session(scope),
            };
            let cfg = scope.client_config(name, alpn, to.trust, session);
            (cfg, scope.clearance(name))
        });
        let conn = match (server.endpoint, server.protocol, tls) {
            (&Endpoint::Direct(addr), Protocol::Quic(protocol), Some(tls)) => {
                Conn::Quic(QuicConn::open(peer.source, addr, protocol, tls, now)?)
            }
            (Endpoint::Direct(_), _, tls) | (_, Protocol::Dot | Protocol::Http2(None), tls) => {
                Conn::Stream(StreamConn::open(server, peer.source, tls)?)
            }
            // Sending these directly would go around the proxy the operator chose.
            (Endpoint::Socks5 { .. }, ..) => {
                return Err(ForwardError::Io(
                    "Only DoT and DoH upstreams can go through a SOCKS5 proxy".into(),
                ))
            }
        };
        Ok(Link {
            peer,
            stat: to.stat.clone(),
            conn: Ok(conn),
            connect_by: instant_after(now, to.timeout),
            check_by: None,
            heard: now,
            answered: false,
            streams: HashMap::new(),
            pace: Pace::default(),
            watch: Watch::default(),
            check: Watch::default(),
            noted_connect_failure: false,
            touched: false,
            shared: to.shared,
            key: to.key,
            listed: false,
        })
    }

    fn reached(&self) -> Reached {
        self.conn
            .as_ref()
            .map_or_else(|(_, reached)| *reached, Conn::reached)
    }

    fn is_up(&self) -> bool {
        self.conn.is_ok() && self.reached() == Reached::Service
    }

    fn rests(&mut self) -> bool {
        let settled = self.streams.is_empty() && self.is_up();
        settled
            && match &mut self.conn {
                Ok(Conn::Stream(stream)) => stream.rest(),
                Ok(Conn::Quic(_)) | Err(_) => false,
            }
    }

    fn unfollow(&mut self, poller: &Poller) -> bool {
        let Ok(conn) = &self.conn else {
            return false;
        };
        self.watch.end(poller, conn.socket()).is_ok()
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
        let stream = match self.conn.as_mut().map_err(|(error, _)| error.clone())? {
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
        if !self.shared {
            if let Some(session) = conn.take_session() {
                self.stat.resumption.keep(self.peer.scope, session);
            }
        }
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
        let judged = matches!(self.conn, Ok(Conn::Stream(_))) && self.is_up();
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
        self.conn = Err((error, self.reached()));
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

impl Idle<Peer> for Link {
    fn still_open(&mut self, _: &Peer) -> bool {
        self.drive(Instant::now(), &mut Vec::new());
        self.takes_more()
    }
}

/// RFC 9230: shared by all clients, so a target cannot group queries by connection.
fn pool() -> &'static SharedIdle<Peer, Link> {
    static POOL: OnceLock<SharedIdle<Peer, Link>> = OnceLock::new();
    POOL.get_or_init(|| {
        upstream::on_shortage(idle::close_one);
        SharedIdle::new()
    })
}

pub(crate) fn link_key(upstream: &Upstream) -> Hashed<()> {
    LinkServer::from(upstream).key()
}

pub(crate) fn close_shared() -> bool {
    pool().close_one()
}

pub(super) struct Links<'a> {
    poller: &'a Poller,
    links: Vec<Option<Link>>,
    free: Vec<usize>,
    taking: HashedMap<(), Vec<usize>>,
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
            taking: HashedMap::default(),
            timers: Timers::default(),
            touched: Vec::new(),
            woken: Vec::new(),
        }
    }

    fn taking(&self, key: &Hashed<()>) -> &[usize] {
        self.taking.get(key).map_or(&[], Vec::as_slice)
    }

    fn link_for(
        &mut self,
        to: Destination<'_>,
        len: usize,
        avoid: Option<usize>,
        now: Instant,
    ) -> Result<usize, ForwardError> {
        let Destination { server, stat, .. } = to;
        let scope = tls_cache_scope(to.trust);
        let source = outgoing_bind(server.endpoint.addr());
        let patience = stat.patience();
        let taking = self.taking(&to.key).iter().copied();
        let others = taking.filter(|&index| avoid != Some(index));
        let found = others.filter_map(|index| {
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
        let peer = Peer {
            source,
            endpoint: server.endpoint.clone(),
            name: server.name.into(),
            protocol: server.protocol,
            scope,
        };
        // After one dies, the others may be as dead.
        let rested = (to.shared && avoid.is_none()).then(|| pool().take(&peer));
        let opened = match rested.flatten() {
            Some(mut link) => {
                link.stat = stat.clone();
                Ok(link)
            }
            None => Link::open(to, peer, now),
        };
        let link = match (opened, best) {
            (Ok(link), _) => link,
            (Err(ForwardError::Busy), Some((_, _, index))) => return Ok(index),
            (Err(error), _) => return Err(error),
        };
        let index = self.free.pop().unwrap_or_else(|| {
            self.links.push(None);
            self.links.len() - 1
        });
        self.links[index] = Some(link);
        self.list(index, true);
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
            None => {
                let (error, reached) = held.conn.as_ref().err()?.clone();
                Err(LinkLost {
                    error,
                    reached,
                    answered: held.answered,
                })
            }
        };
        held.end(stream);
        self.touch(link);
        Some(taken)
    }

    fn time_out(&mut self, link: usize, stream: u64) -> LinkLost {
        let link = self.touch(link).map(|(link, woken)| {
            link.time_out(stream, woken);
            &*link
        });
        LinkLost {
            error: ForwardError::Timeout,
            reached: link.map_or(Reached::Nothing, Link::reached),
            answered: false,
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
            if link.shared && link.rests() {
                self.share(index);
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
        let Some(link) = self.links[index].as_mut() else {
            return;
        };
        if std::mem::replace(&mut link.listed, takes) == takes {
            return;
        }
        let taking = self.taking.entry(link.key).or_default();
        if takes {
            taking.push(index);
        } else {
            taking.retain(|&listed| listed != index);
        }
    }

    fn share(&mut self, index: usize) {
        if let Some(mut link) = self.close(index) {
            if link.unfollow(self.poller) {
                pool().put(link.peer.clone(), link);
            }
        }
    }

    fn close(&mut self, index: usize) -> Option<Link> {
        self.list(index, false);
        self.free.push(index);
        let link = self.links[index].take()?;
        if self.taking(&link.key).is_empty() {
            self.taking.remove(&link.key);
        }
        Some(link)
    }

    pub(super) fn close_idle(&mut self) -> bool {
        let is_idle =
            |link: &Option<Link>| link.as_ref().is_some_and(|link| link.streams.is_empty());
        let idle = self.links.iter().position(is_idle);
        idle.map(|index| self.close(index)).is_some()
    }

    fn close_other_idle(&mut self, index: usize) {
        let link = |index: usize| self.links[index].as_ref();
        let Some(Link {
            peer: kept, key, ..
        }) = link(index)
        else {
            return;
        };
        let other = self.taking(key).iter().copied().find(|&other| {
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
    reached: Reached,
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
    reached: Reached,
}

impl LinkTry {
    pub(super) fn start(
        to: Destination<'_>,
        slot: usize,
        packet: &[u8],
        avoid: Option<usize>,
        links: &mut Links,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let index = links.link_for(to, packet.len(), avoid, now)?;
        let (link, _) = links.touch(index).ok_or(ForwardError::NoUpstream)?;
        let sent = link.send(slot, to.server, packet, now)?;
        Ok(LinkTry {
            link: index,
            stream: Some(sent.stream),
            protocol: to.server.protocol,
            reused: sent.reused,
            retried: avoid.is_some(),
            waited: sent.waited,
            reached: Reached::Service,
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
            let lost = links.time_out(self.link, stream);
            self.reached = lost.reached;
            return Some(Err(lost.error.into()));
        };
        self.stream = None;
        Some(taken.map_err(|lost| {
            // A server may end a connection after some answers, so each such loss is progress.
            if lost.answered {
                (self.reused, self.retried) = (true, false);
            }
            self.reached = lost.reached;
            lost.error.into()
        }))
    }

    pub(super) fn reached(&self) -> Reached {
        self.reached
    }

    pub(super) fn asks_again(&self, lost: &Lost) -> bool {
        !self.retried && lost.asks_again(self.reused)
    }

    pub(super) fn asks_again_unseen(&self, lost: &Lost) -> bool {
        !self.retried && lost.asks_again(false)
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
