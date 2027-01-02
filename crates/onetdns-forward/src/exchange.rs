use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use onetdns_core::instant_after;
use onetdns_core::places::{Place, Places, Room};
use onetdns_core::poll::{self, handle, Handle, Interest, Pollable, Poller, Watch};
use onetdns_core::quota::EXCHANGES;
use onetdns_core::upstream::IdleSockets;
use onetdns_proto::Message;
use onetdns_tls::TlsConnection;

use crate::connect::outgoing_bind;
use crate::deadline::kept_try_until;
use crate::framing::{carry, first, framed};
use crate::idle::{Idle, SharedIdle};
use crate::opportunistic::{self, tickets, EncryptedRoute, Encryption};
use crate::quic::{self, QuicConn};
use crate::stream::Stream;
use crate::trust::Clearance;
use crate::{validate_response, with_query, ForwardError, UPSTREAM_UDP_PAYLOAD};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Path {
    bind: SocketAddr,
    server: SocketAddr,
    encryption: Option<Encryption>,
}

impl Path {
    pub(crate) fn to(server: SocketAddr, encryption: Option<Encryption>) -> Self {
        Self {
            bind: outgoing_bind(server),
            server,
            encryption,
        }
    }

    fn settle(&self, timeout: Duration, error: Option<&ForwardError>, now: Instant) {
        if let Some(encryption) = self.encryption {
            opportunistic::settle((self.server, encryption), timeout, error, now);
        }
    }
}

/// In plain exchanges: a handshake holds key shares and more.
const HANDSHAKE_WEIGHT: usize = 4;

static HANDSHAKES: Handshakes = Handshakes {
    under_way: Places::new(),
    room: Room::of(&EXCHANGES),
};

struct Handshakes {
    under_way: Places,
    room: Room,
}

impl Handshakes {
    fn start(&'static self) -> Option<Handshake> {
        let handshake = Handshake {
            of: self,
            _place: self.under_way.take(usize::MAX)?,
        };
        let weight = HANDSHAKE_WEIGHT * self.under_way.held();
        self.room.fits(weight).then_some(handshake)
    }
}

struct Handshake {
    of: &'static Handshakes,
    _place: Place<'static>,
}

impl Handshake {
    fn on(path: &Path) -> Result<Option<Self>, ForwardError> {
        if path.encryption.is_none() {
            return Ok(None);
        }
        HANDSHAKES.start().map(Some).ok_or(ForwardError::Busy)
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        let left = self.of.under_way.held() - 1;
        self.of.room.shrink(HANDSHAKE_WEIGHT * left);
    }
}

enum Conn {
    Stream(Stream),
    Doq {
        conn: Box<QuicConn>,
        resumable: bool,
    },
}

impl Conn {
    fn open(path: &Path, now: Instant) -> Result<Self, ForwardError> {
        let &Path { bind, server, .. } = path;
        let config = |encryption| tickets::client_config(server, encryption);
        match path.encryption {
            Some(Encryption::Doq) => {
                let config = config(Encryption::Doq);
                let tls = (config, Clearance::Given);
                let conn = QuicConn::open(bind, server, quic::Protocol::Doq, tls, now)?;
                Ok(Conn::Doq {
                    conn: Box::new(conn),
                    resumable: false,
                })
            }
            over => Stream::connect(server, bind, None, over.map(config), now).map(Conn::Stream),
        }
    }

    fn reopen(&mut self, path: &Path, now: Instant) -> Result<(), ForwardError> {
        let &Path { bind, server, .. } = path;
        let config = |encryption| tickets::client_config(server, encryption);
        match self {
            Conn::Stream(stream) => {
                stream.reconnect(server, bind, path.encryption.map(config), now)
            }
            Conn::Doq { conn, resumable } => {
                *resumable = false;
                conn.reconnect(bind, server, config(Encryption::Doq), now)
            }
        }
    }

    fn polled(&self) -> (&dyn Pollable, Interest) {
        match self {
            Conn::Stream(stream) => stream.polled(),
            Conn::Doq { conn, .. } => (conn.socket(), Interest::Read),
        }
    }

    fn rtt(&self) -> Duration {
        match self {
            Conn::Stream(stream) => stream.rtt(),
            Conn::Doq { conn, .. } => conn.rtt(),
        }
    }

    fn rest(&mut self, server: SocketAddr, now: Instant) -> bool {
        match self {
            Conn::Stream(stream) => {
                // DoT does not resume, and the server picks how big a ticket is.
                drop(stream.tls_mut().and_then(TlsConnection::take_session));
                stream.rest()
            }
            Conn::Doq { conn, resumable } => {
                if let Some(ticket) = conn.take_session() {
                    tickets::keep(server, ticket, *resumable);
                    *resumable = true;
                }
                conn.rest(now)
            }
        }
    }
}

impl Idle<Path> for Conn {
    fn still_open(&mut self, path: &Path, now: Instant) -> bool {
        let open = match self {
            Conn::Stream(stream) => stream.still_open(now),
            Conn::Doq { conn, .. } => conn.still_open(now),
        };
        open && self.rest(path.server, now)
    }
}

fn pool() -> &'static SharedIdle<Path, Conn> {
    static POOL: OnceLock<SharedIdle<Path, Conn>> = OnceLock::new();
    static SOCKETS: IdleSockets = IdleSockets::new(|| pool().close_one());
    POOL.get_or_init(|| {
        SOCKETS.close_on_shortage();
        SharedIdle::new()
    })
}

/// Some servers acknowledge a second query on a connection and never answer it.
pub struct ConnectionExchange {
    path: Path,
    query: Vec<u8>,
    id: u16,
    deadline: Instant,
    /// Decides what a timeout says about the server.
    timeout: Duration,
    conn: Conn,
    kept: bool,
    handshake: Option<Handshake>,
    until: Instant,
    /// 0 where the connection has no streams.
    asked: Option<u64>,
    came: Vec<u8>,
    reusable: bool,
    watch: Watch,
}

impl ConnectionExchange {
    pub fn tcp(
        server: SocketAddr,
        request: &Message,
        timeout: Duration,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        Self::request(Path::to(server, None), request, timeout, now)
    }

    pub fn encrypted(
        route: EncryptedRoute,
        request: &Message,
        timeout: Duration,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let path = Path::to(route.endpoint, Some(route.encryption));
        Self::request(path, request, timeout, now)
    }

    fn request(
        path: Path,
        request: &Message,
        timeout: Duration,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        with_query(request, |query| {
            if path.encryption.is_some() {
                query.pad_query(UPSTREAM_UDP_PAYLOAD);
            }
            Self::start(path, &query.buf, request.header.id, timeout, now)
        })?
    }

    fn start(
        path: Path,
        wire: &[u8],
        id: u16,
        timeout: Duration,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        Self::begin(path, framed(wire)?, id, timeout, now)
            .inspect_err(|error| path.settle(timeout, Some(error), now))
    }

    fn begin(
        path: Path,
        query: Vec<u8>,
        id: u16,
        timeout: Duration,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let deadline = instant_after(now, timeout);
        if timeout.is_zero() {
            return Err(ForwardError::Timeout);
        }
        let (conn, kept, handshake) = match pool().take(&path, now) {
            Some(conn) => (conn, true, None),
            None => {
                let handshake = Handshake::on(&path)?;
                (Conn::open(&path, now)?, false, handshake)
            }
        };
        let until = if kept {
            kept_try_until(conn.rtt(), deadline, now)
        } else {
            deadline
        };
        let mut exchange = Self {
            path,
            query,
            id,
            deadline,
            timeout,
            conn,
            kept,
            handshake,
            until,
            asked: None,
            came: Vec::new(),
            reusable: false,
            watch: Watch::default(),
        };
        if let Err(error) = exchange.ask(now) {
            exchange.recover(error, now)?;
        }
        Ok(exchange)
    }

    pub fn waits_on(&self, socket: Handle) -> bool {
        handle(self.conn.polled().0) == socket
    }

    pub fn wake_by(&self) -> Instant {
        let timer = match &self.conn {
            Conn::Stream(_) => None,
            Conn::Doq { conn, .. } => conn.wake_by(),
        };
        timer.map_or(self.until, |at| at.min(self.until))
    }

    pub fn rtt(&self) -> Option<Duration> {
        self.path.encryption.is_none().then(|| self.conn.rtt())
    }

    pub fn advance(
        &mut self,
        request: &Message,
        poller: &Poller,
        tag: u32,
        now: Instant,
    ) -> Option<Result<Message, ForwardError>> {
        self.go_on(request, now)
            .or_else(|| self.follow(poller, tag).err().map(Err))
    }

    pub(crate) fn follow(&mut self, poller: &Poller, tag: u32) -> Result<(), ForwardError> {
        let (socket, interest) = self.conn.polled();
        Ok(self.watch.follow(poller, socket, interest, tag)?)
    }

    pub fn close(mut self, poller: &Poller, result: &Result<Message, ForwardError>, now: Instant) {
        let (socket, _) = self.conn.polled();
        // One the poller would not let go of would wake it for whoever uses it next.
        let released = self.watch.end(poller, socket).is_ok();
        self.reusable &= released;
        self.finish(result, now);
    }

    /// The connection goes first: a query sent because of the record then finds it.
    fn finish(self, result: &Result<Message, ForwardError>, now: Instant) {
        if self.reusable {
            pool().put(self.path, self.conn, now);
        }
        self.path.settle(self.timeout, result.as_ref().err(), now);
    }

    pub fn run(mut self, request: &Message) -> Result<Message, ForwardError> {
        let result = loop {
            if let Some(result) = self.go_on(request, Instant::now()) {
                break result;
            }
            let left = self.wake_by().saturating_duration_since(Instant::now());
            if let Err(error) = poll::any_ready([self.conn.polled()], left) {
                break Err(error.into());
            }
        };
        self.finish(&result, Instant::now());
        result
    }

    fn go_on(&mut self, request: &Message, now: Instant) -> Option<Result<Message, ForwardError>> {
        let gone_on = match self.hear(request, now) {
            Ok(Some(answer)) => return Some(Ok(answer)),
            Ok(None) if now < self.until => self.ask(now),
            Ok(None) => Err(ForwardError::Timeout),
            Err(error) => Err(error),
        };
        let error = gone_on.err()?;
        self.recover(error, now).err().map(Err)
    }

    fn hear(&mut self, request: &Message, now: Instant) -> Result<Option<Message>, ForwardError> {
        let heard = match (&mut self.conn, self.asked) {
            (Conn::Stream(stream), _) => hear_on(stream, &mut self.came, request, self.id, now)?,
            (Conn::Doq { .. }, None) => None,
            (Conn::Doq { conn, .. }, Some(asked)) => match conn.poll_answer(asked, request, now) {
                None => None,
                Some(Ok(answer)) => Some((answer?, true)),
                Some(Err(lost)) => return Err(lost.error),
            },
        };
        let Some((answer, open)) = heard else {
            return Ok(None);
        };
        self.reusable = open && self.came.is_empty() && self.conn.rest(self.path.server, now);
        Ok(Some(answer))
    }

    fn ask(&mut self, now: Instant) -> Result<(), ForwardError> {
        match &mut self.conn {
            Conn::Stream(stream) if self.asked.is_none() && stream.is_up() => {
                stream.send(&self.query)?;
                self.asked = Some(0);
            }
            Conn::Stream(stream) => stream.flush()?,
            Conn::Doq { conn, .. } if self.asked.is_none() => {
                // It puts the length in front itself.
                self.asked = Some(conn.send(&self.query[2..], "", "")?);
                conn.flush(now)?;
            }
            Conn::Doq { .. } => {}
        }
        Ok(())
    }

    /// The server may have closed a kept one, which is no failure of the server.
    fn recover(&mut self, error: ForwardError, now: Instant) -> Result<(), ForwardError> {
        if !self.kept {
            return Err(error);
        }
        if matches!(error, ForwardError::Timeout) {
            pool().stop_reusing(&self.path);
        }
        onetdns_core::debug!(event = "forward.conn_retry",
            transport = self.path.encryption.map_or("tcp", Encryption::name),
            addr = %self.path.server,
            reason = ?error,
            "Could not reuse the existing connection; retrying on a new one"
        );
        if now >= self.deadline {
            return Err(ForwardError::Timeout);
        }
        self.handshake = Handshake::on(&self.path)?;
        self.conn.reopen(&self.path, now)?;
        self.kept = false;
        self.until = self.deadline;
        self.asked = None;
        self.came.clear();
        self.ask(now)
    }
}

fn hear_on(
    stream: &mut Stream,
    came: &mut Vec<u8>,
    request: &Message,
    id: u16,
    now: Instant,
) -> Result<Option<(Message, bool)>, ForwardError> {
    let mut answer = None;
    let driven = stream.drive(now, &mut |data| {
        carry(came, data, |bytes| match first(bytes) {
            Some(message) if answer.is_none() => {
                answer = Some(read(message, request, id));
                Ok(2 + message.len())
            }
            _ => Ok(0),
        })
    });
    match answer {
        Some(answer) => Ok(Some((answer?, driven.is_ok()))),
        None => driven.map(|_| None),
    }
}

fn read(message: &[u8], request: &Message, id: u16) -> Result<Message, ForwardError> {
    let answer = Message::parse(message).map_err(|_| ForwardError::BadResponse)?;
    validate_response(request, &answer, Some(id))?;
    Ok(answer)
}

#[cfg(test)]
#[path = "../tests/unit/exchange.rs"]
mod tests;
