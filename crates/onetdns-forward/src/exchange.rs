//! One query over a connection no other uses meanwhile: over TCP to any server, or over DoT and DoQ
//! to an authoritative one, whose certificate is not checked. Nothing here blocks but `run`, so one
//! thread can drive many.

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use onetdns_core::places::{Place, Places};
use onetdns_core::poll::{self, handle, AsSocket, Handle, Interest, Poller, Watch};
use onetdns_core::upstream::{self, Room};
use onetdns_proto::Message;
use onetdns_tls::TlsConnection;

use crate::connect::outgoing_bind;
use crate::deadline::{deadline_after, kept_try_until};
use crate::framing::{carry, first, framed};
use crate::idle::{self, Idle, SharedIdle};
use crate::opportunistic::{self, tickets, EncryptedRoute, Encryption};
use crate::quic::QuicConn;
use crate::stream::Stream;
use crate::{validate_response, with_query_wire, ForwardError};

/// Where a query goes and how. Kept connections are found by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Path {
    bind: SocketAddr,
    server: SocketAddr,
    /// None for plain TCP.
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

    /// Records what `error`, or an answer, says about a server asked over encryption.
    fn settle(&self, timeout: Duration, error: Option<&ForwardError>) {
        if let Some(encryption) = self.encryption {
            opportunistic::settle((self.server, encryption), timeout, error);
        }
    }
}

/// How many plain exchanges one that opens an encrypted connection weighs: its handshake holds key
/// shares and more.
const HANDSHAKE_WEIGHT: usize = 4;

static HANDSHAKES: Handshakes = Handshakes {
    under_way: Places::new(),
    room: Room::new(),
};

/// The exchanges that opened an encrypted connection, and the memory they take.
struct Handshakes {
    under_way: Places,
    room: Room,
}

impl Handshakes {
    /// None when there is no memory for one more.
    fn start(&'static self) -> Option<Handshake> {
        let handshake = Handshake {
            of: self,
            _place: self.under_way.take(usize::MAX)?,
        };
        let weight = HANDSHAKE_WEIGHT * self.under_way.held();
        self.room.fits(weight).then_some(handshake)
    }
}

/// Holds the memory of one of `Handshakes`.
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
        /// Whether a ticket it brought was kept.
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
                let conn = QuicConn::open_unauthenticated(bind, server, config, now)?;
                Ok(Conn::Doq {
                    conn: Box::new(conn),
                    resumable: false,
                })
            }
            over => Stream::connect(server, bind, over.map(config)).map(Conn::Stream),
        }
    }

    /// Ends the connection and opens another to the same server in its place.
    fn reopen(&mut self, path: &Path, now: Instant) -> Result<(), ForwardError> {
        let &Path { bind, server, .. } = path;
        let config = |encryption| tickets::client_config(server, encryption);
        match self {
            Conn::Stream(stream) => stream.reconnect(server, bind, path.encryption.map(config)),
            Conn::Doq { conn, resumable } => {
                *resumable = false;
                conn.reconnect(bind, server, config(Encryption::Doq), now)
            }
        }
    }

    fn polled(&self) -> (&dyn AsSocket, Interest) {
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

    /// Readies the connection to wait for its next query. False when what came last was cut short,
    /// so it cannot serve one.
    fn rest(&mut self, server: SocketAddr) -> bool {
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
                conn.rest();
                true
            }
        }
    }
}

impl Idle<Path> for Conn {
    fn still_open(&mut self, path: &Path) -> bool {
        let open = match self {
            Conn::Stream(stream) => stream.still_open(),
            Conn::Doq { conn, .. } => conn.still_open(Instant::now()),
        };
        open && self.rest(path.server)
    }
}

fn pool() -> &'static SharedIdle<Path, Conn> {
    static POOL: OnceLock<SharedIdle<Path, Conn>> = OnceLock::new();
    POOL.get_or_init(|| {
        upstream::on_shortage(idle::close_one);
        SharedIdle::new()
    })
}

pub(crate) fn close_idle() -> bool {
    pool().close_one()
}

/// One query over a connection of its own. `advance` does what the socket allows and leaves the
/// rest to the poller; call it again once its socket is ready or `wake_by` comes.
///
/// A connection kept from an earlier query is asked first, as a new one costs round trips. It may
/// have died, and some servers acknowledge a second query on a connection but never answer it, so
/// it is given up once the server stays silent past the silence limit, and any failure on it asks
/// again on a new one.
pub struct ConnectionExchange {
    path: Path,
    /// The query behind its length.
    query: Vec<u8>,
    id: u16,
    deadline: Instant,
    /// The exchange's whole time, which decides what a timeout says about the server.
    timeout: Duration,
    conn: Conn,
    /// Whether `conn` was kept from an earlier query.
    kept: bool,
    /// For an encrypted `conn` that was not.
    handshake: Option<Handshake>,
    /// When the try on `conn` ends.
    until: Instant,
    /// The stream the query went out on, 0 where the connection has none. None until `conn` takes
    /// the query.
    asked: Option<u64>,
    /// What came of the answer so far, and anything past it.
    came: Vec<u8>,
    /// Whether `conn`, having answered, can take another query.
    reusable: bool,
    watch: Watch,
}

impl ConnectionExchange {
    /// Asks `server` over plain TCP. The request goes out with its own ID.
    pub fn tcp(
        server: SocketAddr,
        request: &Message,
        timeout: Duration,
    ) -> Result<Self, ForwardError> {
        Self::request(Path::to(server, None), request, timeout)
    }

    /// Asks an authoritative server over encryption, and records whether it answers that way.
    pub fn encrypted(
        route: EncryptedRoute,
        request: &Message,
        timeout: Duration,
    ) -> Result<Self, ForwardError> {
        let path = Path::to(route.endpoint, Some(route.encryption));
        Self::request(path, request, timeout)
    }

    fn request(path: Path, request: &Message, timeout: Duration) -> Result<Self, ForwardError> {
        with_query_wire(request, |wire| {
            Self::start(path, wire, request.header.id, timeout)
        })?
    }

    /// `wire` is the query as it goes out, with the ID `id`.
    pub(crate) fn start(
        path: Path,
        wire: &[u8],
        id: u16,
        timeout: Duration,
    ) -> Result<Self, ForwardError> {
        Self::begin(path, framed(wire)?, id, timeout)
            .inspect_err(|error| path.settle(timeout, Some(error)))
    }

    fn begin(path: Path, query: Vec<u8>, id: u16, timeout: Duration) -> Result<Self, ForwardError> {
        let now = Instant::now();
        let deadline = deadline_after(timeout);
        if timeout.is_zero() {
            return Err(ForwardError::Timeout);
        }
        let (conn, kept, handshake) = match pool().take(&path) {
            Some(conn) => (conn, true, None),
            None => {
                let handshake = Handshake::on(&path)?;
                (Conn::open(&path, now)?, false, handshake)
            }
        };
        let until = if kept {
            kept_try_until(conn.rtt(), deadline)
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

    /// When `advance` next has something to do even if the socket stays quiet.
    pub fn wake_by(&self) -> Instant {
        let timer = match &self.conn {
            Conn::Stream(_) => None,
            Conn::Doq { conn, .. } => conn.wake_by(),
        };
        timer.map_or(self.until, |at| at.min(self.until))
    }

    /// The round trip a TCP connection took to open. An encrypted one measures none.
    pub fn rtt(&self) -> Option<Duration> {
        self.path.encryption.is_none().then(|| self.conn.rtt())
    }

    /// Some once the exchange is over; `close` it then. Until then `poller` watches its socket with
    /// `tag`.
    pub fn advance(
        &mut self,
        request: &Message,
        poller: &Poller,
        tag: u32,
    ) -> Option<Result<Message, ForwardError>> {
        self.go_on(request)
            .or_else(|| self.follow(poller, tag).err().map(Err))
    }

    /// Has `poller` watch what the exchange waits for.
    pub(crate) fn follow(&mut self, poller: &Poller, tag: u32) -> Result<(), ForwardError> {
        let (socket, interest) = self.conn.polled();
        Ok(self.watch.follow(poller, socket, interest, tag)?)
    }

    /// Keeps the connection for the next query once it has answered, and records what `result` says
    /// about a server asked over encryption. An exchange dropped instead says nothing about the
    /// server, which may still have answered.
    pub fn close(mut self, poller: &Poller, result: &Result<Message, ForwardError>) {
        let (socket, _) = self.conn.polled();
        // One the poller would not let go of would wake it for whoever uses it next.
        let released = self.watch.end(poller, socket).is_ok();
        self.reusable &= released;
        self.finish(result);
    }

    /// The connection goes first: a query sent this way because of the record then finds it.
    fn finish(self, result: &Result<Message, ForwardError>) {
        if self.reusable {
            pool().put(self.path, self.conn);
        }
        self.path.settle(self.timeout, result.as_ref().err());
    }

    /// Waits out the exchange on this thread.
    pub fn run(mut self, request: &Message) -> Result<Message, ForwardError> {
        let result = loop {
            if let Some(result) = self.go_on(request) {
                break result;
            }
            let left = self.wake_by().saturating_duration_since(Instant::now());
            if let Err(error) = poll::any_ready([self.conn.polled()], left) {
                break Err(error.into());
            }
        };
        self.finish(&result);
        result
    }

    /// Does what the socket allows without waiting. Its socket may be another one after.
    fn go_on(&mut self, request: &Message) -> Option<Result<Message, ForwardError>> {
        let now = Instant::now();
        let gone_on = match self.hear(request, now) {
            Ok(Some(answer)) => return Some(Ok(answer)),
            Ok(None) if now < self.until => self.ask(now),
            Ok(None) => Err(ForwardError::Timeout),
            Err(error) => Err(error),
        };
        let error = gone_on.err()?;
        self.recover(error, now).err().map(Err)
    }

    /// The answer, once it has come whole.
    fn hear(&mut self, request: &Message, now: Instant) -> Result<Option<Message>, ForwardError> {
        let heard = match (&mut self.conn, self.asked) {
            (Conn::Stream(stream), _) => hear_on(stream, &mut self.came, request, self.id)?,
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
        self.reusable = open && self.came.is_empty() && self.conn.rest(self.path.server);
        Ok(Some(answer))
    }

    /// Sends the query once the connection takes it, and what else waits to go out.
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

    /// Goes on from `error` on a new connection if the failed one was kept from before: the server
    /// may have closed it, which is no failure of the server. A server that kept it open but did
    /// not answer has none kept again.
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

/// The answer once `stream` has brought it whole, and whether the connection outlasted it. What
/// follows the answer stays in `came`, as the server had nothing more to say.
fn hear_on(
    stream: &mut Stream,
    came: &mut Vec<u8>,
    request: &Message,
    id: u16,
) -> Result<Option<(Message, bool)>, ForwardError> {
    let mut answer = None;
    let driven = stream.drive(&mut |data| {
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

/// Asks `server` over TCP and waits for the answer.
pub(crate) fn over_tcp(
    server: SocketAddr,
    wire: &[u8],
    id: u16,
    request: &Message,
    timeout: Duration,
) -> Result<Message, ForwardError> {
    ConnectionExchange::start(Path::to(server, None), wire, id, timeout)?.run(request)
}

#[cfg(test)]
#[path = "../tests/unit/exchange.rs"]
mod tests;
