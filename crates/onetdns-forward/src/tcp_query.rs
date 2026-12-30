//! Plain TCP exchanges with 2-byte length framing that never block: `advance` does what the socket
//! allows and `interest` says what to wait for next, so one thread can drive several. The blocking
//! `tcp_exchange` drives one to its end.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use onetdns_core::poll::{AsSocket, Interest};
use onetdns_proto::Message;

use crate::connect::outgoing_bind;
use crate::deadline::{deadline_after, kept_try_until};
use crate::idle::{nonblocking_peer_open, shared_idle_pool, SharedIdle};
use crate::{validate_response, ForwardError};

type Stream = onetdns_core::upstream::Socket<TcpStream>;

/// One query over plain TCP. Asks over a kept connection to the server first: a new connection costs
/// another handshake round trip, hundreds of milliseconds per query for distant servers. A kept
/// connection may have died, so it is given up once the server stays silent past the silence limit,
/// and a failure retries on a new one.
pub(crate) struct TcpExchange {
    upstream: SocketAddr,
    bind: SocketAddr,
    /// The query with its length prefix.
    framed: Vec<u8>,
    wire_id: u16,
    deadline: Instant,
    conn: Conn,
}

struct Conn {
    stream: Stream,
    /// Taken from the idle pool, so a failure retries on a new connection.
    kept: bool,
    /// When this connection's try ends.
    until: Instant,
    step: Step,
    /// How long TCP took to connect: about one round trip.
    rtt: Duration,
}

struct Kept {
    stream: Stream,
    rtt: Duration,
}

enum Step {
    /// When the connect started.
    Connecting(Instant),
    /// Bytes of the query written.
    Writing(usize),
    /// Bytes of the answer's length read.
    Length([u8; 2], usize),
    /// Bytes of the answer read.
    Body(Vec<u8>, usize),
}

impl TcpExchange {
    pub(crate) fn start(
        upstream: SocketAddr,
        wire: &[u8],
        wire_id: u16,
        deadline: Instant,
    ) -> Result<Self, ForwardError> {
        let len = u16::try_from(wire.len()).map_err(|_| ForwardError::BadResponse)?;
        let mut framed = Vec::with_capacity(wire.len() + 2);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(wire);
        let bind = outgoing_bind(upstream);
        let conn = match tcp_idle_pool().take(&(bind, upstream)) {
            Some(Kept { stream, rtt }) => {
                let mut conn = Conn {
                    stream,
                    kept: true,
                    until: kept_try_until(rtt, deadline),
                    step: Step::Writing(0),
                    rtt,
                };
                // Most have room for the query, so the first wait is for the answer. `advance`
                // meets a failure again and replaces the connection.
                let _ = conn.write(&framed);
                conn
            }
            None => Conn::open(bind, upstream, deadline)?,
        };
        Ok(TcpExchange {
            upstream,
            bind,
            framed,
            wire_id,
            deadline,
            conn,
        })
    }

    pub(crate) fn stream(&self) -> &TcpStream {
        &self.conn.stream
    }

    pub(crate) fn interest(&self) -> Interest {
        match self.conn.step {
            Step::Connecting(_) | Step::Writing(_) => Interest::Write,
            Step::Length(..) | Step::Body(..) => Interest::Read,
        }
    }

    /// When `advance` next has something to do even if the socket stays quiet.
    pub(crate) fn wake_by(&self) -> Instant {
        self.conn.until
    }

    /// Zero until the connection opens.
    pub(crate) fn rtt(&self) -> Duration {
        self.conn.rtt
    }

    /// Does what the socket allows without waiting. Some once the exchange is over.
    pub(crate) fn advance(&mut self, request: &Message) -> Option<Result<Message, ForwardError>> {
        loop {
            let error = match self.conn.advance(&self.framed, self.wire_id, request) {
                Ok(Some(answer)) => return Some(Ok(answer)),
                Ok(None) if Instant::now() < self.conn.until => return None,
                Ok(None) => ForwardError::Timeout,
                Err(error) => error,
            };
            if !self.conn.kept {
                return Some(Err(error));
            }
            if matches!(error, ForwardError::Timeout) {
                tcp_idle_pool().stop_reusing(&(self.bind, self.upstream));
            }
            onetdns_core::debug!(event = "forward.conn_retry",
                transport = "tcp",
                addr = %self.upstream,
                reason = ?error,
                "Could not reuse the existing connection; retrying on a new one"
            );
            if let Err(error) = self.conn.reopen(self.bind, self.upstream, self.deadline) {
                return Some(Err(error));
            }
        }
    }

    /// Only for a connection whose answer was read in full.
    pub(crate) fn keep(self) {
        let kept = Kept {
            stream: self.conn.stream,
            rtt: self.conn.rtt,
        };
        tcp_idle_pool().put((self.bind, self.upstream), kept);
    }

    /// Waits out the exchange on this thread.
    pub(crate) fn run(mut self, request: &Message) -> Result<Message, ForwardError> {
        loop {
            if let Some(result) = self.advance(request) {
                let answer = result?;
                self.keep();
                return Ok(answer);
            }
            let left = self.wake_by().saturating_duration_since(Instant::now());
            let watched = [(self.stream() as &dyn AsSocket, self.interest())];
            onetdns_core::poll::any_ready(watched, left)?;
        }
    }
}

impl Conn {
    fn open(
        bind: SocketAddr,
        upstream: SocketAddr,
        deadline: Instant,
    ) -> Result<Self, ForwardError> {
        if Instant::now() >= deadline {
            return Err(ForwardError::Timeout);
        }
        let stream = onetdns_core::upstream::start_connect(upstream, bind)?;
        Ok(Conn {
            stream,
            kept: false,
            until: deadline,
            step: Step::Connecting(Instant::now()),
            rtt: Duration::ZERO,
        })
    }

    /// A new connection in this one's socket place, which it needs no free place for.
    fn reopen(
        &mut self,
        bind: SocketAddr,
        upstream: SocketAddr,
        deadline: Instant,
    ) -> Result<(), ForwardError> {
        if Instant::now() >= deadline {
            return Err(ForwardError::Timeout);
        }
        self.stream.reconnect(upstream, bind)?;
        self.kept = false;
        self.until = deadline;
        self.step = Step::Connecting(Instant::now());
        Ok(())
    }

    /// True once all of the query went out.
    fn write(&mut self, framed: &[u8]) -> Result<bool, ForwardError> {
        while let Step::Writing(written) = &mut self.step {
            let Some(n) = attempt(|| (&*self.stream).write(&framed[*written..]))? else {
                return Ok(false);
            };
            if n == 0 {
                return Err(ForwardError::Io(
                    "Could not write to the TCP connection (wrote 0 bytes)".into(),
                ));
            }
            *written += n;
            if *written == framed.len() {
                self.step = Step::Length([0; 2], 0);
            }
        }
        Ok(true)
    }

    /// Ok(None) once the socket has nothing more to give for now. The deadline is checked between
    /// calls, so a peer sending one byte at a time cannot stretch it.
    fn advance(
        &mut self,
        framed: &[u8],
        wire_id: u16,
        request: &Message,
    ) -> Result<Option<Message>, ForwardError> {
        loop {
            match &mut self.step {
                Step::Connecting(started) => {
                    if !onetdns_core::tcp::connect_done(&self.stream)? {
                        return Ok(None);
                    }
                    self.rtt = started.elapsed();
                    self.step = Step::Writing(0);
                }
                Step::Writing(_) => {
                    if !self.write(framed)? {
                        return Ok(None);
                    }
                }
                Step::Length(len, have) => {
                    let Some(n) = attempt(|| (&*self.stream).read(&mut len[*have..]))? else {
                        return Ok(None);
                    };
                    if n == 0 {
                        return Err(closed_early());
                    }
                    *have += n;
                    if *have == len.len() {
                        let body = vec![0; usize::from(u16::from_be_bytes(*len))];
                        self.step = Step::Body(body, 0);
                    }
                }
                Step::Body(body, have) if *have == body.len() => {
                    let answer = Message::parse(body).map_err(|_| ForwardError::BadResponse)?;
                    validate_response(request, &answer, Some(wire_id))?;
                    return Ok(Some(answer));
                }
                Step::Body(body, have) => {
                    let Some(n) = attempt(|| (&*self.stream).read(&mut body[*have..]))? else {
                        return Ok(None);
                    };
                    if n == 0 {
                        return Err(closed_early());
                    }
                    *have += n;
                }
            }
        }
    }
}

/// The bytes a read or write moved; None when it would block.
fn attempt(mut io: impl FnMut() -> std::io::Result<usize>) -> Result<Option<usize>, ForwardError> {
    loop {
        match io() {
            Ok(n) => return Ok(Some(n)),
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(None),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(ForwardError::from(error)),
        }
    }
}

fn closed_early() -> ForwardError {
    ForwardError::Io("TCP connection closed early".into())
}

pub(crate) fn tcp_exchange(
    upstream: SocketAddr,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    timeout: Duration,
) -> Result<Message, ForwardError> {
    TcpExchange::start(upstream, wire, wire_id, deadline_after(timeout))?.run(request)
}

/// Keyed by bind address and server address. Its connections are non-blocking.
fn tcp_idle_pool() -> &'static SharedIdle<(SocketAddr, SocketAddr), Kept> {
    static POOL: OnceLock<SharedIdle<(SocketAddr, SocketAddr), Kept>> = OnceLock::new();
    shared_idle_pool(&POOL, |kept| nonblocking_peer_open(&kept.stream))
}

#[cfg(test)]
#[path = "../tests/unit/tcp_query.rs"]
mod tests;
