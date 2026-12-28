//! Event-driven forwarding: one thread keeps many queries to upstream servers in flight, where the
//! blocking path holds a thread per query. It asks in plain DNS, over UDP and over TCP for an
//! answer that came back truncated, and in DoT, DoH, DoQ and DoH3, where the queries to one server
//! share a connection; a forwarder with any other upstream stays on the blocking path. Which
//! upstream to ask, how long to wait and what an answer means come from the `Walk` the blocking
//! path drives too.

mod link;

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::poll::Interest;
use onetdns_proto::Message;

use crate::connect::outgoing_bind;
use crate::forwarder::{Forwarder, UpstreamQuery, Walk};
use crate::tcp_query::TcpExchange;
use crate::udp::{
    discard_pooled_udp_socket, return_pooled_udp_socket, take_pooled_udp_socket, PooledUdpSocket,
    UDP_RECV_BUFFER,
};
use crate::upstream::{Endpoint, Transport};
use crate::{io_err, validate_response, ForwardError};
use link::{LinkTry, Links, LINK};

/// Identifies a submitted query. The caller picks it and gets it back in the completion.
pub type Token = u64;

pub enum Completion {
    /// The answer, with the index of the upstream that gave it among the forwarder's upstreams.
    Answer(Token, Message, usize),

    Fail(Token, ForwardError),

    /// The reactor cannot ask the next upstream; the blocking path should take the query.
    Retry(Token),
}

pub enum Submit {
    /// Asked upstream.
    Accepted,

    /// Joined an identical query already in flight.
    Merged,

    /// The reactor cannot ask the forwarder's upstreams now, or the query cannot be sent.
    Rejected,
}

/// One event-driven lane of forwarding, one per thread. It takes no lock per query.
#[derive(Default)]
pub struct ForwardReactor {
    exchanges: Vec<Option<Exchange>>,
    free: Vec<usize>,
    /// Identical queries in flight, to the exchange that asks for all of them.
    asking: HashMap<Key, usize>,
    /// Ended as they were submitted, when no upstream could be asked; handed out with the next pump
    /// or tick.
    done: Vec<Completion>,
    /// Connections to the DoT, DoQ and DoH3 upstreams, shared by every exchange.
    links: Links,
}

/// What makes two queries the same to an upstream: the name in any case, the type and class, and
/// the flags that change the answer.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    name: Vec<u8>,
    qtype: u16,
    qclass: u16,
    recursion_desired: bool,
    checking_disabled: bool,
    dnssec_ok: bool,
}

impl Key {
    fn of(request: &Message) -> Option<Self> {
        let question = request.questions.first()?;
        Some(Key {
            name: question.name.canonical_key(),
            qtype: question.qtype.0,
            qclass: question.qclass.0,
            recursion_desired: request.header.recursion_desired,
            checking_disabled: request.header.checking_disabled,
            dnssec_ok: request.dnssec_ok(),
        })
    }
}

/// One query and the upstreams asked for it.
struct Exchange {
    ask: Ask,
    walk: Walk,
    key: Key,
    /// The query that started it, then those that joined.
    tokens: Vec<Token>,
    /// The batch being asked: one upstream, or several under the parallel strategy.
    attempts: Vec<Attempt>,
}

/// What an exchange asks every upstream, and what their answers must match.
struct Ask {
    forwarder: Arc<Forwarder>,
    request: Message,
    query: UpstreamQuery,
    /// The exchange's slot, by which a link wakes it.
    slot: usize,
}

struct Attempt {
    upstream: usize,
    to: SocketAddr,
    started: Instant,
    /// When this upstream's answer is given up on.
    deadline: Instant,
    io: Io,
}

enum Io {
    Udp {
        socket: PooledUdpSocket,
        bind: SocketAddr,
    },
    /// Asked again after a truncated answer, or the upstream speaks only TCP.
    Tcp(TcpExchange),
    /// DoT, DoQ or DoH3, on a link other exchanges may share.
    Link(LinkTry),
}

/// Why an upstream was not asked.
enum NotAsked {
    /// A failure, which only moves the walk on.
    Failed(ForwardError),
    /// Only the blocking path can ask it now: its QUIC connection would need the certificate
    /// checked for revocation, and the check may wait on the network.
    Elsewhere,
}

impl From<ForwardError> for NotAsked {
    fn from(error: ForwardError) -> Self {
        NotAsked::Failed(error)
    }
}

/// Where an exchange stands after asking the next upstreams.
enum Next {
    Asking,
    /// No upstream or no time is left.
    Over,
    /// Only the blocking path can ask the next upstream.
    Elsewhere,
}

/// How an exchange ended.
enum Ended {
    /// A final answer, and the upstream that gave it.
    Answer(Message, usize),
    /// No upstream or no time is left: the walk's best answer or last failure goes out.
    Over,
    /// Handed to the blocking path.
    Elsewhere,
}

/// Which tries of an exchange to move on.
#[derive(Clone, Copy)]
enum Due {
    /// The one whose socket the poll found ready.
    Socket(RawFd),
    /// Those on a link, after something happened on one.
    Link,
    /// Those whose time is up.
    Time,
}

impl ForwardReactor {
    /// Queries in flight, counting identical ones once.
    pub fn live(&self) -> usize {
        self.exchanges.len() - self.free.len()
    }

    /// Whether another query to `forwarder` fits in `sockets`: an exchange holds one for each
    /// upstream it asks at once.
    pub fn has_capacity(&self, forwarder: &Forwarder, sockets: usize) -> bool {
        self.live().saturating_mul(forwarder.batch()) < sockets
    }

    /// Asks `forwarder`'s upstreams for `request`, unless an identical query to the same forwarder
    /// is already in flight, which this one then joins.
    pub fn submit(
        &mut self,
        forwarder: &Arc<Forwarder>,
        request: &Message,
        token: Token,
        now: Instant,
    ) -> Submit {
        if !forwarder.reactor_can_ask() || forwarder.upstreams().is_empty() {
            return Submit::Rejected;
        }
        let Some(key) = Key::of(request) else {
            return Submit::Rejected;
        };
        if let Some(exchange) = self
            .asking
            .get(&key)
            .and_then(|&slot| self.exchanges[slot].as_mut())
            .filter(|exchange| Arc::ptr_eq(&exchange.ask.forwarder, forwarder))
        {
            exchange.tokens.push(token);
            return Submit::Merged;
        }
        let Ok(query) = UpstreamQuery::of(request) else {
            return Submit::Rejected;
        };
        let slot = self.free.pop().unwrap_or_else(|| {
            self.exchanges.push(None);
            self.exchanges.len() - 1
        });
        let mut exchange = Exchange {
            ask: Ask {
                forwarder: forwarder.clone(),
                request: request.clone(),
                query,
                slot,
            },
            walk: Walk::start(forwarder),
            key,
            tokens: vec![token],
            attempts: Vec::new(),
        };
        let submitted = match exchange.ask_next(&mut self.links, now) {
            Next::Asking => {
                self.asking.insert(exchange.key.clone(), slot);
                self.exchanges[slot] = Some(exchange);
                Submit::Accepted
            }
            Next::Over => {
                self.free.push(slot);
                deliver(exchange.tokens, exchange.walk.finish(), &mut self.done);
                Submit::Accepted
            }
            Next::Elsewhere => {
                self.free.push(slot);
                for attempt in exchange.attempts {
                    attempt.close(&Err(ForwardError::Timeout), &mut self.links, now);
                }
                Submit::Rejected
            }
        };
        self.links.sweep();
        submitted
    }

    /// The sockets of every upstream being asked, for the caller to poll in one call. Each `map`
    /// value is the slot of the exchange the socket belongs to, or for a link its index tagged
    /// with LINK.
    pub fn collect_pollfds(&self, fds: &mut Vec<libc::pollfd>, map: &mut Vec<usize>) {
        for (slot, exchange) in self.exchanges.iter().enumerate() {
            let attempts = exchange.iter().flat_map(|exchange| &exchange.attempts);
            for (fd, interest) in attempts.filter_map(Attempt::polled) {
                fds.push(libc::pollfd {
                    fd,
                    events: match interest {
                        Interest::Read => libc::POLLIN,
                        Interest::Write => libc::POLLOUT,
                    },
                    revents: 0,
                });
                map.push(slot);
            }
        }
        self.links.collect_pollfds(fds, map);
    }

    /// Reads what the poll found among the entries `collect_pollfds` added, from `base` on. An entry
    /// may be stale, its exchange over or its descriptor reused; every read is non-blocking and
    /// checked, so a stale entry costs one empty read.
    pub fn pump(
        &mut self,
        fds: &[libc::pollfd],
        base: usize,
        map: &[usize],
        now: Instant,
        out: &mut Vec<Completion>,
    ) {
        out.append(&mut self.done);
        for (polled, &entry) in fds[base..].iter().zip(map) {
            if polled.revents == 0 {
                continue;
            }
            if entry & LINK == 0 {
                self.drive(entry, Due::Socket(polled.fd), now, out);
            } else {
                self.links.drive(entry & !LINK, now);
            }
        }
        self.wake_linked(now, out);
    }

    /// Ends the tries whose time is up, runs the timers of the links in use, and asks the next
    /// upstreams.
    pub fn on_tick(&mut self, now: Instant, out: &mut Vec<Completion>) {
        out.append(&mut self.done);
        self.links.on_tick(now);
        for slot in 0..self.exchanges.len() {
            let due = self.exchanges[slot].as_ref().is_some_and(|exchange| {
                exchange
                    .attempts
                    .iter()
                    .any(|attempt| attempt.wake_by() <= now)
            });
            if due {
                self.drive(slot, Due::Time, now, out);
            }
        }
        self.wake_linked(now, out);
    }

    /// Time until the nearest try runs out or a link has something to do, for the caller's poll
    /// timeout.
    pub fn next_deadline_in(&self, now: Instant) -> Option<Duration> {
        if !self.done.is_empty() || self.links.has_woken() {
            return Some(Duration::ZERO);
        }
        self.exchanges
            .iter()
            .flatten()
            .flat_map(|exchange| &exchange.attempts)
            .map(Attempt::wake_by)
            .chain(self.links.next_wake())
            .min()
            .map(|at| at.saturating_duration_since(now))
    }

    /// Drives the exchanges something happened to on their links, then drops the links the next
    /// query could not use.
    fn wake_linked(&mut self, now: Instant, out: &mut Vec<Completion>) {
        while let Some(slot) = self.links.next_woken() {
            self.drive(slot, Due::Link, now, out);
        }
        self.links.sweep();
    }

    /// Moves the `due` tries of exchange `slot` on. Asks the next upstreams once the batch is over,
    /// and ends the exchange once an answer is final or no upstream is left.
    fn drive(&mut self, slot: usize, due: Due, now: Instant, out: &mut Vec<Completion>) {
        let Some(exchange) = self.exchanges[slot].as_mut() else {
            return;
        };
        let mut position = 0;
        while position < exchange.attempts.len() {
            let attempt = &mut exchange.attempts[position];
            let Some(result) = attempt
                .is_due(due, now)
                .then(|| attempt.advance(&exchange.ask, &mut self.links, now))
                .flatten()
            else {
                position += 1;
                continue;
            };
            let attempt = exchange.attempts.swap_remove(position);
            let upstream = attempt.upstream;
            let elapsed = now.saturating_duration_since(attempt.started);
            attempt.close(&result, &mut self.links, now);
            let ask = &exchange.ask;
            if let Some(answer) =
                exchange
                    .walk
                    .settle(&ask.forwarder, upstream, elapsed, result, &ask.request)
            {
                self.finish(slot, Ended::Answer(answer, upstream), now, out);
                return;
            }
        }
        if !exchange.attempts.is_empty() {
            return;
        }
        match exchange.ask_next(&mut self.links, now) {
            Next::Asking => {}
            Next::Over => self.finish(slot, Ended::Over, now, out),
            Next::Elsewhere => self.finish(slot, Ended::Elsewhere, now, out),
        }
    }

    /// Ends exchange `slot` for every query that asked. Tries still out are given up.
    fn finish(&mut self, slot: usize, ended: Ended, now: Instant, out: &mut Vec<Completion>) {
        let Some(exchange) = self.exchanges[slot].take() else {
            return;
        };
        self.free.push(slot);
        if self.asking.get(&exchange.key) == Some(&slot) {
            self.asking.remove(&exchange.key);
        }
        for attempt in exchange.attempts {
            attempt.close(&Err(ForwardError::Timeout), &mut self.links, now);
        }
        match ended {
            Ended::Answer(answer, upstream) => {
                deliver(exchange.tokens, Ok((answer, upstream)), out)
            }
            Ended::Over => deliver(exchange.tokens, exchange.walk.finish(), out),
            Ended::Elsewhere => out.extend(exchange.tokens.into_iter().map(Completion::Retry)),
        }
    }
}

impl Exchange {
    /// Asks the walk's next batch, skipping upstreams that could not be asked.
    fn ask_next(&mut self, links: &mut Links, now: Instant) -> Next {
        let batch = self.ask.forwarder.batch();
        while let Some((positions, timeout)) = self.walk.take(batch, batch) {
            let deadline = now.checked_add(timeout).unwrap_or(now);
            for position in positions {
                let upstream = self.walk.upstream(position);
                match Attempt::start(&self.ask, upstream, deadline, links, now) {
                    Ok(attempt) => self.attempts.push(attempt),
                    // A failure is never final, so it only moves the walk on.
                    Err(NotAsked::Failed(error)) => {
                        let _ = self.walk.settle(
                            &self.ask.forwarder,
                            upstream,
                            Duration::ZERO,
                            Err(error),
                            &self.ask.request,
                        );
                    }
                    Err(NotAsked::Elsewhere) => return Next::Elsewhere,
                }
            }
            if !self.attempts.is_empty() {
                return Next::Asking;
            }
        }
        Next::Over
    }
}

impl Attempt {
    fn start(
        ask: &Ask,
        upstream: usize,
        deadline: Instant,
        links: &mut Links,
        now: Instant,
    ) -> Result<Self, NotAsked> {
        let server = &ask.forwarder.upstreams()[upstream];
        let Endpoint::Direct(to) = server.endpoint else {
            return Err(ForwardError::NoUpstream.into());
        };
        let query = &ask.query;
        let io = match server.transport {
            Transport::Udp => {
                let bind = outgoing_bind(to);
                let socket = take_pooled_udp_socket(bind, true).map_err(io_err)?;
                if let Err(error) = socket.sock.send_to(&query.wire, to) {
                    discard_pooled_udp_socket(bind, socket);
                    return Err(io_err(error).into());
                }
                Io::Udp { socket, bind }
            }
            Transport::Tcp => Io::Tcp(TcpExchange::start(to, &query.wire, query.id, deadline)?),
            _ => Io::Link(LinkTry::start(server, ask, deadline, links, now)?),
        };
        Ok(Attempt {
            upstream,
            to,
            started: now,
            deadline,
            io,
        })
    }

    /// The socket to poll and what for; None on a link, whose own socket is polled.
    fn polled(&self) -> Option<(RawFd, Interest)> {
        match &self.io {
            Io::Udp { socket, .. } => Some((socket.sock.as_raw_fd(), Interest::Read)),
            Io::Tcp(tcp) => Some((tcp.stream().as_raw_fd(), tcp.interest())),
            Io::Link(_) => None,
        }
    }

    fn is_due(&self, due: Due, now: Instant) -> bool {
        match due {
            Due::Socket(fd) => self.polled().is_some_and(|(polled, _)| polled == fd),
            Due::Link => matches!(self.io, Io::Link(_)),
            Due::Time => self.wake_by() <= now,
        }
    }

    /// When `advance` has something to do even if the socket stays quiet.
    fn wake_by(&self) -> Instant {
        match &self.io {
            Io::Udp { .. } => self.deadline,
            Io::Tcp(tcp) => tcp.wake_by(),
            Io::Link(link) => link.wake_by(self.deadline),
        }
    }

    /// Does what the socket allows without waiting. Some once this upstream's try is over.
    fn advance(
        &mut self,
        ask: &Ask,
        links: &mut Links,
        now: Instant,
    ) -> Option<Result<Message, ForwardError>> {
        let (request, query) = (&ask.request, &ask.query);
        let answer = match &mut self.io {
            Io::Tcp(tcp) => return tcp.advance(request),
            Io::Link(link) => {
                let upstream = &ask.forwarder.upstreams()[self.upstream];
                return link.advance(upstream, ask, self.deadline, links, now);
            }
            Io::Udp { socket, .. } => match read_answer(&socket.sock, self.to, request, query.id) {
                Some(Ok(answer)) => answer,
                Some(Err(error)) => return Some(Err(error)),
                None if now < self.deadline => return None,
                None => return Some(Err(ForwardError::Timeout)),
            },
        };
        if !answer.header.truncated {
            return Some(Ok(answer));
        }
        // Asked again over TCP within this try's time. The UDP socket got the answer it waited for,
        // so it goes back to the pool.
        let tcp = match TcpExchange::start(self.to, &query.wire, query.id, self.deadline) {
            Ok(tcp) => tcp,
            Err(error) => return Some(Err(error)),
        };
        if let Io::Udp { socket, bind } = std::mem::replace(&mut self.io, Io::Tcp(tcp)) {
            return_pooled_udp_socket(bind, socket);
        }
        self.advance(ask, links, now)
    }

    /// A UDP socket goes back to the pool only after the answer it waited for: a port that saw a
    /// failed or spoofed exchange should not send the next query. A TCP connection is kept only
    /// after an answer read in full. A query still waiting on a link stops waiting.
    fn close(self, result: &Result<Message, ForwardError>, links: &mut Links, now: Instant) {
        match self.io {
            Io::Udp { socket, bind } if result.is_ok() => return_pooled_udp_socket(bind, socket),
            Io::Udp { socket, bind } => discard_pooled_udp_socket(bind, socket),
            Io::Tcp(tcp) => tcp.close(result),
            Io::Link(mut link) => link.leave(links, now),
        }
    }
}

/// The next datagram, when it comes from `to` and answers the query; None when none has arrived
/// or it does not. One datagram per call, so a flood of forged ones at this port cannot keep the
/// thread from the other sockets; poll reports the socket again while more wait.
fn read_answer(
    socket: &UdpSocket,
    to: SocketAddr,
    request: &Message,
    id: u16,
) -> Option<Result<Message, ForwardError>> {
    UDP_RECV_BUFFER.with(|buffer| {
        let mut buffer = buffer.borrow_mut();
        match socket.recv_from(&mut buffer) {
            Ok((n, from)) if from == to => {
                let answer = Message::parse_udp_reply(&buffer[..n])?;
                validate_response(request, &answer, Some(id))
                    .is_ok()
                    .then_some(Ok(answer))
            }
            Ok(_) => None,
            Err(error)
                if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
            {
                None
            }
            Err(error) => Some(Err(io_err(error))),
        }
    })
}

/// Hands `outcome`, an answer and the upstream that gave it, to every query in `tokens`.
fn deliver(
    tokens: Vec<Token>,
    outcome: Result<(Message, usize), ForwardError>,
    out: &mut Vec<Completion>,
) {
    let Some((&last, others)) = tokens.split_last() else {
        return;
    };
    for &token in others {
        out.push(match &outcome {
            Ok((answer, upstream)) => Completion::Answer(token, answer.clone(), *upstream),
            Err(error) => Completion::Fail(token, error.clone()),
        });
    }
    out.push(match outcome {
        Ok((answer, upstream)) => Completion::Answer(last, answer, upstream),
        Err(error) => Completion::Fail(last, error),
    });
}

#[cfg(test)]
mod tests;
