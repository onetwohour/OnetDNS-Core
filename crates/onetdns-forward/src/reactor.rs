//! Event-driven forwarding: one thread keeps many queries to upstream servers in flight, where the
//! blocking path holds a thread per query. It asks in plain DNS, over UDP and over TCP for an
//! answer that came back truncated; a forwarder with any other upstream stays on the blocking path.
//! Which upstream to ask, how long to wait and what an answer means come from the `Walk` the
//! blocking path drives too.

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

/// Identifies a submitted query. The caller picks it and gets it back in the completion.
pub type Token = u64;

pub enum Completion {
    /// The answer, with the index of the upstream that gave it among the forwarder's upstreams when
    /// the answer is final.
    Answer(Token, Message, Option<usize>),

    Fail(Token, ForwardError),
}

pub enum Submit {
    /// Asked upstream, or joined an identical query already in flight.
    Accepted,

    /// The forwarder has an upstream this reactor does not ask, or the query cannot be sent.
    Rejected,
}

/// One event-driven lane of forwarding, one per thread. It takes no locks.
#[derive(Default)]
pub struct ForwardReactor {
    exchanges: Vec<Option<Exchange>>,
    free: Vec<usize>,
    /// Identical queries in flight, to the exchange that asks for all of them.
    asking: HashMap<Key, usize>,
    /// Ended as they were submitted, when no upstream could be asked; handed out with the next pump
    /// or tick.
    done: Vec<Completion>,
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
    forwarder: Arc<Forwarder>,
    request: Message,
    query: UpstreamQuery,
    walk: Walk,
    key: Key,
    /// The query that started it, then those that joined.
    tokens: Vec<Token>,
    /// The batch being asked: one upstream, or several under the parallel strategy.
    attempts: Vec<Attempt>,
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
}

impl ForwardReactor {
    /// Queries in flight, counting identical ones once.
    pub fn live(&self) -> usize {
        self.exchanges.len() - self.free.len()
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
        if !forwarder.plain_dns_only() || forwarder.upstreams().is_empty() {
            return Submit::Rejected;
        }
        let Some(key) = Key::of(request) else {
            return Submit::Rejected;
        };
        if let Some(exchange) = self
            .asking
            .get(&key)
            .and_then(|&index| self.exchanges[index].as_mut())
            .filter(|exchange| Arc::ptr_eq(&exchange.forwarder, forwarder))
        {
            exchange.tokens.push(token);
            return Submit::Accepted;
        }
        let Ok(query) = UpstreamQuery::of(request) else {
            return Submit::Rejected;
        };
        let mut exchange = Exchange {
            walk: Walk::start(forwarder),
            forwarder: forwarder.clone(),
            request: request.clone(),
            query,
            key,
            tokens: vec![token],
            attempts: Vec::new(),
        };
        if !exchange.ask_next(now) {
            deliver(
                exchange.tokens,
                exchange.walk.finish(),
                None,
                &mut self.done,
            );
            return Submit::Accepted;
        }
        let key = exchange.key.clone();
        let index = match self.free.pop() {
            Some(index) => {
                self.exchanges[index] = Some(exchange);
                index
            }
            None => {
                self.exchanges.push(Some(exchange));
                self.exchanges.len() - 1
            }
        };
        self.asking.insert(key, index);
        Submit::Accepted
    }

    /// The sockets of every upstream being asked, for the caller to poll in one call. Each `map`
    /// value is the index of the exchange the socket belongs to.
    pub fn collect_pollfds(&self, fds: &mut Vec<libc::pollfd>, map: &mut Vec<usize>) {
        for (index, exchange) in self.exchanges.iter().enumerate() {
            for attempt in exchange.iter().flat_map(|exchange| &exchange.attempts) {
                fds.push(libc::pollfd {
                    fd: attempt.fd(),
                    events: match attempt.interest() {
                        Interest::Read => libc::POLLIN,
                        Interest::Write => libc::POLLOUT,
                    },
                    revents: 0,
                });
                map.push(index);
            }
        }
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
        for (polled, &index) in fds[base..].iter().zip(map) {
            if polled.revents != 0 {
                self.drive(index, Some(polled.fd), now, out);
            }
        }
    }

    /// Ends the tries whose time is up and asks the next upstreams for them.
    pub fn on_tick(&mut self, now: Instant, out: &mut Vec<Completion>) {
        out.append(&mut self.done);
        for index in 0..self.exchanges.len() {
            let due = self.exchanges[index].as_ref().is_some_and(|exchange| {
                exchange
                    .attempts
                    .iter()
                    .any(|attempt| attempt.wake_by() <= now)
            });
            if due {
                self.drive(index, None, now, out);
            }
        }
    }

    /// Time until the nearest try runs out, for the caller's poll timeout.
    pub fn next_deadline_in(&self, now: Instant) -> Option<Duration> {
        if !self.done.is_empty() {
            return Some(Duration::ZERO);
        }
        self.exchanges
            .iter()
            .flatten()
            .flat_map(|exchange| &exchange.attempts)
            .map(Attempt::wake_by)
            .min()
            .map(|at| at.saturating_duration_since(now))
    }

    /// Moves exchange `index` on: the try on `fd` when its socket is ready, otherwise every try
    /// whose time is up. Asks the next upstreams once the batch is over, and ends the exchange once
    /// an answer is final or no upstream is left.
    fn drive(&mut self, index: usize, fd: Option<RawFd>, now: Instant, out: &mut Vec<Completion>) {
        let Some(exchange) = self.exchanges[index].as_mut() else {
            return;
        };
        let mut position = 0;
        while position < exchange.attempts.len() {
            let attempt = &mut exchange.attempts[position];
            let due = match fd {
                Some(fd) => attempt.fd() == fd,
                None => attempt.wake_by() <= now,
            };
            let Some(result) = due
                .then(|| attempt.advance(&exchange.query, &exchange.request, now))
                .flatten()
            else {
                position += 1;
                continue;
            };
            let attempt = exchange.attempts.swap_remove(position);
            let upstream = attempt.upstream;
            let elapsed = now.saturating_duration_since(attempt.started);
            attempt.close(&result);
            let request = &exchange.request;
            if let Some(answer) =
                exchange
                    .walk
                    .settle(&exchange.forwarder, upstream, elapsed, result, request)
            {
                self.finish(index, Ok(answer), Some(upstream), out);
                return;
            }
        }
        if exchange.attempts.is_empty() && !exchange.ask_next(now) {
            self.finish(index, Err(ForwardError::Timeout), None, out);
        }
    }

    /// Ends exchange `index` for every query that asked: with `answer` when it is final, otherwise
    /// with the walk's outcome. Tries still out are given up.
    fn finish(
        &mut self,
        index: usize,
        answer: Result<Message, ForwardError>,
        upstream: Option<usize>,
        out: &mut Vec<Completion>,
    ) {
        let Some(exchange) = self.exchanges[index].take() else {
            return;
        };
        self.free.push(index);
        if self.asking.get(&exchange.key) == Some(&index) {
            self.asking.remove(&exchange.key);
        }
        for attempt in exchange.attempts {
            attempt.close(&Err(ForwardError::Timeout));
        }
        let outcome = match answer {
            Ok(answer) => Ok(answer),
            Err(_) => exchange.walk.finish(),
        };
        deliver(exchange.tokens, outcome, upstream, out);
    }
}

impl Exchange {
    /// Asks the walk's next batch, skipping upstreams that could not be asked. False once none is
    /// left or no time is.
    fn ask_next(&mut self, now: Instant) -> bool {
        let batch = self.forwarder.batch();
        while let Some((positions, timeout)) = self.walk.take(batch, batch) {
            let deadline = now.checked_add(timeout).unwrap_or(now);
            for position in positions {
                let upstream = self.walk.upstream(position);
                match Attempt::start(&self.forwarder, upstream, &self.query, deadline, now) {
                    Ok(attempt) => self.attempts.push(attempt),
                    // A failure is never final, so it only moves the walk on.
                    Err(error) => {
                        let _ = self.walk.settle(
                            &self.forwarder,
                            upstream,
                            Duration::ZERO,
                            Err(error),
                            &self.request,
                        );
                    }
                }
            }
            if !self.attempts.is_empty() {
                return true;
            }
        }
        false
    }
}

impl Attempt {
    fn start(
        forwarder: &Forwarder,
        upstream: usize,
        query: &UpstreamQuery,
        deadline: Instant,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let server = &forwarder.upstreams()[upstream];
        let Endpoint::Direct(to) = server.endpoint else {
            return Err(ForwardError::NoUpstream);
        };
        let io = match server.transport {
            Transport::Udp => {
                let bind = outgoing_bind(to);
                let socket = take_pooled_udp_socket(bind, true).map_err(io_err)?;
                if let Err(error) = socket.sock.send_to(&query.wire, to) {
                    discard_pooled_udp_socket(bind, socket);
                    return Err(io_err(error));
                }
                Io::Udp { socket, bind }
            }
            Transport::Tcp => Io::Tcp(TcpExchange::start(to, &query.wire, query.id, deadline)?),
            _ => return Err(ForwardError::NoUpstream),
        };
        Ok(Attempt {
            upstream,
            to,
            started: now,
            deadline,
            io,
        })
    }

    fn fd(&self) -> RawFd {
        match &self.io {
            Io::Udp { socket, .. } => socket.sock.as_raw_fd(),
            Io::Tcp(tcp) => tcp.stream().as_raw_fd(),
        }
    }

    fn interest(&self) -> Interest {
        match &self.io {
            Io::Udp { .. } => Interest::Read,
            Io::Tcp(tcp) => tcp.interest(),
        }
    }

    /// When `advance` has something to do even if the socket stays quiet.
    fn wake_by(&self) -> Instant {
        match &self.io {
            Io::Udp { .. } => self.deadline,
            Io::Tcp(tcp) => tcp.wake_by(),
        }
    }

    /// Does what the socket allows without waiting. Some once this upstream's try is over.
    fn advance(
        &mut self,
        query: &UpstreamQuery,
        request: &Message,
        now: Instant,
    ) -> Option<Result<Message, ForwardError>> {
        let answer = match &mut self.io {
            Io::Tcp(tcp) => return tcp.advance(request),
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
        self.advance(query, request, now)
    }

    /// A UDP socket goes back to the pool only after the answer it waited for: a port that saw a
    /// failed or spoofed exchange should not send the next query. A TCP connection is kept only
    /// after an answer read in full.
    fn close(self, result: &Result<Message, ForwardError>) {
        match self.io {
            Io::Udp { socket, bind } if result.is_ok() => return_pooled_udp_socket(bind, socket),
            Io::Udp { socket, bind } => discard_pooled_udp_socket(bind, socket),
            Io::Tcp(tcp) => tcp.close(result),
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

/// Hands `outcome` to every query in `tokens`.
fn deliver(
    tokens: Vec<Token>,
    outcome: Result<Message, ForwardError>,
    upstream: Option<usize>,
    out: &mut Vec<Completion>,
) {
    let Some((&last, others)) = tokens.split_last() else {
        return;
    };
    for &token in others {
        out.push(match &outcome {
            Ok(answer) => Completion::Answer(token, answer.clone(), upstream),
            Err(error) => Completion::Fail(token, error.clone()),
        });
    }
    out.push(match outcome {
        Ok(answer) => Completion::Answer(last, answer, upstream),
        Err(error) => Completion::Fail(last, error),
    });
}

#[cfg(test)]
mod tests;
