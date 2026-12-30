//! Event-driven forwarding: one thread keeps many queries to upstream servers in flight, where the
//! blocking path holds a thread per query. It asks in plain DNS, over UDP and over TCP for an
//! answer that came back truncated, and in DoT, DoH, DoQ and DoH3, where the queries to one server
//! share a connection; a forwarder with any other upstream stays on the blocking path. Which
//! upstream to ask, how long to wait and what an answer means come from the `Walk` the blocking
//! path drives too.

mod link;

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::poll::{handle, Handle, Poller, Ready, Watch};
use onetdns_core::timers::Timers;
use onetdns_core::upstream::{self, Udp, UdpSockets};
use onetdns_proto::Message;

use crate::connect::outgoing_bind;
use crate::deadline::Resend;
use crate::forwarder::{Forwarder, UpstreamQuery, Walk};
use crate::tcp_query::TcpExchange;
use crate::upstream::{Endpoint, Transport};
use crate::{validate_response, ForwardError};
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

    Full,

    /// Only the blocking path can ask the forwarder's upstreams now, or the query cannot be sent.
    Rejected,
}

/// One event-driven lane of forwarding, one per thread. It takes no lock per query.
pub struct ForwardReactor<'a> {
    /// Upstream sockets it may hold at once.
    share: usize,
    exchanges: Vec<Option<Exchange>>,
    free: Vec<usize>,
    /// Identical queries in flight, to the exchange that asks for all of them.
    asking: HashMap<Key, usize>,
    timers: Timers,
    /// Queries that ended, for the caller to take.
    pub done: Vec<Completion>,
    sockets: Sockets<'a>,
}

/// What the exchanges ask through.
struct Sockets<'a> {
    udp: UdpSockets<'a>,
    /// Connections to the DoT, DoH, DoQ and DoH3 upstreams, shared by every exchange.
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
    /// The exchange's slot, which tags its sockets and by which a link wakes it.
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
    Udp(Udp, Resend),
    /// Asked again after a truncated answer, or the upstream speaks only TCP.
    Tcp(TcpExchange, Watch),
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

impl<'a> ForwardReactor<'a> {
    pub fn new(poller: &'a Poller) -> Self {
        Self {
            share: upstream::limit(),
            exchanges: Vec::new(),
            free: Vec::new(),
            asking: HashMap::new(),
            timers: Timers::default(),
            done: Vec::new(),
            sockets: Sockets {
                udp: UdpSockets::new(poller),
                links: Links::default(),
            },
        }
    }

    /// Queries in flight, counting identical ones once.
    fn live(&self) -> usize {
        self.exchanges.len() - self.free.len()
    }

    /// Whether another query to `forwarder` fits: an exchange holds a socket for each upstream it
    /// asks at once. One always fits, or a share below that would never resolve anything.
    pub fn has_capacity(&self, forwarder: &Forwarder) -> bool {
        let live = self.live();
        live == 0 || (live + 1).saturating_mul(forwarder.batch()) <= self.share
    }

    /// For a caller whose share of sockets changes; queries already over it run to the end.
    pub fn set_sockets(&mut self, sockets: usize) {
        self.share = sockets;
    }

    /// To be called as each exchange starts or ends.
    fn fit_spares(&mut self, forwarder: &Forwarder) {
        let in_use = self.live().saturating_mul(forwarder.batch());
        self.sockets.udp.fit(in_use);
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
        if !self.has_capacity(forwarder) {
            return Submit::Full;
        }
        let Ok(query) = UpstreamQuery::of(request) else {
            return Submit::Rejected;
        };
        let slot = self.free.pop().unwrap_or_else(|| {
            self.exchanges.push(None);
            self.exchanges.len() - 1
        });
        self.fit_spares(forwarder);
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
        let submitted = match exchange.ask_next(&mut self.sockets, now) {
            Next::Asking => {
                self.asking.insert(exchange.key.clone(), slot);
                self.timers.arm(slot, exchange.wake_by());
                self.exchanges[slot] = Some(exchange);
                Submit::Accepted
            }
            Next::Over => {
                self.free.push(slot);
                self.deliver(exchange.tokens, exchange.walk.finish());
                Submit::Accepted
            }
            Next::Elsewhere => {
                self.free.push(slot);
                for attempt in exchange.attempts {
                    attempt.close(&Err(ForwardError::Timeout), &mut self.sockets, now);
                }
                Submit::Rejected
            }
        };
        self.sockets.settle_links();
        submitted
    }

    /// `ready` is what the poller found. An event may be stale, its exchange over or its descriptor
    /// reused; every read is non-blocking and checked, so it costs one empty read.
    pub fn advance(&mut self, ready: &[Ready], now: Instant) {
        for event in ready {
            let slot = event.tag as usize;
            if event.tag & LINK != 0 {
                let link = (event.tag & !LINK) as usize;
                self.sockets.links.drive(link, now);
            } else if self.waits_on(slot, event.socket) {
                self.drive(slot, Some(event.socket), now);
            } else {
                self.sockets.udp.close_spare(event.socket);
            }
        }
        self.sockets.links.on_tick(now);
        while let Some(slot) = self.timers.due(now) {
            self.drive(slot, None, now);
        }
        // Settling can fail a link, and that wakes the exchanges on it.
        loop {
            while let Some(slot) = self.sockets.links.next_woken() {
                self.drive(slot, None, now);
            }
            self.sockets.settle_links();
            if !self.sockets.links.has_woken() {
                return;
            }
        }
    }

    fn waits_on(&self, slot: usize, socket: Handle) -> bool {
        let exchange = self.exchanges.get(slot).and_then(Option::as_ref);
        exchange.is_some_and(|exchange| {
            let mut tries = exchange.attempts.iter();
            tries.any(|attempt| attempt.waits_on(socket))
        })
    }

    /// When to call `advance` again though the poller finds nothing ready. What a submit left to do
    /// is not counted: the caller advances after its submits, before it waits.
    pub fn next_wake(&self) -> Option<Instant> {
        let link = self.sockets.links.next_wake();
        self.timers.next_due().into_iter().chain(link).min()
    }

    /// Moves on the try whose `socket` is ready, or without one those on a link and those whose
    /// time is up.
    fn drive(&mut self, slot: usize, socket: Option<Handle>, now: Instant) {
        let Some(exchange) = self.exchanges.get_mut(slot).and_then(Option::as_mut) else {
            return;
        };
        let mut position = 0;
        while position < exchange.attempts.len() {
            let attempt = &mut exchange.attempts[position];
            let Some(result) = attempt
                .is_due(socket, now)
                .then(|| attempt.advance(&exchange.ask, &mut self.sockets, now))
                .flatten()
            else {
                position += 1;
                continue;
            };
            let ended = exchange.attempts.swap_remove(position);
            let (upstream, started) = (ended.upstream, ended.started);
            let ask = &exchange.ask;
            let result = match result {
                Ok(cut_short) if cut_short.header.truncated && ended.is_over_udp() => {
                    match ended.over_tcp(ask, &mut self.sockets) {
                        Ok(attempt) => {
                            exchange.attempts.push(attempt);
                            continue;
                        }
                        Err(error) => Err(error),
                    }
                }
                result => {
                    ended.close(&result, &mut self.sockets, now);
                    result
                }
            };
            let elapsed = now.saturating_duration_since(started);
            if let Some(answer) =
                exchange
                    .walk
                    .settle(&ask.forwarder, upstream, elapsed, result, &ask.request)
            {
                self.finish(slot, Ended::Answer(answer, upstream), now);
                return;
            }
        }
        if exchange.attempts.is_empty() {
            match exchange.ask_next(&mut self.sockets, now) {
                Next::Asking => {}
                Next::Over => return self.finish(slot, Ended::Over, now),
                Next::Elsewhere => return self.finish(slot, Ended::Elsewhere, now),
            }
        }
        self.timers.arm(slot, exchange.wake_by());
    }

    /// Ends exchange `slot` for every query that asked. Tries still out are given up.
    fn finish(&mut self, slot: usize, ended: Ended, now: Instant) {
        let Some(exchange) = self.exchanges[slot].take() else {
            return;
        };
        self.free.push(slot);
        if self.asking.get(&exchange.key) == Some(&slot) {
            self.asking.remove(&exchange.key);
        }
        for attempt in exchange.attempts {
            attempt.close(&Err(ForwardError::Timeout), &mut self.sockets, now);
        }
        self.fit_spares(&exchange.ask.forwarder);
        let outcome = match ended {
            Ended::Answer(answer, upstream) => Ok((answer, upstream)),
            Ended::Over => exchange.walk.finish(),
            Ended::Elsewhere => {
                let tokens = exchange.tokens.into_iter();
                return self.done.extend(tokens.map(Completion::Retry));
            }
        };
        self.deliver(exchange.tokens, outcome);
    }

    /// Hands `outcome`, an answer and the upstream that gave it, to every query in `tokens`.
    fn deliver(&mut self, tokens: Vec<Token>, outcome: Result<(Message, usize), ForwardError>) {
        let Some((&last, others)) = tokens.split_last() else {
            return;
        };
        self.done.extend(others.iter().map(|&token| match &outcome {
            Ok((answer, upstream)) => Completion::Answer(token, answer.clone(), *upstream),
            Err(error) => Completion::Fail(token, error.clone()),
        }));
        self.done.push(match outcome {
            Ok((answer, upstream)) => Completion::Answer(last, answer, upstream),
            Err(error) => Completion::Fail(last, error),
        });
    }
}

impl Sockets<'_> {
    fn settle_links(&mut self) {
        self.links.settle(self.udp.poller);
    }
}

impl Exchange {
    /// Asks the walk's next batch, skipping upstreams that could not be asked.
    fn ask_next(&mut self, sockets: &mut Sockets, now: Instant) -> Next {
        let batch = self.ask.forwarder.batch();
        while let Some((positions, timeout)) = self.walk.take(batch, batch) {
            let deadline = now.checked_add(timeout).unwrap_or(now);
            for position in positions {
                let upstream = self.walk.upstream(&self.ask.forwarder, position);
                match Attempt::start(&self.ask, upstream, deadline, sockets, now) {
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

    fn wake_by(&self) -> Instant {
        let tries = self.attempts.iter().map(Attempt::wake_by);
        tries.min().expect("an exchange in flight has a try")
    }
}

impl Io {
    fn udp(
        ask: &Ask,
        to: SocketAddr,
        sockets: &mut UdpSockets,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let udp = sockets.open(outgoing_bind(to), ask.tag())?;
        udp.send_to(&ask.query.wire, to)?;
        Ok(Io::Udp(udp, Resend::new(None, now)))
    }

    fn tcp(
        ask: &Ask,
        to: SocketAddr,
        deadline: Instant,
        poller: &Poller,
    ) -> Result<Self, ForwardError> {
        let tcp = TcpExchange::start(to, &ask.query.wire, ask.query.id, deadline)?;
        let mut watch = Watch::default();
        watch.follow(poller, tcp.stream(), tcp.interest(), ask.tag())?;
        Ok(Io::Tcp(tcp, watch))
    }
}

impl Ask {
    fn tag(&self) -> u32 {
        self.slot as u32
    }
}

impl Attempt {
    fn start(
        ask: &Ask,
        upstream: usize,
        deadline: Instant,
        sockets: &mut Sockets,
        now: Instant,
    ) -> Result<Self, NotAsked> {
        let server = &ask.forwarder.upstreams()[upstream];
        let Endpoint::Direct(to) = server.endpoint else {
            return Err(ForwardError::NoUpstream.into());
        };
        let io = match server.transport {
            Transport::Udp => Io::udp(ask, to, &mut sockets.udp, now)?,
            Transport::Tcp => Io::tcp(ask, to, deadline, sockets.udp.poller)?,
            _ => {
                let links = &mut sockets.links;
                Io::Link(LinkTry::start(server, ask, deadline, links, now)?)
            }
        };
        Ok(Attempt {
            upstream,
            to,
            started: now,
            deadline,
            io,
        })
    }

    fn is_due(&self, ready: Option<Handle>, now: Instant) -> bool {
        match (ready, &self.io) {
            (Some(ready), _) => self.waits_on(ready),
            (None, Io::Link(_)) => true,
            (None, _) => self.wake_by() <= now,
        }
    }

    fn is_over_udp(&self) -> bool {
        matches!(self.io, Io::Udp(..))
    }

    fn waits_on(&self, socket: Handle) -> bool {
        match &self.io {
            Io::Udp(udp, _) => handle(&**udp) == socket,
            Io::Tcp(tcp, _) => handle(tcp.stream()) == socket,
            Io::Link(_) => false,
        }
    }

    /// When `advance` has something to do even if the socket stays quiet.
    fn wake_by(&self) -> Instant {
        match &self.io {
            Io::Udp(_, resend) => resend.at().min(self.deadline),
            Io::Tcp(tcp, _) => tcp.wake_by(),
            Io::Link(link) => link.wake_by(self.deadline),
        }
    }

    /// Does what the socket allows without waiting. Some once this upstream's try is over.
    fn advance(
        &mut self,
        ask: &Ask,
        sockets: &mut Sockets,
        now: Instant,
    ) -> Option<Result<Message, ForwardError>> {
        match &mut self.io {
            Io::Udp(udp, resend) => match read_answer(udp, self.to, &ask.request, ask.query.id) {
                None if self.deadline <= now => Some(Err(ForwardError::Timeout)),
                None if resend.due(now) => {
                    let sent = udp.send_to(&ask.query.wire, self.to);
                    sent.err().map(|error| Err(ForwardError::from(error)))
                }
                answer => answer,
            },
            Io::Tcp(tcp, watch) => tcp.advance(&ask.request).or_else(|| {
                let poller = sockets.udp.poller;
                let followed = watch.follow(poller, tcp.stream(), tcp.interest(), ask.tag());
                followed.err().map(|error| Err(ForwardError::from(error)))
            }),
            Io::Link(link) => {
                let upstream = &ask.forwarder.upstreams()[self.upstream];
                link.advance(upstream, ask, self.deadline, &mut sockets.links, now)
            }
        }
    }

    /// Asks the same upstream over TCP, within this try's time. The UDP socket goes first: it may
    /// hold the last place for one.
    fn over_tcp(self, ask: &Ask, sockets: &mut Sockets) -> Result<Self, ForwardError> {
        if let Io::Udp(udp, _) = self.io {
            sockets.udp.close(udp);
        }
        let io = Io::tcp(ask, self.to, self.deadline, sockets.udp.poller)?;
        Ok(Attempt { io, ..self })
    }

    /// A TCP connection is kept only after an answer read in full. A query still waiting on a link
    /// stops waiting.
    fn close(self, result: &Result<Message, ForwardError>, sockets: &mut Sockets, now: Instant) {
        match self.io {
            Io::Udp(udp, _) => sockets.udp.close(udp),
            Io::Tcp(tcp, mut watch) => {
                // Another thread may take a kept connection, and its events must not come here.
                if result.is_ok() && watch.end(sockets.udp.poller, tcp.stream()).is_ok() {
                    tcp.keep();
                }
            }
            Io::Link(mut link) => link.leave(&mut sockets.links, now),
        }
    }
}

/// The next datagram, when it comes from `to` and answers the query; None when none has arrived
/// or it does not. One datagram per call, so a flood of forged ones at this port cannot keep the
/// thread from the other sockets; the poller reports the socket again while more wait.
fn read_answer(
    udp: &Udp,
    to: SocketAddr,
    request: &Message,
    id: u16,
) -> Option<Result<Message, ForwardError>> {
    let received = onetdns_core::udp::receive(udp, |bytes, from| {
        let answer = (from == to).then(|| Message::parse_udp_reply(bytes));
        answer
            .flatten()
            .filter(|answer| validate_response(request, answer, Some(id)).is_ok())
    });
    match received {
        Ok(answer) => answer.map(Ok),
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
            None
        }
        Err(error) => Some(Err(ForwardError::from(error))),
    }
}

#[cfg(test)]
#[path = "../tests/unit/reactor.rs"]
mod tests;
