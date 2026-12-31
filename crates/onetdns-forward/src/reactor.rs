mod link;

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::poll::{handle, Handle, Poller, Ready};
use onetdns_core::timers::Timers;
use onetdns_core::upstream::{self, Udp, UdpSockets};
use onetdns_proto::Message;

use crate::connect::outgoing_bind;
use crate::deadline::Resend;
use crate::exchange::{ConnectionExchange, Path};
use crate::forwarder::{Forwarder, UpstreamQuery, Walk};
use crate::upstream::{Endpoint, Transport};
use crate::{validate_response, ForwardError};
use link::{LinkTry, Links, LINK};

pub type Token = u64;

pub enum Completion {
    Answer(Token, Message, usize),

    Fail(Token, ForwardError),
}

pub enum Submit {
    Accepted,

    Merged,

    Full,

    Rejected,
}

pub struct ForwardReactor<'a> {
    left: fn() -> usize,
    exchanges: Vec<Option<Box<Exchange>>>,
    free: Vec<usize>,
    asking: HashMap<Key, usize>,
    timers: Timers,
    pub done: Vec<Completion>,
    sockets: Sockets<'a>,
}

struct Sockets<'a> {
    udp: UdpSockets<'a>,
    links: Links,
}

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

struct Exchange {
    ask: Ask,
    walk: Walk,
    key: Key,
    first: Token,
    joined: Vec<Token>,
    attempts: Vec<Attempt>,
}

struct Ask {
    forwarder: Arc<Forwarder>,
    request: Message,
    query: UpstreamQuery,
    slot: usize,
}

struct Attempt {
    upstream: usize,
    to: SocketAddr,
    started: Instant,
    deadline: Instant,
    io: Io,
}

enum Io {
    Udp(Udp, Resend),
    Tcp(Box<ConnectionExchange>),
    Link(LinkTry),
}

impl<'a> ForwardReactor<'a> {
    pub fn new(poller: &'a Poller) -> Self {
        Self {
            left: upstream::left,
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

    fn live(&self) -> usize {
        self.exchanges.len() - self.free.len()
    }

    /// One always fits, or with few sockets left nothing would ever resolve.
    pub fn has_capacity(&self, forwarder: &Forwarder) -> bool {
        let live = self.live();
        live == 0 || (live + 1).saturating_mul(forwarder.sockets()) <= (self.left)()
    }

    fn fit_spares(&mut self, forwarder: &Forwarder) {
        let in_use = self.live().saturating_mul(forwarder.sockets());
        self.sockets.udp.fit(in_use);
    }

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
            exchange.joined.push(token);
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
            first: token,
            joined: Vec::new(),
            attempts: Vec::with_capacity(forwarder.batch()),
        };
        if exchange.ask_next(&mut self.sockets, now) {
            self.asking.insert(exchange.key.clone(), slot);
            self.timers.arm(slot, exchange.wake_by());
            self.exchanges[slot] = Some(Box::new(exchange));
        } else {
            self.free.push(slot);
            self.deliver(token, &[], exchange.walk.finish());
        }
        self.sockets.settle_links();
        Submit::Accepted
    }

    /// An event may be stale; reads never block, so that costs one empty read.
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

    /// What a submit left to do is not counted: the caller advances before it waits.
    pub fn next_wake(&self) -> Option<Instant> {
        let link = self.sockets.links.next_wake();
        self.timers.next_due().into_iter().chain(link).min()
    }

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
                return self.finish(slot, Some((answer, upstream)), now);
            }
        }
        if exchange.attempts.is_empty() && !exchange.ask_next(&mut self.sockets, now) {
            return self.finish(slot, None, now);
        }
        self.timers.arm(slot, exchange.wake_by());
    }

    fn finish(&mut self, slot: usize, answer: Option<(Message, usize)>, now: Instant) {
        let Some(exchange) = self.exchanges[slot].take().map(|exchange| *exchange) else {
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
        let outcome = answer.map_or_else(|| exchange.walk.finish(), Ok);
        self.deliver(exchange.first, &exchange.joined, outcome);
    }

    fn deliver(
        &mut self,
        first: Token,
        joined: &[Token],
        outcome: Result<(Message, usize), ForwardError>,
    ) {
        self.done.extend(joined.iter().map(|&token| match &outcome {
            Ok((answer, upstream)) => Completion::Answer(token, answer.clone(), *upstream),
            Err(error) => Completion::Fail(token, error.clone()),
        }));
        self.done.push(match outcome {
            Ok((answer, upstream)) => Completion::Answer(first, answer, upstream),
            Err(error) => Completion::Fail(first, error),
        });
    }
}

impl Sockets<'_> {
    fn settle_links(&mut self) {
        self.links.settle(self.udp.poller);
    }
}

impl Exchange {
    fn ask_next(&mut self, sockets: &mut Sockets, now: Instant) -> bool {
        let batch = self.ask.forwarder.batch();
        while let Some((positions, timeout)) = self.walk.take(batch, batch) {
            let deadline = now.checked_add(timeout).unwrap_or(now);
            for position in positions {
                let upstream = self.walk.upstream(&self.ask.forwarder, position);
                match Attempt::start(&self.ask, upstream, deadline, sockets, now) {
                    Ok(attempt) => self.attempts.push(attempt),
                    // A failure is never final, so it only moves the walk on.
                    Err(error) => {
                        let _ = self.walk.settle(
                            &self.ask.forwarder,
                            upstream,
                            Duration::ZERO,
                            Err(error),
                            &self.ask.request,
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
        let timeout = deadline.saturating_duration_since(Instant::now());
        let path = Path::to(to, None);
        let mut tcp = ConnectionExchange::start(path, &ask.query.wire, ask.query.id, timeout)?;
        tcp.follow(poller, ask.tag())?;
        Ok(Io::Tcp(Box::new(tcp)))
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
    ) -> Result<Self, ForwardError> {
        let server = &ask.forwarder.upstreams()[upstream];
        let Endpoint::Direct(to) = server.endpoint else {
            return Err(ForwardError::NoUpstream);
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
            Io::Tcp(tcp) => tcp.waits_on(socket),
            Io::Link(_) => false,
        }
    }

    fn wake_by(&self) -> Instant {
        match &self.io {
            Io::Udp(_, resend) => resend.at().min(self.deadline),
            Io::Tcp(tcp) => tcp.wake_by(),
            Io::Link(link) => link.wake_by(self.deadline),
        }
    }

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
            Io::Tcp(tcp) => tcp.advance(&ask.request, sockets.udp.poller, ask.tag()),
            Io::Link(link) => {
                let upstream = &ask.forwarder.upstreams()[self.upstream];
                link.advance(upstream, ask, self.deadline, &mut sockets.links, now)
            }
        }
    }

    /// The UDP socket goes first: it may hold the last place for one.
    fn over_tcp(self, ask: &Ask, sockets: &mut Sockets) -> Result<Self, ForwardError> {
        if let Io::Udp(udp, _) = self.io {
            sockets.udp.close(udp);
        }
        let io = Io::tcp(ask, self.to, self.deadline, sockets.udp.poller)?;
        Ok(Attempt { io, ..self })
    }

    fn close(self, result: &Result<Message, ForwardError>, sockets: &mut Sockets, now: Instant) {
        match self.io {
            Io::Udp(udp, _) => sockets.udp.close(udp),
            Io::Tcp(tcp) => tcp.close(sockets.udp.poller, result),
            Io::Link(mut link) => link.leave(&mut sockets.links, now),
        }
    }
}

/// One a call, so a flood of forged datagrams cannot keep the thread from other sockets.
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
