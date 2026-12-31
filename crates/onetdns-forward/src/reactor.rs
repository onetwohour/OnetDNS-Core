mod link;

use std::collections::hash_map::{Entry, RandomState};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::poll::{handle, Handle, Poller, Ready};
use onetdns_core::timers::Timers;
use onetdns_core::upstream::{self, Udp, UdpSockets};
use onetdns_core::{Hashed, HashedMap};
use onetdns_proto::name::Caseless;
use onetdns_proto::{DnsClass, Message, Question, RecordType};

use crate::connect::outgoing_bind;
use crate::deadline::Resend;
use crate::forwarder::{Forwarder, UpstreamQuery, Walk};
use crate::stats::Waited;
use crate::upstream::{Endpoint, Transport};
use crate::{answers, ForwardError};
use link::{LinkTry, Links, LINK};

pub type Token = u64;

pub enum Completion {
    /// With the ID the upstream was asked with.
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
    asking: HashedMap<Key, usize>,
    hasher: RandomState,
    timers: Timers,
    pub done: Vec<Completion>,
    sockets: Sockets<'a>,
}

struct Sockets<'a> {
    udp: UdpSockets<'a>,
    links: Links<'a>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    name: Caseless,
    qtype: RecordType,
    qclass: DnsClass,
    recursion_desired: bool,
    checking_disabled: bool,
    dnssec_ok: bool,
}

impl Key {
    fn of(request: &Message, question: &Question) -> Self {
        Key {
            name: Caseless(question.name.clone()),
            qtype: question.qtype,
            qclass: question.qclass,
            recursion_desired: request.header.recursion_desired,
            checking_disabled: request.header.checking_disabled,
            dnssec_ok: request.dnssec_ok(),
        }
    }
}

struct Exchange {
    ask: Ask,
    walk: Walk,
    key: Hashed<Key>,
    first: Token,
    joined: Vec<Token>,
    attempts: Vec<Attempt>,
}

struct Ask {
    forwarder: Arc<Forwarder>,
    question: Question,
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
    Link(LinkTry),
}

impl<'a> ForwardReactor<'a> {
    pub fn new(poller: &'a Poller) -> Self {
        Self {
            left: upstream::left,
            exchanges: Vec::new(),
            free: Vec::new(),
            asking: HashedMap::default(),
            hasher: RandomState::new(),
            timers: Timers::default(),
            done: Vec::new(),
            sockets: Sockets {
                udp: UdpSockets::new(poller),
                links: Links::new(poller),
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
        let [question] = &request.questions[..] else {
            return Submit::Rejected;
        };
        let key = Hashed::by(&self.hasher, Key::of(request, question));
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
                question: question.clone(),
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
            self.sockets.links.settle(now);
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
            let (upstream, started, waited) = (ended.upstream, ended.started, ended.waited());
            let ask = &exchange.ask;
            let result = match result {
                Ok(cut_short) if cut_short.header.truncated && ended.is_over_udp() => {
                    match ended.over_tcp(ask, &mut self.sockets, now) {
                        Ok(attempt) => {
                            exchange.attempts.push(attempt);
                            continue;
                        }
                        Err(error) => Err(error),
                    }
                }
                result => {
                    ended.close(&mut self.sockets);
                    result
                }
            };
            let elapsed = now.saturating_duration_since(started);
            let walk = &mut exchange.walk;
            if let Some(answer) = walk.settle(&ask.forwarder, upstream, elapsed, waited, result) {
                return self.finish(slot, Some((answer, upstream)));
            }
        }
        if exchange.attempts.is_empty() && !exchange.ask_next(&mut self.sockets, now) {
            return self.finish(slot, None);
        }
        self.timers.arm(slot, exchange.wake_by());
    }

    fn finish(&mut self, slot: usize, answer: Option<(Message, usize)>) {
        let Some(exchange) = self.exchanges[slot].take().map(|exchange| *exchange) else {
            return;
        };
        self.free.push(slot);
        if let Entry::Occupied(asking) = self.asking.entry(exchange.key) {
            if *asking.get() == slot {
                asking.remove();
            }
        }
        for attempt in exchange.attempts {
            attempt.close(&mut self.sockets);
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
                            Waited::Behind,
                            Err(error),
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
    fn start(
        ask: &Ask,
        upstream: usize,
        to: SocketAddr,
        sockets: &mut Sockets,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        let forwarder = &ask.forwarder;
        if forwarder.upstreams()[upstream].transport != Transport::Udp {
            let link = LinkTry::start(ask, upstream, None, &mut sockets.links, now)?;
            return Ok(Io::Link(link));
        }
        let udp = sockets.udp.open(outgoing_bind(to), ask.slot as u32)?;
        udp.send_to(&ask.query.wire, to)?;
        let patience = forwarder.stat(upstream).patience();
        Ok(Io::Udp(udp, Resend::new(Some(patience), now)))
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
        let io = loop {
            match Io::start(ask, upstream, to, sockets, now) {
                Err(ForwardError::Busy) if sockets.links.close_idle() => {}
                started => break started?,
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

    fn waited(&self) -> Waited {
        match &self.io {
            Io::Udp(_, resend) if resend.resent() => Waited::Resent,
            Io::Udp(..) => Waited::Alone,
            Io::Link(link) => link.waited,
        }
    }

    fn waits_on(&self, socket: Handle) -> bool {
        match &self.io {
            Io::Udp(udp, _) => handle(&**udp) == socket,
            Io::Link(_) => false,
        }
    }

    fn wake_by(&self) -> Instant {
        match &self.io {
            Io::Udp(_, resend) => resend.at().min(self.deadline),
            Io::Link(_) => self.deadline,
        }
    }

    fn advance(
        &mut self,
        ask: &Ask,
        sockets: &mut Sockets,
        now: Instant,
    ) -> Option<Result<Message, ForwardError>> {
        match &mut self.io {
            Io::Udp(udp, resend) => match read_answer(udp, self.to, &ask.question, ask.query.id) {
                None if self.deadline <= now => Some(Err(ForwardError::Timeout)),
                None if resend.due(now) => {
                    let sent = udp.send_to(&ask.query.wire, self.to);
                    sent.err().map(|error| Err(ForwardError::from(error)))
                }
                answer => answer,
            },
            Io::Link(link) => {
                link.advance(ask, self.upstream, self.deadline, &mut sockets.links, now)
            }
        }
    }

    /// The UDP socket goes first: it may hold the last place for one.
    fn over_tcp(
        self,
        ask: &Ask,
        sockets: &mut Sockets,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        if let Io::Udp(udp, _) = self.io {
            sockets.udp.close(udp);
        }
        let link = LinkTry::start(ask, self.upstream, None, &mut sockets.links, now)?;
        Ok(Attempt {
            io: Io::Link(link.after_another()),
            ..self
        })
    }

    fn close(self, sockets: &mut Sockets) {
        match self.io {
            Io::Udp(udp, _) => sockets.udp.close(udp),
            Io::Link(mut link) => link.leave(&mut sockets.links),
        }
    }
}

/// One a call, so a flood of forged datagrams cannot keep the thread from other sockets.
fn read_answer(
    udp: &Udp,
    to: SocketAddr,
    question: &Question,
    id: u16,
) -> Option<Result<Message, ForwardError>> {
    let received = onetdns_core::udp::receive(udp, |bytes, from| {
        let answer = (from == to).then(|| Message::parse_udp_reply(bytes));
        answer
            .flatten()
            .filter(|answer| answers(question, answer, Some(id)))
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
