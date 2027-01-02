mod keys;
mod link;
mod relay;

use std::collections::hash_map::{Entry, RandomState};
use std::hash::BuildHasher;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::memory::queue_room;
use onetdns_core::poll::{handle, Handle, Poller, Ready};
use onetdns_core::timers::Timers;
use onetdns_core::upstream::{self, Udp, UdpSockets};
use onetdns_core::{Hashed, HashedMap};
use onetdns_proto::labels::MAX_NAME_LEN;
use onetdns_proto::wire::HEADER_LEN;
use onetdns_proto::{Message, Question, Writer, EMPTY_OPT_LEN};

use crate::connect::outgoing_bind;
use crate::deadline::Resend;
use crate::forwarder::{account, Forwarder, UpstreamQuery, Walk};
use crate::reply::Reply;
use crate::sealed::{KeyWait, Sealed};
use crate::stats::{Late, Waited};
use crate::{answers, ForwardError, Lost, UPSTREAM_UDP_PAYLOAD};
use keys::{Keys, KEYS};
use relay::Relay;

pub use link::{Destination, LinkServer, LinkTry, Links, LINK};
pub use relay::{RelayError, RelayRequest, RelayServer, Relayed};

pub type Token = u64;

pub enum Completion {
    /// With the ID the upstream was asked with.
    Answer(Token, Message, usize),

    Fail(Token, ForwardError),

    Relayed(Token, Result<Relayed, RelayError>),
}

pub enum Submit {
    Accepted,

    Merged,

    Full,

    Rejected,
}

pub struct ForwardReactor<'a> {
    left: fn() -> usize,
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,
    late: Vec<usize>,
    spares: Vec<Spare>,
    asking: HashedMap<(), usize>,
    hasher: RandomState,
    timers: Timers,
    pub done: Vec<Completion>,
    sockets: Sockets<'a>,
}

impl Forwarder {
    /// On connections of its own, for the caller that asks one question and can wait.
    pub fn resolve(self: &Arc<Self>, request: &Message) -> Result<Message, ForwardError> {
        let poller = Poller::new()?;
        let mut reactor = ForwardReactor::new(&poller);
        match reactor.submit(self, request, 0, Instant::now()) {
            Submit::Accepted | Submit::Merged => {}
            Submit::Full => return Err(ForwardError::Busy),
            Submit::Rejected => return Err(ForwardError::NoUpstream),
        }
        let mut ready = Vec::new();
        loop {
            reactor.advance(&ready, Instant::now());
            match reactor.done.pop() {
                Some(Completion::Answer(_, mut answer, _)) => {
                    answer.header.id = request.header.id;
                    return Ok(answer);
                }
                Some(Completion::Fail(_, error)) => return Err(error),
                Some(Completion::Relayed(..)) | None => {}
            }
            let now = Instant::now();
            let wait = reactor
                .next_wake()
                .map(|at| at.saturating_duration_since(now));
            poller.wait(&mut ready, wait)?;
        }
    }
}

struct Sockets<'a> {
    udp: UdpSockets<'a>,
    links: Links<'a>,
    keys: Keys<'a>,
    padded: Writer,
}

struct Wanted<'a> {
    question: &'a Question,
    flags: Flags,
    options: &'a [u8],
}

type Flags = [bool; 4];

impl<'a> Wanted<'a> {
    fn of(request: &'a Message) -> Option<Self> {
        let question = request.question.as_ref()?;
        let header = &request.header;
        let flags = [
            header.recursion_desired,
            header.authentic_data,
            header.checking_disabled,
            request.dnssec_ok(),
        ];
        let edns = request.edns.as_ref();
        Some(Wanted {
            question,
            flags,
            options: edns.map_or(&[], |edns| edns.options.as_bytes()),
        })
    }

    fn hashed(&self, hasher: &RandomState) -> Hashed<()> {
        const FIXED: usize = 4 + size_of::<Flags>();
        let mut key = [0; FIXED + MAX_NAME_LEN];
        let (fixed, name) = key.split_at_mut(FIXED);
        let question = self.question;
        fixed[..2].copy_from_slice(&question.qtype.0.to_be_bytes());
        fixed[2..4].copy_from_slice(&question.qclass.0.to_be_bytes());
        fixed[4..].copy_from_slice(&self.flags.map(u8::from));
        let name = question.name.canonical_key_into(name);
        let len = FIXED + name.expect("no name is longer").len();
        let asked = Hashed::by_bytes(hasher, &key[..len]).map(drop);
        match self.options {
            [] => asked,
            options => asked.salted(hasher.hash_one(options)),
        }
    }
}

enum Slot {
    Query(Place),
    Relay(Box<Relay>),
}

type Place = Box<Option<Exchange>>;

#[derive(Default)]
struct Spare {
    place: Place,
    wire: Vec<u8>,
    attempts: Vec<Attempt>,
}

impl Slot {
    fn query(self) -> Option<Place> {
        match self {
            Slot::Query(place) => Some(place),
            Slot::Relay(_) => None,
        }
    }

    fn as_query(&self) -> Option<&Exchange> {
        match self {
            Slot::Query(place) => Option::as_ref(place),
            Slot::Relay(_) => None,
        }
    }

    fn as_query_mut(&mut self) -> Option<&mut Exchange> {
        match self {
            Slot::Query(place) => Option::as_mut(place),
            Slot::Relay(_) => None,
        }
    }
}

struct Exchange {
    ask: Ask,
    waiting: Option<Waiting>,
    attempts: Vec<Attempt>,
}

struct Waiting {
    walk: Walk,
    hash: Hashed<()>,
    first: Token,
    joined: Vec<Token>,
}

struct Ask {
    forwarder: Arc<Forwarder>,
    question: Question,
    flags: Flags,
    query: UpstreamQuery,
    slot: usize,
}

struct Attempt {
    upstream: usize,
    started: Instant,
    deadline: Instant,
    /// Its time spans more than one connection, so it says nothing about a round trip.
    again: bool,
    sealed: Option<Box<dyn Sealed>>,
    io: Io,
    late: Option<Late>,
}

enum Io {
    Udp(Udp, SocketAddr, Resend),
    Link(LinkTry),
    Key(KeyWait),
}

#[derive(Clone, Copy)]
enum Route {
    Udp(SocketAddr),
    Link { avoid: Option<usize> },
}

impl<'a> ForwardReactor<'a> {
    pub fn new(poller: &'a Poller) -> Self {
        Self {
            left: upstream::left,
            slots: Vec::new(),
            free: Vec::new(),
            late: Vec::new(),
            spares: Vec::new(),
            asking: HashedMap::default(),
            hasher: RandomState::new(),
            timers: Timers::default(),
            done: Vec::new(),
            sockets: Sockets {
                udp: UdpSockets::new(poller),
                links: Links::new(poller),
                keys: Keys::new(poller),
                padded: Writer::new(),
            },
        }
    }

    fn live(&self) -> usize {
        self.slots.len() - self.free.len() - self.late.len()
    }

    fn has_sockets(&self, each: usize) -> bool {
        (self.live() + 1).saturating_mul(each) <= (self.left)()
    }

    /// One always fits, or with few sockets left nothing would ever resolve.
    pub fn has_capacity(&self, forwarder: &Forwarder) -> bool {
        self.fits(forwarder.sockets())
    }

    fn fits(&self, sockets: usize) -> bool {
        self.live() == 0 || self.has_sockets(sockets)
    }

    fn makes_room(&mut self, sockets: usize) -> bool {
        if !self.late.is_empty() && !self.has_sockets(sockets) {
            self.leave_late();
        }
        self.fits(sockets)
    }

    fn slot(&mut self) -> usize {
        self.free.pop().unwrap_or_else(|| {
            self.slots.push(None);
            self.slots.len() - 1
        })
    }

    fn fit_sockets(&mut self, forwarder: &Forwarder) {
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
        if forwarder.upstreams().is_empty() {
            return Submit::Rejected;
        }
        let Some(wanted) = Wanted::of(request) else {
            return Submit::Rejected;
        };
        let hash = wanted.hashed(&self.hasher);
        if let Some(exchange) = self
            .asking
            .get(&hash)
            .and_then(|&slot| self.slots[slot].as_mut()?.as_query_mut())
            .filter(|exchange| exchange.ask.serves(forwarder, &wanted))
            .and_then(|exchange| exchange.waiting.as_mut())
        {
            exchange.joined.push(token);
            return Submit::Merged;
        }
        if !self.makes_room(forwarder.sockets()) {
            return Submit::Full;
        }
        let Spare {
            mut place,
            wire,
            mut attempts,
        } = self.spares.pop().unwrap_or_default();
        let Ok(query) = UpstreamQuery::of(request, wire) else {
            return Submit::Rejected;
        };
        attempts.reserve_exact(forwarder.batch());
        let slot = self.slot();
        self.fit_sockets(forwarder);
        let exchange = place.insert(Exchange {
            ask: Ask {
                forwarder: forwarder.clone(),
                question: wanted.question.clone(),
                flags: wanted.flags,
                query,
                slot,
            },
            waiting: Some(Waiting {
                walk: Walk::start(forwarder, now),
                hash,
                first: token,
                joined: Vec::new(),
            }),
            attempts,
        });
        let asked = exchange.ask_next(&mut self.sockets, now);
        let wake_by = asked.then(|| exchange.wake_by());
        self.slots[slot] = Some(Slot::Query(place));
        if let Some(wake_by) = wake_by {
            self.asking.insert(hash, slot);
            self.timers.arm(slot, wake_by);
        } else {
            self.finish(slot, None);
        }
        Submit::Accepted
    }

    pub fn relay(&mut self, request: &Arc<RelayRequest>, token: Token, now: Instant) -> Submit {
        if !self.makes_room(request.to.sockets()) {
            return Submit::Full;
        }
        let slot = self.slot();
        match Relay::start(request, token, slot, &mut self.sockets.links, now) {
            Ok(relay) => {
                self.timers.arm(slot, relay.deadline);
                self.slots[slot] = Some(Slot::Relay(Box::new(relay)));
            }
            Err(error) => {
                self.free.push(slot);
                self.done.push(Completion::Relayed(token, Err(error)));
            }
        }
        Submit::Accepted
    }

    /// An event may be stale; reads never block, so that costs one empty read.
    pub fn advance(&mut self, ready: &[Ready], now: Instant) {
        let busiest = self.live();
        for event in ready {
            let slot = event.tag as usize;
            if event.tag == KEYS {
                for slot in self.sockets.keys.landed() {
                    self.drive(slot as usize, None, now);
                }
            } else if event.tag & LINK != 0 {
                let link = (event.tag & !LINK) as usize;
                self.sockets.links.drive(link, now);
            } else if self.waits_on(slot, event.socket) {
                self.drive(slot, Some(event.socket), now);
            } else {
                self.sockets.udp.close_spare(event.socket);
            }
        }
        self.sockets.links.on_tick(now);
        self.sockets.keys.on_tick(now);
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
                break;
            }
        }
        if let Some(room) = queue_room(busiest, self.spares.capacity()) {
            self.spares.truncate(room);
            self.spares.shrink_to(room);
        }
    }

    fn waits_on(&self, slot: usize, socket: Handle) -> bool {
        let taken = self.slots.get(slot).and_then(Option::as_ref);
        taken.and_then(Slot::as_query).is_some_and(|exchange| {
            let mut tries = exchange.attempts.iter();
            tries.any(|attempt| attempt.waits_on(socket))
        })
    }

    /// What a submit left to do is not counted: the caller advances before it waits.
    pub fn next_wake(&self) -> Option<Instant> {
        let (link, key) = (
            self.sockets.links.next_wake(),
            self.sockets.keys.next_wake(),
        );
        self.timers
            .next_due()
            .into_iter()
            .chain(link)
            .chain(key)
            .min()
    }

    fn drive(&mut self, slot: usize, socket: Option<Handle>, now: Instant) {
        let exchange = match self.slots.get_mut(slot) {
            Some(Some(Slot::Relay(relay))) => {
                if let Some(result) = relay.advance(&mut self.sockets.links, now) {
                    self.done.push(Completion::Relayed(relay.token, result));
                    self.slots[slot] = None;
                    self.free.push(slot);
                }
                return;
            }
            Some(Some(query)) => query.as_query_mut(),
            _ => None,
        };
        let Some(exchange) = exchange else {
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
            let result = account(&ask.forwarder, upstream, elapsed, waited, result);
            let Some(waiting) = &mut exchange.waiting else {
                continue;
            };
            if let Some(answer) = waiting.walk.choose(upstream, result) {
                return self.finish(slot, Some((answer, upstream)));
            }
        }
        if exchange.attempts.is_empty() && !exchange.ask_next(&mut self.sockets, now) {
            return self.finish(slot, None);
        }
        self.timers.arm(slot, exchange.wake_by());
    }

    fn finish(&mut self, slot: usize, answer: Option<(Message, usize)>) {
        let Some(mut place) = self.slots[slot].take().and_then(Slot::query) else {
            return;
        };
        let Some(exchange) = &mut *place else {
            return;
        };
        if let Some(waiting) = exchange.waiting.take() {
            if let Entry::Occupied(asking) = self.asking.entry(waiting.hash) {
                if *asking.get() == slot {
                    asking.remove();
                }
            }
            let outcome = answer.map_or_else(|| waiting.walk.finish(), Ok);
            self.deliver(waiting.first, &waiting.joined, outcome);
            self.close_beaten(exchange);
        } else {
            self.late.retain(|&late| late != slot);
        }
        if !exchange.attempts.is_empty() {
            self.late.push(slot);
            self.timers.arm(slot, exchange.wake_by());
            self.slots[slot] = Some(Slot::Query(place));
            return;
        }
        self.free.push(slot);
        if let Some(Exchange { ask, attempts, .. }) = place.take() {
            self.fit_sockets(&ask.forwarder);
            self.spares.push(Spare {
                place,
                wire: ask.query.into_room(),
                attempts,
            });
        }
    }

    fn close_beaten(&mut self, exchange: &mut Exchange) {
        let (forwarder, attempts) = (&exchange.ask.forwarder, &mut exchange.attempts);
        let may_run_on = !attempts.is_empty() && self.has_sockets(forwarder.sockets());
        for beaten in attempts.extract_if(.., |attempt| !may_run_on || !attempt.runs_on(forwarder))
        {
            beaten.close(&mut self.sockets);
        }
    }

    fn leave_late(&mut self) {
        for slot in self.late.drain(..) {
            self.free.push(slot);
            let late = self.slots[slot].take().and_then(Slot::query);
            let late = late.and_then(|place| *place);
            for attempt in late.into_iter().flat_map(|late| late.attempts) {
                attempt.close(&mut self.sockets);
            }
        }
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
        let Some(Waiting { walk, .. }) = &mut self.waiting else {
            return false;
        };
        let forwarder = &self.ask.forwarder;
        let batch = forwarder.batch();
        while let Some((positions, timeout)) = walk.take(batch, batch, now) {
            let deadline = now.checked_add(timeout).unwrap_or(now);
            for position in positions {
                let upstream = walk.upstream(forwarder, position);
                match Attempt::start(&self.ask, upstream, deadline, sockets, now) {
                    Ok(attempt) => self.attempts.push(attempt),
                    // A failure is never final, so it only moves the walk on.
                    Err(error) => {
                        let (at_once, behind) = (Duration::ZERO, Waited::Behind);
                        let failed = account(forwarder, upstream, at_once, behind, Err(error));
                        let _ = walk.choose(upstream, failed);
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

impl Ask {
    fn serves(&self, forwarder: &Arc<Forwarder>, wanted: &Wanted) -> bool {
        let (own, asked) = (&self.question, wanted.question);
        Arc::ptr_eq(&self.forwarder, forwarder)
            && self.flags == wanted.flags
            && (own.qtype, own.qclass) == (asked.qtype, asked.qclass)
            && own.name.eq_ignore_case(&asked.name)
            && self.options() == wanted.options
    }

    fn options(&self) -> &[u8] {
        let name = self.question.name.as_uncompressed_wire().len();
        let before = HEADER_LEN + name + 4 + EMPTY_OPT_LEN;
        self.query.wire.get(before..).unwrap_or_default()
    }

    fn destination(&self, upstream: usize) -> Destination<'_> {
        let forwarder = &self.forwarder;
        Destination {
            server: LinkServer::from(&forwarder.upstreams()[upstream]),
            key: forwarder.link_key(upstream),
            stat: forwarder.stat(upstream),
            trust: forwarder.trust_store(),
            timeout: forwarder.timeout(),
            shared: false,
        }
    }

    fn packet<'a>(&'a self, sealed: Option<&'a dyn Sealed>) -> &'a [u8] {
        sealed.map_or(&self.query.wire, Sealed::packet)
    }

    fn send(
        &self,
        upstream: usize,
        route: Route,
        sockets: &mut Sockets,
        now: Instant,
    ) -> Result<(Option<Box<dyn Sealed>>, Io), ForwardError> {
        let forwarder = &self.forwarder;
        let mut sealed = None;
        if let Some(sealer) = forwarder.sealer(upstream) {
            let over_udp = matches!(route, Route::Udp(_));
            let trust = forwarder.trust_store();
            sealed = sealer.clone().seal(&self.query.wire, over_udp, trust)?;
            let Some(sealed) = &sealed else {
                let (wait, comes) = sockets.keys.fetch(sealer, self)?;
                if !comes {
                    sockets.links.wake(self.slot);
                }
                return Ok((None, Io::Key(wait)));
            };
            sockets
                .keys
                .renew_at(self, upstream, sealed.renew_at(), now);
        }
        let packet = self.packet(sealed.as_deref());
        let io = loop {
            match self.open(upstream, route, packet, sockets, now) {
                Err(ForwardError::Busy) if sockets.links.close_idle() => {}
                opened => break opened?,
            }
        };
        if let (Route::Link { .. }, Some(sealed)) = (route, &mut sealed) {
            sealed.drop_packet();
        }
        Ok((sealed, io))
    }

    fn open(
        &self,
        upstream: usize,
        route: Route,
        packet: &[u8],
        sockets: &mut Sockets,
        now: Instant,
    ) -> Result<Io, ForwardError> {
        match route {
            Route::Link { avoid } => {
                let to = self.destination(upstream);
                let Sockets { links, padded, .. } = sockets;
                let mut packet = packet;
                if to.server.protocol.pads_queries() {
                    padded.clear();
                    padded.buf.extend_from_slice(packet);
                    padded.pad_query(UPSTREAM_UDP_PAYLOAD);
                    packet = &padded.buf;
                }
                LinkTry::start(to, self.slot, packet, avoid, links, now).map(Io::Link)
            }
            Route::Udp(to) => {
                let udp = sockets.udp.open(outgoing_bind(to), self.slot as u32)?;
                udp.send_to(packet, to)?;
                let patience = self.forwarder.stat(upstream).patience();
                Ok(Io::Udp(udp, to, Resend::new(Some(patience), now)))
            }
        }
    }

    fn read_datagram(&self, sealed: Option<&dyn Sealed>, bytes: &[u8]) -> Option<Message> {
        match sealed {
            Some(sealed) => sealed.open(&self.question, bytes).ok(),
            None => Message::parse_udp_reply(bytes, Some(&self.question.name))
                .filter(|answer| answers(&self.question, answer, Some(self.query.id))),
        }
    }

    fn read_reply(
        &self,
        sealed: Option<&dyn Sealed>,
        link: &LinkTry,
        reply: Reply,
    ) -> Result<Result<Message, ForwardError>, Lost> {
        match (sealed, reply) {
            (Some(sealed), Reply::Dns { message, .. }) => Ok(sealed.open(&self.question, &message)),
            (Some(sealed), Reply::Status(status)) if status != 200 => {
                Ok(Err(sealed.refused(status)))
            }
            (_, reply) => reply.read(link.protocol(), |answer| {
                answers(&self.question, answer, link.answer_id())
            }),
        }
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
        let udp = ask.forwarder.upstreams()[upstream].udp_addr();
        let route = udp.map_or(Route::Link { avoid: None }, Route::Udp);
        let (sealed, io) = ask.send(upstream, route, sockets, now)?;
        Ok(Attempt {
            upstream,
            started: now,
            deadline,
            again: false,
            sealed,
            io,
            late: None,
        })
    }

    fn runs_on(&mut self, forwarder: &Forwarder) -> bool {
        self.late = forwarder.stat(self.upstream).await_late();
        self.late.is_some()
    }

    fn is_due(&self, ready: Option<Handle>, now: Instant) -> bool {
        match (ready, &self.io) {
            (Some(ready), _) => self.waits_on(ready),
            (None, Io::Udp(..)) => self.wake_by() <= now,
            (None, _) => true,
        }
    }

    fn is_over_udp(&self) -> bool {
        matches!(self.io, Io::Udp(..))
    }

    fn waited(&self) -> Waited {
        match &self.io {
            _ if self.again => Waited::Behind,
            Io::Udp(_, _, resend) if resend.resent() => Waited::Resent,
            Io::Udp(..) => Waited::Alone,
            Io::Link(link) => link.waited(),
            Io::Key(_) => Waited::Behind,
        }
    }

    fn waits_on(&self, socket: Handle) -> bool {
        matches!(&self.io, Io::Udp(udp, ..) if handle(&**udp) == socket)
    }

    fn wake_by(&self) -> Instant {
        match &self.io {
            Io::Udp(_, _, resend) => resend.at().min(self.deadline),
            _ => self.deadline,
        }
    }

    fn advance(
        &mut self,
        ask: &Ask,
        sockets: &mut Sockets,
        now: Instant,
    ) -> Option<Result<Message, ForwardError>> {
        let late = self.deadline <= now;
        let sealed = self.sealed.as_deref();
        match &mut self.io {
            Io::Udp(udp, to, resend) => {
                match read_answer(udp, *to, |bytes| ask.read_datagram(sealed, bytes)) {
                    None if late => Some(Err(ForwardError::Timeout)),
                    None if resend.due(now) => {
                        let sent = udp.send_to(ask.packet(sealed), *to);
                        sent.err().map(|error| Err(ForwardError::from(error)))
                    }
                    answer => answer,
                }
            }
            Io::Key(wait) => {
                let landed = match wait.landed() {
                    None if late => return Some(Err(ForwardError::Timeout)),
                    landed => landed?,
                };
                landed
                    .and_then(|()| Self::start(ask, self.upstream, self.deadline, sockets, now))
                    .map(|started| {
                        let late = self.late.take();
                        *self = Attempt { late, ..started };
                    })
                    .err()
                    .map(Err)
            }
            Io::Link(link) => {
                let reply = link.advance(self.deadline, &mut sockets.links, now)?;
                let lost = match reply.and_then(|reply| ask.read_reply(sealed, link, reply)) {
                    Ok(answer) => {
                        // What a proxy passed on is not its own.
                        if sealed.is_none() && matches!(answer, Err(ForwardError::BadResponse)) {
                            link.reject(&mut sockets.links);
                        }
                        if let Some(sealed) = sealed.filter(|_| answer.is_err()) {
                            let keys = &mut sockets.keys;
                            keys.renew_at(ask, self.upstream, sealed.renew_at(), now);
                        }
                        return Some(answer);
                    }
                    Err(lost) => lost,
                };
                if late || !link.asks_again(&lost) {
                    return Some(Err(lost.error));
                }
                self.ask_again(ask, lost, sockets, now).err().map(Err)
            }
        }
    }

    fn ask_again(
        &mut self,
        ask: &Ask,
        lost: Lost,
        sockets: &mut Sockets,
        now: Instant,
    ) -> Result<(), ForwardError> {
        let Io::Link(link) = &self.io else {
            return Err(lost.error);
        };
        onetdns_core::debug!(event = "forward.conn_retry",
            transport = link.protocol(),
            addr = %ask.forwarder.label(self.upstream),
            reason = ?lost.error,
            "Could not reuse the existing connection; retrying on a new one"
        );
        let avoid = Some(link.index());
        (self.sealed, self.io) = ask.send(self.upstream, Route::Link { avoid }, sockets, now)?;
        self.again = true;
        Ok(())
    }

    /// The UDP socket goes first: it may hold the last place for one.
    fn over_tcp(
        self,
        ask: &Ask,
        sockets: &mut Sockets,
        now: Instant,
    ) -> Result<Self, ForwardError> {
        if let Some(sealed) = &self.sealed {
            sealed.cut_short();
        }
        if let Io::Udp(udp, ..) = self.io {
            sockets.udp.close(udp);
        }
        let route = Route::Link { avoid: None };
        let (sealed, io) = ask.send(self.upstream, route, sockets, now)?;
        Ok(Attempt {
            again: true,
            sealed,
            io,
            ..self
        })
    }

    fn close(self, sockets: &mut Sockets) {
        match self.io {
            Io::Udp(udp, ..) => sockets.udp.close(udp),
            Io::Link(mut link) => link.leave(&mut sockets.links),
            Io::Key(_) => {}
        }
    }
}

/// One a call, so a flood of forged datagrams cannot keep the thread from other sockets.
fn read_answer(
    udp: &Udp,
    to: SocketAddr,
    read: impl FnOnce(&[u8]) -> Option<Message>,
) -> Option<Result<Message, ForwardError>> {
    let received = onetdns_core::udp::receive(udp, |bytes, from| {
        (from == to).then(|| read(bytes)).flatten()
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
