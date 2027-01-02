use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::admission::{ConnectionGuard, ConnectionLimiter, Lack, Socket};
use onetdns_core::isolation::catch_request;
use onetdns_core::listen::{self, accept_may_continue, ACCEPT_RETRY};
use onetdns_core::memory::queue_room;
use onetdns_core::poll::{Interest, Poller, Ready, Watch, EVENTS, WAITER};
use onetdns_core::timers::Timers;
use onetdns_core::workers::Pool;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_proto::Writer;

use super::answers::Then;
use super::batch::{Incoming, Outgoing};
use super::connection::{Connection, Udp};
use super::crew::Crew;
use super::datagram::{Greeting, Route};
use super::inbox::{Accepted, Event, Inbox, Listen};
use super::networks::Networks;
use super::queries::Turn;
use super::round::{Context, Engine};
use super::source::{Acceptor, Endpoint, Kind, Source};
use super::spare::{Spare, Spares};
use super::{Listener, Next, Service};
use crate::{observe, Asker, Handler, LaneSink, Now, Tag};

const INBOX: u32 = u32::MAX;

/// Set in the tags and slots of `sources`, next to their number.
const SOURCE: u32 = WAITER >> 1;

pub(super) struct Setup {
    pub at: usize,
    pub input: usize,
    pub inboxes: Arc<[Arc<Inbox>]>,
    pub handler: Arc<dyn Handler>,
    pub connections: Arc<ConnectionLimiter>,
}

struct Ended<'a> {
    inbox: &'a Inbox,
    spares: &'a Spares,
}

impl Drop for Ended<'_> {
    fn drop(&mut self) {
        self.inbox.close();
        self.spares.abandon(None);
    }
}

pub(super) fn run(setup: &Setup, started: Sender<io::Result<()>>) {
    let inbox = &setup.inboxes[setup.at];
    let spare = Spare {
        handler: setup.handler.clone(),
        answers: inbox.clone(),
    };
    // What waits there is bounded by what each connection may hold.
    let spares = Pool::taking_turns("onetdns-spare", spare, usize::MAX);
    let _ended = Ended {
        inbox,
        spares: &spares,
    };
    let mut woken = Watch::default();
    let poller = Poller::new().and_then(|poller| {
        woken.follow(&poller, inbox.waker.socket(), Interest::Read, INBOX)?;
        Ok(poller)
    });
    let poller = match poller {
        Ok(poller) => poller,
        Err(error) => {
            let _ = started.send(Err(error));
            return;
        }
    };
    let _ = started.send(Ok(()));
    drop(started);
    let mut engine = Engine {
        lane: setup.handler.lane(&poller),
        writer: Writer::new(),
    };
    let mut serving = Loop::new(
        setup,
        Context {
            poller: &poller,
            spares: &spares,
            connections: &setup.connections,
            out: Vec::new(),
            landed: Vec::new(),
            outgoing: Outgoing::default(),
            now: Now::read(),
            idle: None,
        },
    );
    while serving.turn(&mut engine) {}
    serving.close_all();
}

/// The flags outlive a connection, so none enters a queue twice.
#[derive(Default)]
struct Slot {
    connection: Option<Box<Connection>>,
    held: usize,
    waits: bool,
    shakes: bool,
    answered: bool,
}

struct Loop<'a> {
    setup: &'a Setup,
    cx: Context<'a>,
    input: Box<[u8]>,
    incoming: Incoming,
    sources: Vec<Option<Source>>,
    slots: Vec<Slot>,
    free: Vec<u32>,
    routes: HashMap<Route, u32>,
    networks: Networks,
    timers: Timers,
    waiting: VecDeque<u32>,
    /// One a round: public key operations take longer than anything else here.
    shaking: VecDeque<u32>,
    answered: Vec<u32>,
    events: Vec<Event>,
    ready: Vec<Ready>,
    generation: u32,
    dealt: usize,
    accept_at: Option<Instant>,
    stopping: bool,
    open: bool,
    cut: bool,
    asked_for_room: bool,
}

impl<'a> Loop<'a> {
    fn new(setup: &'a Setup, cx: Context<'a>) -> Self {
        Self {
            setup,
            cx,
            input: vec![0; setup.input].into_boxed_slice(),
            incoming: Incoming::default(),
            sources: Vec::new(),
            slots: Vec::new(),
            free: Vec::new(),
            routes: HashMap::new(),
            networks: Networks::default(),
            timers: Timers::default(),
            waiting: VecDeque::new(),
            shaking: VecDeque::new(),
            answered: Vec::new(),
            events: Vec::new(),
            ready: Vec::new(),
            generation: 0,
            dealt: setup.at,
            accept_at: None,
            stopping: false,
            open: true,
            cut: false,
            asked_for_room: false,
        }
    }

    fn turn(&mut self, engine: &mut Engine<'a>) -> bool {
        let mut ready = std::mem::take(&mut self.ready);
        let patience = self.patience(engine);
        if let Err(error) = self.cx.poller.wait(&mut ready, patience) {
            observe::record_error("stream", "wait", None, &error);
            std::thread::sleep(ACCEPT_RETRY);
        }
        engine.lane.begin_round();
        self.cx.now = Now::read();
        self.cx.idle = engine.lane.stream_idle_timeout();
        self.asked_for_room = false;

        let mut woken = false;
        ready.retain(|event| {
            match event.tag {
                INBOX => woken = true,
                tag if tag & WAITER == 0 => return true,
                tag if tag & SOURCE != 0 => {
                    self.take_in((tag & !(WAITER | SOURCE)) as usize, engine);
                }
                tag => self.serve(tag & !WAITER, engine, Connection::on_ready),
            }
            false
        });
        if woken {
            self.take_events(engine);
        }
        let now = self.cx.now;
        let (lane, writer) = (&mut engine.lane, &mut engine.writer);
        // Upstream replies are outside input, so a panic one raises ends only this pass.
        let _ = catch_request(|| lane.advance(&ready, now, writer, &mut Sink(self)));
        self.ready = ready;

        self.send_answers(engine);
        self.let_in(engine);
        self.on_due(engine);
        // Nobody waits for the public key operations of another's handshake.
        self.cx.outgoing.flush();
        self.shake_one(engine);
        self.cx.outgoing.flush();
        if self.accept_at.is_some_and(|at| at <= now.instant) {
            self.accept_again();
        }
        if self.stopping {
            self.end_sources();
        }
        engine.lane.end_round();
        let busy = self.open || self.stopping || self.free.len() < self.slots.len();
        busy && !self.cut
    }

    fn patience(&self, engine: &mut Engine<'a>) -> Option<Duration> {
        let sources = self.sources.iter().flatten();
        let mut ports = sources.clone().filter_map(Source::port);
        let waits = !self.waiting.is_empty() || ports.any(|port| port.intake.waits());
        if !self.shaking.is_empty() || (waits && engine.lane.has_room()) {
            return Some(Duration::ZERO);
        }
        let now = Instant::now();
        let times = [
            self.timers.next_due(),
            engine.lane.next_wake(),
            self.accept_at,
            // Another thread may free the room, which wakes nobody here.
            waits.then(|| now + ACCEPT_RETRY),
            sources.filter_map(Source::drained_by).min(),
        ];
        let next = times.into_iter().flatten().min()?;
        Some(next.saturating_duration_since(now))
    }

    /// Clears the wake first, so that of an event that comes later stays.
    fn take_events(&mut self, engine: &mut Engine<'a>) {
        let inbox = &self.setup.inboxes[self.setup.at];
        let mut events = std::mem::take(&mut self.events);
        inbox.waker.clear();
        inbox.take(&mut events);
        let room = queue_room(events.len(), events.capacity());
        for event in events.drain(..) {
            match event {
                Event::Listen(listen, outcome) => {
                    let _ = outcome.send(self.listen(listen));
                }
                Event::Help(crew) => self.help(&crew),
                Event::GiveWay(held) => self.give_way(held),
                Event::Stop(listener) => self.stop(&listener),
                Event::Connection(accepted, service) => self.open(accepted, &*service, engine),
                Event::Answer {
                    tag,
                    mut wire,
                    then,
                } => self.answer(tag, &mut wire, then),
                Event::End => self.open = false,
                Event::Cut => self.cut = true,
            }
        }
        if let Some(room) = room {
            events.shrink_to(room);
        }
        self.events = events;
    }

    fn listen(&mut self, listen: Listen) -> io::Result<()> {
        let free = self.sources.iter().position(Option::is_none);
        let at = free.unwrap_or(self.sources.len());
        let tag = self.tag(SOURCE | at as u32);
        let mut source = Source::new(listen, self.setup.input, tag, self.setup.at)?;
        source.follow(self.cx.poller, source_tag(at))?;
        if at == self.sources.len() {
            self.sources.push(None);
        }
        self.sources[at] = Some(source);
        Ok(())
    }

    fn help(&mut self, crew: &Arc<Crew>) {
        for source in self.sources.iter_mut().flatten() {
            if let Some(port) = source.port_mut() {
                port.parked &= !port.crew.as_ref().is_some_and(|of| Arc::ptr_eq(of, crew));
            }
        }
        self.accept_again();
    }

    fn end_sources(&mut self) {
        self.stopping = false;
        let now = self.cx.now.instant;
        for place in &mut self.sources {
            if let Some(mut source) = place.take_if(|source| source.is_over(now)) {
                source.unfollow(self.cx.poller);
                let owed = source.port().map_or(0, |port| port.intake.owes());
                source.listener().record_unanswered(owed);
            }
            let left = place.as_ref();
            self.stopping |= left.is_some_and(|source| source.listener().is_stopped());
        }
    }

    fn stop(&mut self, listener: &Arc<Listener>) {
        self.stopping = true;
        for source in self.sources.iter_mut().flatten() {
            if Arc::ptr_eq(source.listener(), listener) {
                source.stop(self.cx.poller);
            }
        }
        for slot in 0..self.slots.len() {
            let connection = self.slots[slot].connection.as_ref();
            let stopped = connection.filter(|connection| connection.is_from(listener));
            if let Some(tag) = stopped.map(|connection| connection.tag()) {
                self.touch(tag, |connection, cx| {
                    connection.stop(cx);
                    true
                });
            }
        }
    }

    fn take_in(&mut self, at: usize, engine: &mut Engine<'a>) {
        let Some(Some(source)) = self.sources.get_mut(at) else {
            return;
        };
        let (stage, taken) = match &mut source.kind {
            Kind::Tcp(acceptor) => {
                let acceptor = acceptor.clone();
                ("accept", self.accept(&acceptor, engine))
            }
            Kind::Udp(endpoint) => {
                let endpoint = endpoint.clone();
                ("recv_datagram", self.read(&endpoint, engine))
            }
            Kind::Queries(port) => {
                let (input, incoming) = (&mut self.input, &mut self.incoming);
                let read = port.intake.read(input, incoming, engine, &mut self.cx);
                ("recv_datagram", read.map(|count| self.share(at, count)))
            }
        };
        if let (Err(error), Some(source)) = (taken, &mut self.sources[at]) {
            source.listener().record(stage, None, &error);
            source.unfollow(self.cx.poller);
            self.accept_at = Some(self.cx.now.instant + ACCEPT_RETRY);
        }
    }

    fn share(&mut self, at: usize, count: usize) {
        let Some(source) = &mut self.sources[at] else {
            return;
        };
        let Some(port) = source.port_mut() else {
            return;
        };
        let Some(crew) = &port.crew else {
            return;
        };
        if count == port.outlet.batch {
            if let Some(helper) = crew.call() {
                self.setup.inboxes[helper].post(Event::Help(crew.clone()));
            }
        } else if count == 0 && crew.park(self.setup.at) {
            port.parked = true;
            source.unfollow(self.cx.poller);
        }
    }

    fn accept(&mut self, acceptor: &Acceptor, engine: &mut Engine<'a>) -> io::Result<()> {
        for _ in 0..EVENTS {
            let (stream, peer) = match listen::accept(&acceptor.socket) {
                Ok(accepted) => accepted,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) if accept_may_continue(&error) => continue,
                Err(error) => return Err(error),
            };
            let found = self.find_place(&acceptor.listener, peer, Socket::Own);
            let Some((place, replaced)) = found else {
                continue;
            };
            let accepted = Accepted {
                stream,
                peer,
                place,
                listener: acceptor.listener.clone(),
            };
            // One that replaces another stays here, or this loop would run out of its own.
            if acceptor.deal && !replaced {
                self.dealt = (self.dealt + 1) % self.setup.inboxes.len();
                if self.dealt != self.setup.at {
                    let event = Event::Connection(accepted, acceptor.service.clone());
                    self.setup.inboxes[self.dealt].post(event);
                    continue;
                }
            }
            self.open(accepted, &*acceptor.service, engine);
        }
        Ok(())
    }

    /// Emptied before the handshake that ends the round, as what overflows is lost.
    fn read(&mut self, endpoint: &Rc<Endpoint>, engine: &mut Engine<'a>) -> io::Result<()> {
        for _ in 0..endpoint.batches {
            if self.read_batch(endpoint, engine)? < endpoint.outlet.batch {
                break;
            }
        }
        Ok(())
    }

    fn read_batch(
        &mut self,
        endpoint: &Rc<Endpoint>,
        engine: &mut Engine<'a>,
    ) -> io::Result<usize> {
        let mut input = std::mem::take(&mut self.input);
        let mut incoming = std::mem::take(&mut self.incoming);
        let socket = &endpoint.outlet.socket;
        let received = incoming.receive(socket, &mut input, endpoint.longest);
        let count = incoming.taken.len();
        for (range, client) in incoming.taken.drain(..) {
            self.on_datagram(endpoint, &mut input[range], client, engine);
        }
        (self.input, self.incoming) = (input, incoming);
        received.map(|()| count)
    }

    fn on_datagram(
        &mut self,
        endpoint: &Rc<Endpoint>,
        datagram: &mut [u8],
        client: SocketAddr,
        engine: &mut Engine<'a>,
    ) {
        let (service, listener) = (&endpoint.service, &endpoint.outlet.listener);
        let routes = catch_request(|| service.routes(datagram, client)).unwrap_or_default();
        let known = (routes.into_iter().flatten()).find_map(|route| self.routed(route, listener));
        let known = known.map(|connection| (connection.tag(), connection.is_with(client)));
        if service.ignores(client.ip()) {
            if let Some((tag, true)) = known {
                self.forget(tag.slot);
            }
            return;
        }
        let tag = match known {
            Some((tag, true)) => tag,
            Some((_, false)) => {
                let detail = "datagram for a connection from another address";
                listener.record("connection_migration", Some(client), detail);
                return;
            }
            None => match self.greet(endpoint, datagram, client) {
                Some(tag) => tag,
                None => return,
            },
        };
        self.touch(tag, |connection, cx| {
            connection.take(datagram, engine, cx);
            true
        });
    }

    fn routed(&self, route: Route, listener: &Arc<Listener>) -> Option<&Connection> {
        let slot = *self.routes.get(&route)?;
        let connection = self.slots[slot as usize].connection.as_deref()?;
        connection.is_from(listener).then_some(connection)
    }

    fn greet(
        &mut self,
        endpoint: &Rc<Endpoint>,
        datagram: &[u8],
        client: SocketAddr,
    ) -> Option<Tag> {
        let (service, listener) = (&endpoint.service, &endpoint.outlet.listener);
        if listener.is_stopped() {
            return None;
        }
        let (socket, full) = (endpoint.at, self.cx.connections.is_full());
        let reply = self.cx.outgoing.next(&endpoint.outlet);
        let greeting = catch_request(|| service.greet(socket, datagram, client, full, reply));
        let (route, ticket) = match greeting {
            Ok(Greeting::Open { route, ticket }) => (route, ticket),
            Ok(Greeting::Reply) => {
                self.cx.outgoing.push(client);
                return None;
            }
            Ok(Greeting::Ignore) | Err(_) => return None,
        };
        // Another listener of this loop has it, should two ever pick the same.
        if self.routes.contains_key(&route) {
            return None;
        }
        let (place, _) = self.find_place(listener, client, Socket::Shared)?;
        let share = self.cx.connections.share();
        let (room, now) = (share.room(), self.cx.now.instant);
        let opened = catch_request(|| service.open(socket, route, ticket, client, room, now));
        let session = opened.ok()?;
        let udp = Udp {
            session,
            endpoint: endpoint.clone(),
            client,
            route,
        };
        let tag = self.fill(client.ip(), Socket::Shared, |tag| {
            Connection::over_udp(udp, place, share, tag, now)
        });
        self.routes.insert(route, tag.slot);
        Some(tag)
    }

    fn find_place(
        &mut self,
        listener: &Listener,
        client: SocketAddr,
        socket: Socket,
    ) -> Option<(ConnectionGuard, bool)> {
        let found = match self.cx.connections.try_acquire(socket) {
            Ok(place) => Some((place, false)),
            Err(lack) => self.replace_one(lack, socket).map(|place| (place, true)),
        };
        if found.is_none() {
            let detail = "maximum concurrent connections reached";
            listener.record("connection_limit", Some(client), detail);
        }
        found
    }

    fn replace_one(&mut self, lack: Lack, socket: Socket) -> Option<ConnectionGuard> {
        let place = self.close_next(lack)?.pass_on(socket)?;
        // The memory that connections borrowed goes back a place at a time.
        if self.cx.connections.is_over() {
            self.close_next(Lack::Memory);
        }
        Some(place)
    }

    fn close_next(&mut self, lack: Lack) -> Option<ConnectionGuard> {
        let slots = &mut self.slots;
        let slot = self.networks.next_to_close(lack, |slot| {
            let connection = slots[slot as usize].connection.as_mut();
            connection.is_some_and(|connection| connection.take_use())
        })?;
        if let Some(connection) = &slots[slot as usize].connection {
            connection.record_replaced(self.networks.network(slot));
        }
        self.close(slot)
    }

    fn close(&mut self, slot: u32) -> Option<ConnectionGuard> {
        let connection = self.slots[slot as usize].connection.take()?;
        let route = connection.route();
        let cx = &mut self.cx;
        let place = catch_request(move || connection.close(cx));
        self.vacate(slot, route);
        place.ok()
    }

    fn close_all(&mut self) {
        for slot in 0..self.slots.len() {
            if let Some(connection) = &self.slots[slot].connection {
                connection.record_unanswered();
                self.close(slot as u32);
            }
        }
        self.cx.outgoing.flush();
    }

    fn forget(&mut self, slot: u32) {
        if let Some(connection) = self.slots[slot as usize].connection.take() {
            self.vacate(slot, connection.route());
        }
    }

    fn vacate(&mut self, slot: u32, route: Option<Route>) {
        if let Some(route) = route {
            self.routes.remove(&route);
        }
        self.networks.remove(slot);
        self.slots[slot as usize].held = 0;
        self.free.push(slot);
    }

    fn make_room(&mut self) {
        let Some(mut least) = self.cx.connections.overspent() else {
            return;
        };
        let mut past: Vec<_> = self.holders().filter(|(held, _)| *held > least).collect();
        past.sort_unstable();
        while let Some(part) = self.cx.connections.overspent() {
            let Some((held, slot)) = past.pop().filter(|(held, _)| *held > part) else {
                least = part;
                break;
            };
            self.evict(slot, held);
            least = held;
        }
        if !std::mem::replace(&mut self.asked_for_room, true) {
            let others = self.setup.inboxes.iter().enumerate();
            for (_, inbox) in others.filter(|(at, _)| *at != self.setup.at) {
                inbox.post(Event::GiveWay(least));
            }
        }
    }

    fn give_way(&mut self, to: usize) {
        if let Some((held, slot)) = self.holders().max().filter(|(held, _)| *held > to) {
            self.evict(slot, held);
        }
        self.make_room();
    }

    fn holders(&self) -> impl Iterator<Item = (usize, u32)> + '_ {
        (0..).zip(&self.slots).map(|(at, slot)| (slot.held, at))
    }

    fn evict(&mut self, slot: u32, held: usize) {
        if let Some(connection) = &self.slots[slot as usize].connection {
            connection.record_overspent(self.networks.network(slot), held);
        }
        self.close(slot);
    }

    fn accept_again(&mut self) {
        self.accept_at = None;
        for (at, source) in self.sources.iter_mut().enumerate() {
            let Some(source) = source else {
                continue;
            };
            if let Err(error) = source.follow(self.cx.poller, source_tag(at)) {
                source.listener().record("watch", None, &error);
                self.accept_at = Some(self.cx.now.instant + ACCEPT_RETRY);
            }
        }
    }

    /// The first query usually came along with the connection, so it is read at once.
    fn open(&mut self, accepted: Accepted, service: &dyn Service, engine: &mut Engine<'a>) {
        let (peer, now) = (accepted.peer, self.cx.now.instant);
        let Ok(Some(session)) = catch_request(|| service.open(peer)) else {
            return;
        };
        let stopped = accepted.listener.is_stopped();
        let tag = self.fill(peer.ip(), Socket::Own, |tag| {
            Connection::over_tcp(accepted, session, tag, now)
        });
        if stopped {
            self.touch(tag, |connection, cx| {
                connection.stop(cx);
                true
            });
        }
        self.serve(tag.slot, engine, Connection::on_ready);
    }

    fn fill(
        &mut self,
        client: IpAddr,
        socket: Socket,
        make: impl FnOnce(Tag) -> Connection,
    ) -> Tag {
        let slot = self.free.pop().unwrap_or_else(|| {
            self.slots.push(Slot::default());
            self.slots.len() as u32 - 1
        });
        let tag = self.tag(slot);
        self.slots[slot as usize].connection = Some(Box::new(make(tag)));
        self.networks.add(slot, client, socket);
        tag
    }

    fn tag(&mut self, slot: u32) -> Tag {
        self.generation = self.generation.wrapping_add(1);
        Tag {
            slot,
            generation: self.generation,
            stream: 0,
        }
    }

    fn serve(
        &mut self,
        slot: u32,
        engine: &mut Engine<'a>,
        act: impl FnOnce(&mut Connection, &mut [u8], &mut Engine<'a>, &mut Context<'a>) -> bool,
    ) {
        let place = &mut self.slots[slot as usize];
        let Some(mut connection) = place.connection.take() else {
            return;
        };
        let route = connection.route();
        let (input, cx) = (&mut self.input, &mut self.cx);
        let served = catch_request(move || {
            if act(&mut connection, input, engine, cx) && connection.settle(cx) {
                return Some(connection);
            }
            connection.close(cx);
            None
        });
        let Ok(Some(connection)) = served else {
            self.vacate(slot, route);
            return;
        };
        if connection.waits_for(Next::Room) && !place.waits {
            place.waits = true;
            self.waiting.push_back(slot);
        }
        if connection.waits_for(Next::Handshake) && !place.shakes {
            place.shakes = true;
            self.shaking.push_back(slot);
        }
        if let Some(at) = connection.due(self.cx.idle) {
            self.timers.arm(slot as usize, at);
        }
        let held = connection.held();
        place.held = held;
        place.connection = Some(connection);
        let overspent = self.cx.connections.overspent();
        if overspent.is_some_and(|part| held > part || !self.asked_for_room) {
            self.make_room();
        }
    }

    fn touch(&mut self, tag: Tag, act: impl FnOnce(&mut Connection, &mut Context<'a>) -> bool) {
        let place = &mut self.slots[tag.slot as usize];
        let connection = place.connection.as_mut();
        let Some(connection) = connection.filter(|connection| connection.asked(tag)) else {
            return;
        };
        let cx = &mut self.cx;
        match catch_request(|| act(connection, cx)) {
            Ok(true) if place.answered => {}
            Ok(true) => {
                place.answered = true;
                self.answered.push(tag.slot);
            }
            Ok(false) => drop(self.close(tag.slot)),
            Err(_) => self.forget(tag.slot),
        }
    }

    fn answer(&mut self, tag: Tag, wire: &mut Vec<u8>, then: Then) {
        if tag.slot & SOURCE != 0 {
            let source = self.sources.get_mut((tag.slot & !SOURCE) as usize);
            let port = source.and_then(Option::as_mut).and_then(Source::port_mut);
            if let Some(port) = port.filter(|port| port.tag.generation == tag.generation) {
                port.intake.answer(tag.stream, wire, &mut self.cx);
            }
            return;
        }
        self.touch(tag, |connection, cx| {
            connection.answer(tag.stream, wire, then, cx);
            true
        });
    }

    fn send_answers(&mut self, engine: &mut Engine<'a>) {
        let mut answered = std::mem::take(&mut self.answered);
        for slot in answered.drain(..) {
            self.slots[slot as usize].answered = false;
            self.serve(slot, engine, Connection::send);
        }
        self.answered = answered;
        self.cx.landed.clear();
        self.cx.landed.shrink_to(MAX_DNS_WIRE_LEN);
    }

    fn let_in(&mut self, engine: &mut Engine<'a>) {
        for _ in 0..self.waiting.len() {
            if !engine.lane.has_room() {
                return;
            }
            let Some(slot) = self.waiting.pop_front() else {
                return;
            };
            self.slots[slot as usize].waits = false;
            let turn = Turn {
                queries: 1,
                handshake: false,
            };
            self.serve(slot, engine, |connection, _, engine, cx| {
                !connection.waits_for(Next::Room) || connection.resume(turn, engine, cx)
            });
        }
        let sources = self.sources.iter_mut().flatten();
        for port in sources.filter_map(Source::port_mut) {
            port.intake.let_in(engine, &mut self.cx);
        }
    }

    fn shake_one(&mut self, engine: &mut Engine<'a>) {
        let Some(slot) = self.shaking.pop_front() else {
            return;
        };
        self.slots[slot as usize].shakes = false;
        let turn = Turn {
            queries: u32::MAX,
            handshake: true,
        };
        self.serve(slot, engine, |connection, _, engine, cx| {
            !connection.waits_for(Next::Handshake) || connection.resume(turn, engine, cx)
        });
    }

    fn on_due(&mut self, engine: &mut Engine<'a>) {
        let now = self.cx.now.instant;
        while let Some(slot) = self.timers.due(now) {
            let Some(connection) = &self.slots[slot].connection else {
                continue;
            };
            match connection.due(self.cx.idle) {
                Some(at) if at <= now => self.serve(slot as u32, engine, Connection::on_due),
                Some(at) => self.timers.arm(slot, at),
                None => {}
            }
        }
    }
}

fn source_tag(at: usize) -> u32 {
    WAITER | SOURCE | at as u32
}

struct Sink<'l, 'a>(&'l mut Loop<'a>);

impl LaneSink for Sink<'_, '_> {
    fn answer(&mut self, asker: &Asker, wire: &mut Vec<u8>) {
        let then = Then::Done {
            paid: 0,
            close: wire.is_empty(),
        };
        self.0.answer(asker.tag, wire, then);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/stream/event_loop.rs"]
mod tests;
