//! One loop: a thread that accepts connections, reads what their clients ask and sends the answers.

use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::TcpListener;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::admission::{ConnectionGuard, ConnectionLimiter};
use onetdns_core::isolation::catch_request;
use onetdns_core::listen::{self, accept_may_continue, ACCEPT_RETRY, LISTEN_BACKLOG};
use onetdns_core::memory::queue_room;
use onetdns_core::poll::{Interest, Poller, Ready, Watch, WAITER};
use onetdns_core::timers::Timers;
use onetdns_core::workers::Pool;
use onetdns_proto::Writer;

use super::connection::{Connection, Context, Engine, Turn};
use super::fallback::{Fallbacks, Resolve};
use super::inbox::{Accepted, Event, Inbox, Listen, Then};
use super::networks::Networks;
use super::Listener;
use crate::{observe, Asker, Handler, LaneSink, Now, Tag};

const INBOX: u32 = u32::MAX;

/// Set in the tags of listening sockets, next to their number. Other tags are slots.
const ACCEPTOR: u32 = WAITER >> 1;

/// What one connection may bring in a round, so a client that sends much waits its turn.
const READ_BYTES: usize = 16 << 10;

pub(super) struct Setup {
    pub at: usize,
    pub inboxes: Arc<[Arc<Inbox>]>,
    pub handler: Arc<dyn Handler>,
    pub connections: Arc<ConnectionLimiter>,
}

/// Lets nobody wait for a loop that has ended, or that panicked.
struct Ended<'a> {
    inbox: &'a Inbox,
    fallbacks: &'a Fallbacks,
}

impl Drop for Ended<'_> {
    fn drop(&mut self) {
        self.inbox.close();
        self.fallbacks.abandon(None);
    }
}

pub(super) fn run(setup: &Setup, started: Sender<io::Result<()>>) {
    let inbox = &setup.inboxes[setup.at];
    let resolve = Resolve {
        handler: setup.handler.clone(),
        inbox: inbox.clone(),
    };
    // What waits there is bounded by what each connection may hold.
    let fallbacks = Pool::taking_turns("onetdns-tcp-spare", resolve, usize::MAX);
    let _ended = Ended {
        inbox,
        fallbacks: &fallbacks,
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
            fallbacks: &fallbacks,
            connections: &setup.connections,
            out: Vec::new(),
            now: Now::read(),
            idle: None,
        },
    );
    while serving.turn(&mut engine) {}
}

/// `_reading` goes last: a stop waits until no loop holds one.
struct Acceptor {
    watch: Watch,
    socket: Arc<TcpListener>,
    listener: Arc<Listener>,
    deal: bool,
    _reading: Sender<()>,
}

impl Acceptor {
    fn follow(&mut self, poller: &Poller, at: usize) -> io::Result<()> {
        let tag = WAITER | ACCEPTOR | at as u32;
        self.watch
            .follow(poller, &*self.socket, Interest::Read, tag)
    }
}

/// Its flags keep it from entering `waiting`, `shaking` or `answered` twice, also for its next
/// connection.
#[derive(Default)]
struct Slot {
    connection: Option<Box<Connection>>,
    waits: bool,
    shakes: bool,
    answered: bool,
}

struct Loop<'a> {
    setup: &'a Setup,
    cx: Context<'a>,
    input: Box<[u8]>,
    acceptors: Vec<Option<Acceptor>>,
    slots: Vec<Slot>,
    free: Vec<u32>,
    networks: Networks,
    timers: Timers,
    waiting: VecDeque<u32>,
    /// Whose handshake goes on, one a round: its public key operations take longer than anything
    /// else the loop does.
    shaking: VecDeque<u32>,
    answered: Vec<u32>,
    events: Vec<Event>,
    ready: Vec<Ready>,
    generation: u32,
    dealt: usize,
    /// When to watch the listening sockets again after one failed.
    accept_at: Option<Instant>,
    /// Whether more listeners may come.
    open: bool,
}

impl<'a> Loop<'a> {
    fn new(setup: &'a Setup, cx: Context<'a>) -> Self {
        Self {
            setup,
            cx,
            input: vec![0; READ_BYTES].into_boxed_slice(),
            acceptors: Vec::new(),
            slots: Vec::new(),
            free: Vec::new(),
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
            open: true,
        }
    }

    /// False once the loop has nothing left to do.
    fn turn(&mut self, engine: &mut Engine<'a>) -> bool {
        let mut ready = std::mem::take(&mut self.ready);
        let patience = self.patience(engine);
        if let Err(error) = self.cx.poller.wait(&mut ready, patience) {
            observe::record_error("tcp", "wait", None, &error);
            std::thread::sleep(ACCEPT_RETRY);
        }
        let handler = &self.setup.handler;
        handler.begin_round();
        self.cx.now = Now::read();
        self.cx.idle = handler.stream_idle_timeout();

        let mut woken = false;
        ready.retain(|event| {
            match event.tag {
                INBOX => woken = true,
                tag if tag & WAITER == 0 => return true,
                tag if tag & ACCEPTOR != 0 => {
                    self.accept((tag & !(WAITER | ACCEPTOR)) as usize, engine);
                }
                tag => self.serve(tag & !WAITER, engine, Connection::on_ready),
            }
            false
        });
        if woken {
            self.take_events(engine);
        }
        let now = self.cx.now.instant;
        let (lane, writer) = (&mut engine.lane, &mut engine.writer);
        // Upstream replies are outside input, so a panic one raises ends only this pass.
        let _ = catch_request(|| lane.advance(&ready, now, writer, &mut Sink(self)));
        self.ready = ready;

        self.send_answers(engine);
        self.let_in(engine);
        self.shake_one(engine);
        self.close_due();
        if self.accept_at.is_some_and(|at| at <= now) {
            self.accept_again();
        }
        handler.end_round();
        self.open || self.free.len() < self.slots.len()
    }

    fn patience(&self, engine: &mut Engine<'a>) -> Option<Duration> {
        if !self.shaking.is_empty() || (!self.waiting.is_empty() && engine.lane.has_room()) {
            return Some(Duration::ZERO);
        }
        let times = [
            self.timers.next_due(),
            engine.lane.next_wake(),
            self.accept_at,
        ];
        let next = times.into_iter().flatten().min()?;
        Some(next.saturating_duration_since(Instant::now()))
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
                Event::Listen(listen) => self.listen(listen),
                Event::Stop(listener) => self.stop(&listener),
                Event::Connection(accepted) => self.open(accepted, engine),
                Event::Answer { tag, wire, then } => self.answer(tag, &wire, then),
                Event::End => self.open = false,
            }
        }
        if let Some(room) = room {
            events.shrink_to(room);
        }
        self.events = events;
    }

    fn listen(&mut self, listen: Listen) {
        let mut acceptor = Acceptor {
            watch: Watch::default(),
            socket: listen.socket,
            listener: listen.listener,
            deal: listen.deal,
            _reading: listen.reading,
        };
        let free = self.acceptors.iter().position(Option::is_none);
        let at = free.unwrap_or(self.acceptors.len());
        let watched = acceptor.follow(self.cx.poller, at);
        if watched.is_ok() {
            if at == self.acceptors.len() {
                self.acceptors.push(None);
            }
            self.acceptors[at] = Some(acceptor);
        }
        let _ = listen.outcome.send(watched);
    }

    fn stop(&mut self, listener: &Arc<Listener>) {
        for place in &mut self.acceptors {
            let stopped = |acceptor: &mut Acceptor| Arc::ptr_eq(&acceptor.listener, listener);
            if let Some(mut acceptor) = place.take_if(stopped) {
                // A duplicate another process or listener holds would keep it watched.
                let _ = acceptor.watch.end(self.cx.poller, &*acceptor.socket);
            }
        }
        for slot in 0..self.slots.len() {
            let connection = self.slots[slot].connection.as_ref();
            let stopped = connection.filter(|connection| connection.is_from(listener));
            if let Some(tag) = stopped.map(|connection| connection.tag()) {
                self.touch(tag, |connection, cx| {
                    connection.stop(cx.now.instant);
                    true
                });
            }
        }
    }

    fn accept(&mut self, at: usize, engine: &mut Engine<'a>) {
        let Some(mut acceptor) = self.acceptors.get_mut(at).and_then(Option::take) else {
            return;
        };
        for _ in 0..LISTEN_BACKLOG {
            let (stream, peer) = match listen::accept(&acceptor.socket) {
                Ok(accepted) => accepted,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) if accept_may_continue(&error) => continue,
                Err(error) => {
                    acceptor.listener.record("accept", None, &error);
                    let _ = acceptor.watch.end(self.cx.poller, &*acceptor.socket);
                    self.accept_at = Some(self.cx.now.instant + ACCEPT_RETRY);
                    break;
                }
            };
            let place = self.cx.connections.try_acquire();
            // One that replaces another stays here, or this loop would run out of its own.
            let deal = acceptor.deal && place.is_some();
            let Some(place) = place.or_else(|| self.replace_one()) else {
                let detail = "maximum concurrent connections reached";
                acceptor
                    .listener
                    .record("connection_limit", Some(peer), detail);
                continue;
            };
            let accepted = Accepted {
                stream,
                peer,
                place,
                listener: acceptor.listener.clone(),
            };
            if deal {
                self.dealt = (self.dealt + 1) % self.setup.inboxes.len();
                if self.dealt != self.setup.at {
                    self.setup.inboxes[self.dealt].post(Event::Connection(accepted));
                    continue;
                }
            }
            self.open(accepted, engine);
        }
        self.acceptors[at] = Some(acceptor);
    }

    /// The place of a connection that closes for a new one. None when this loop has none.
    fn replace_one(&mut self) -> Option<ConnectionGuard> {
        let place = self.close_next()?;
        // The memory that connections borrowed goes back a place at a time.
        if self.cx.connections.is_over() {
            self.close_next();
        }
        Some(place)
    }

    fn close_next(&mut self) -> Option<ConnectionGuard> {
        let slots = &mut self.slots;
        let slot = self.networks.next_to_close(|slot| {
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
        let cx = &mut self.cx;
        let place = catch_request(move || connection.close(cx));
        self.vacate(slot);
        place.ok()
    }

    fn vacate(&mut self, slot: u32) {
        self.networks.remove(slot);
        self.free.push(slot);
    }

    fn accept_again(&mut self) {
        self.accept_at = None;
        for (at, acceptor) in self.acceptors.iter_mut().enumerate() {
            let Some(acceptor) = acceptor else {
                continue;
            };
            if let Err(error) = acceptor.follow(self.cx.poller, at) {
                acceptor.listener.record("watch", None, &error);
                self.accept_at = Some(self.cx.now.instant + ACCEPT_RETRY);
            }
        }
    }

    /// The first query usually came along with the connection, so it is read at once.
    fn open(&mut self, accepted: Accepted, engine: &mut Engine<'a>) {
        let peer = accepted.peer;
        let Ok(Some(session)) = catch_request(|| accepted.listener.service.open(peer)) else {
            return;
        };
        let slot = self.free.pop().unwrap_or_else(|| {
            self.slots.push(Slot::default());
            self.slots.len() as u32 - 1
        });
        self.generation = self.generation.wrapping_add(1);
        let tag = Tag {
            slot,
            generation: self.generation,
            stream: 0,
        };
        let mut connection = Connection::new(accepted, session, tag, self.cx.now.instant);
        if connection.is_stopped() {
            connection.stop(self.cx.now.instant);
        }
        self.slots[slot as usize].connection = Some(Box::new(connection));
        self.networks.add(slot, peer.ip());
        self.serve(slot, engine, Connection::read);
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
        let (input, cx) = (&mut self.input, &mut self.cx);
        let served = catch_request(move || {
            if act(&mut connection, input, engine, cx) {
                if connection.wants_to_leave() {
                    connection.leave(cx);
                    return None;
                }
                if connection.settle(cx) {
                    return Some(connection);
                }
            }
            connection.close(cx);
            None
        });
        let Ok(Some(connection)) = served else {
            self.vacate(slot);
            return;
        };
        if connection.wants_room() && !place.waits {
            place.waits = true;
            self.waiting.push_back(slot);
        }
        if connection.wants_handshake() && !place.shakes {
            place.shakes = true;
            self.shaking.push_back(slot);
        }
        if let Some(at) = connection.due(self.cx.idle) {
            self.timers.arm(slot as usize, at);
        }
        place.connection = Some(connection);
    }

    /// What `act` adds leaves at the end of the round, along with what other answers add.
    fn touch(&mut self, tag: Tag, act: impl FnOnce(&mut Connection, &Context<'a>) -> bool) {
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
            Err(_) => {
                place.connection = None;
                self.vacate(tag.slot);
            }
        }
    }

    fn answer(&mut self, tag: Tag, wire: &[u8], then: Then) {
        self.touch(tag, |connection, cx| {
            connection.answer(tag.stream, wire, then, cx.now.instant);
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
    }

    /// Each connection that waits gets one place in turn.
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
                !connection.wants_room() || connection.resume(turn, engine, cx)
            });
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
            !connection.wants_handshake() || connection.resume(turn, engine, cx)
        });
    }

    fn close_due(&mut self) {
        let now = self.cx.now.instant;
        while let Some(slot) = self.timers.due(now) {
            let Some(connection) = &mut self.slots[slot].connection else {
                continue;
            };
            match connection.due(self.cx.idle) {
                Some(at) if at <= now => {
                    connection.is_overdue();
                    self.close(slot as u32);
                }
                Some(at) => self.timers.arm(slot, at),
                None => {}
            }
        }
    }
}

struct Sink<'l, 'a>(&'l mut Loop<'a>);

impl LaneSink for Sink<'_, '_> {
    fn answer(&mut self, asker: &Asker, wire: &[u8]) {
        let then = Then::Done {
            paid: 0,
            close: wire.is_empty(),
        };
        self.0.answer(asker.tag, wire, then);
    }

    fn hold(&mut self, asker: Asker, packet: Box<[u8]>, received: Instant) {
        self.0.touch(asker.tag, |connection, cx| {
            connection.hold(asker, packet, received, cx)
        });
    }
}

#[cfg(test)]
#[path = "../../tests/unit/stream/event_loop.rs"]
mod tests;
