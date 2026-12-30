//! One connection: what it holds unfinished, and what closes it.

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::admission::{ConnectionGuard, ConnectionLimiter};
use onetdns_core::memory::Share;
use onetdns_core::poll::{Interest, Poller, Watch, WAITER};
use onetdns_core::tcp::{DRAIN_IDLE, DRAIN_LIMIT};
use onetdns_core::workers::{waiting_bytes, Flow, Refused};
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_proto::Writer;

use super::fallback::{Fallbacks, Query, Task};
use super::inbox::{Accepted, Promise, Then};
use super::networks::Network;
use super::{Left, Listener, Next, Place, Received, Session, MESSAGE_DEADLINE};
use crate::{Asker, Lane, LaneDisposition, Now, RequestCtx, Tag};

#[cfg(feature = "test-session")]
mod test_session;
#[cfg(feature = "test-session")]
pub use test_session::TestSession;

pub(super) struct Engine<'a> {
    pub lane: Box<dyn Lane + 'a>,
    pub writer: Writer,
}

pub(super) struct Context<'a> {
    pub poller: &'a Poller,
    pub fallbacks: &'a Arc<Fallbacks>,
    pub connections: &'a Arc<ConnectionLimiter>,
    pub out: Vec<u8>,
    pub now: Now,
    /// What the handler sets for every listener.
    pub idle: Option<Duration>,
}

/// What a connection may do with the input it has before others have had their turn.
#[derive(Clone, Copy)]
pub(super) struct Turn {
    /// How many queries may be left unanswered.
    pub queries: u32,
    pub handshake: bool,
}

impl Turn {
    const ORDINARY: Self = Self {
        queries: u32::MAX,
        handshake: false,
    };
}

#[derive(Default)]
struct InFlight {
    count: u32,
    flow: Flow,
    /// Taken when the connection first holds something: most never do.
    share: Option<Share>,
}

impl InFlight {
    fn resize(&mut self, from: &ConnectionLimiter, current: usize, target: usize) -> bool {
        current == target
            || self
                .share
                .get_or_insert_with(|| from.share())
                .resize(current, target)
    }

    /// False when there is no memory for the query, or no thread.
    fn leave(
        &mut self,
        connections: &ConnectionLimiter,
        fallbacks: &Arc<Fallbacks>,
        len: usize,
        make: impl FnOnce(usize) -> Task,
    ) -> bool {
        let paid = waiting_bytes::<Task>() + len;
        if !self.resize(connections, 0, paid) {
            return false;
        }
        let left = match fallbacks.submit_in_turn(&mut self.flow, paid, || make(paid)) {
            // With every place for an extra thread taken, one of the pool's own starts.
            Err(Refused::Unserved(make)) => {
                fallbacks.start(1).is_ok() && fallbacks.hold_with(paid, make).is_ok()
            }
            left => left.is_ok(),
        };
        if !left {
            self.resize(connections, paid, 0);
        }
        left
    }
}

/// When a connection was last used.
struct Use {
    last: Instant,
    /// It was used since it was last passed over for closing.
    fresh: bool,
}

impl Use {
    /// A connection that has yet to ask anything is of no use so far.
    fn none(now: Instant) -> Self {
        Self {
            last: now,
            fresh: false,
        }
    }

    fn at(now: Instant) -> Self {
        Self {
            last: now,
            fresh: true,
        }
    }
}

pub enum Asked<'a> {
    Answer(&'a [u8]),

    /// The answer comes through `Session::answer`.
    Later,

    /// The lane has no room. Ask again once `Next::Room` is met.
    Full,

    /// It gets no answer, and the connection is to close.
    Silent,
}

pub struct Queries<'a> {
    lane: &'a mut dyn Lane,
    writer: &'a mut Writer,
    in_flight: &'a mut InFlight,
    used: &'a mut Use,
    connections: &'a ConnectionLimiter,
    fallbacks: &'a Arc<Fallbacks>,
    tag: Tag,
    received: Instant,
    now: Now,
    turn: Turn,
}

impl Queries<'_> {
    pub fn now(&self) -> Instant {
        self.now.instant
    }

    /// Whether it is the connection's turn for the work of a handshake. If not, `Next::Handshake`
    /// brings one.
    pub fn handshake(&self) -> bool {
        self.turn.handshake
    }

    /// What comes ahead of the first query is over, so the wait for it begins.
    pub fn begin(&mut self) {
        self.used.last = self.now.instant;
    }

    /// `stream` comes back with the answer.
    pub fn ask(&mut self, stream: u32, packet: &[u8], ctx: &RequestCtx<'_>) -> Asked<'_> {
        if self.turn.queries == 0 {
            return Asked::Full;
        }
        *self.used = Use::at(self.now.instant);
        let tag = Tag { stream, ..self.tag };
        let received = self.received;
        self.writer.clear();
        let lane = &mut self.lane;
        match lane.submit(packet, ctx, tag, received, self.now, self.writer) {
            LaneDisposition::Respond if self.writer.buf.is_empty() => return Asked::Silent,
            LaneDisposition::Respond => return Asked::Answer(&self.writer.buf),
            LaneDisposition::Full => return Asked::Full,
            LaneDisposition::Submitted => {}
            LaneDisposition::Fallback => {
                let make = |paid| {
                    Task::Query(Query {
                        packet: packet.into(),
                        asker: Asker {
                            src: ctx.src,
                            transport: ctx.transport,
                            tag,
                        },
                        identity: ctx.auth_identity.map(Box::from),
                        received,
                        paid,
                    })
                };
                let in_flight = &mut self.in_flight;
                if !in_flight.leave(self.connections, self.fallbacks, packet.len(), make) {
                    return Asked::Silent;
                }
            }
        }
        self.turn.queries -= 1;
        self.in_flight.count += 1;
        Asked::Later
    }

    /// Runs `job` where it may wait, and answers with what it returns; None closes the connection.
    /// False when there is no memory for the bytes it `holds`, or no thread.
    pub fn run(
        &mut self,
        stream: u32,
        holds: usize,
        job: impl FnOnce() -> Option<Vec<u8>> + Send + 'static,
    ) -> bool {
        let inbox = self.fallbacks.work().inbox.clone();
        let tag = Tag { stream, ..self.tag };
        let make = |paid| Task::Job(Promise::new(inbox, tag, paid), Box::new(job));
        let in_flight = &mut self.in_flight;
        if !in_flight.leave(self.connections, self.fallbacks, holds, make) {
            return false;
        }
        *self.used = Use::at(self.now.instant);
        self.in_flight.count += 1;
        true
    }

    /// For what the handler does not answer. None when there is no memory for the bytes it `holds`
    /// until it is kept.
    pub fn promise(&mut self, stream: u32, holds: usize) -> Option<Promise> {
        if !self.in_flight.resize(self.connections, 0, holds) {
            return None;
        }
        *self.used = Use::at(self.now.instant);
        self.in_flight.count += 1;
        let inbox = self.fallbacks.work().inbox.clone();
        let tag = Tag { stream, ..self.tag };
        Some(Promise::new(inbox, tag, holds))
    }
}

/// Dropped in field order, so the socket closes before its place is free. Its methods return false
/// for it to close.
pub(super) struct Connection {
    watch: Watch,
    stream: TcpStream,
    session: Box<dyn Session>,
    tag: Tag,
    next: Next,
    unread: Vec<u8>,
    /// Output the socket had no room for, sent up to `sent`.
    out: Vec<u8>,
    sent: usize,
    /// What `unread`, `out` and the session take of the connection's share.
    paid: usize,
    in_flight: InFlight,
    received: Instant,
    /// By a query or an answer. What asks nothing keeps nothing open.
    used: Use,
    /// When the client must have taken more of `out`.
    taken_by: Instant,
    /// Who waits for `out` to have left.
    more: Vec<Sender<()>>,
    /// Why the client's input ended.
    cut: Option<ErrorKind>,
    place: ConnectionGuard,
    listener: Arc<Listener>,
}

impl Connection {
    pub(super) fn new(
        accepted: Accepted,
        session: Box<dyn Session>,
        tag: Tag,
        now: Instant,
    ) -> Self {
        Self {
            watch: Watch::default(),
            stream: accepted.stream,
            session,
            tag,
            next: Next::Input,
            unread: Vec::new(),
            out: Vec::new(),
            sent: 0,
            paid: 0,
            in_flight: InFlight::default(),
            received: now,
            used: Use::none(now),
            taken_by: now,
            more: Vec::new(),
            cut: None,
            place: accepted.place,
            listener: accepted.listener,
        }
    }

    pub(super) fn asked(&self, tag: Tag) -> bool {
        self.tag.generation == tag.generation
    }

    pub(super) fn tag(&self) -> Tag {
        self.tag
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.listener.stopped.get().is_some()
    }

    pub(super) fn is_from(&self, listener: &Arc<Listener>) -> bool {
        Arc::ptr_eq(&self.listener, listener)
    }

    /// Whether it was used since this was last asked.
    pub(super) fn take_use(&mut self) -> bool {
        std::mem::take(&mut self.used.fresh)
    }

    /// Tells that it closes for a new connection.
    pub(super) fn record_replaced(&self, network: &Network) {
        let Network { address, count, .. } = network;
        self.listener.record(
            "connection_limit",
            None,
            format_args!("closed one of {count} connections from {address} for a new one"),
        );
    }

    pub(super) fn wants_to_leave(&self) -> bool {
        self.next == Next::Leave && self.out.is_empty()
    }

    pub(super) fn wants_room(&self) -> bool {
        self.next == Next::Room && self.out.is_empty()
    }

    pub(super) fn wants_handshake(&self) -> bool {
        self.next == Next::Handshake && self.out.is_empty()
    }

    pub(super) fn on_ready(
        &mut self,
        input: &mut [u8],
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        if self.next == Next::Input && self.out.is_empty() {
            self.read(input, engine, cx)
        } else {
            self.send(input, engine, cx)
        }
    }

    pub(super) fn read(
        &mut self,
        input: &mut [u8],
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        let input = match self.stream.read(input) {
            // The client may still wait for the answers to what it asked.
            Ok(0) => {
                self.cut = Some(ErrorKind::UnexpectedEof);
                self.end();
                return true;
            }
            Ok(count) => &mut input[..count],
            Err(error) => {
                let kind = error.kind();
                if matches!(kind, ErrorKind::WouldBlock | ErrorKind::Interrupted) {
                    return true;
                }
                self.cut = Some(kind);
                return false;
            }
        };
        self.received = cx.now.instant;
        if !self.unread.is_empty() {
            self.unread.extend_from_slice(input);
            return self.resume(Turn::ORDINARY, engine, cx);
        }
        let Some(used) = self.receive(input, Turn::ORDINARY, engine, cx) else {
            return false;
        };
        self.unread.extend_from_slice(&input[used..]);
        true
    }

    pub(super) fn resume(
        &mut self,
        turn: Turn,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        let mut unread = std::mem::take(&mut self.unread);
        let Some(used) = self.receive(&mut unread, turn, engine, cx) else {
            return false;
        };
        if used < unread.len() {
            unread.drain(..used);
            self.unread = unread;
        }
        true
    }

    /// None closes the connection.
    fn receive(
        &mut self,
        input: &mut [u8],
        turn: Turn,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> Option<usize> {
        debug_assert!(self.out.is_empty());
        let mut queries = Queries {
            lane: &mut *engine.lane,
            writer: &mut engine.writer,
            in_flight: &mut self.in_flight,
            used: &mut self.used,
            connections: cx.connections,
            fallbacks: cx.fallbacks,
            tag: self.tag,
            received: self.received,
            now: cx.now,
            turn,
        };
        cx.out.clear();
        let Received { used, next } = self.session.receive(input, &mut queries, &mut cx.out);
        self.next = next;
        if !cx.out.is_empty() {
            let sent = write_some(&self.stream, &cx.out).ok()?;
            if sent < cx.out.len() {
                self.out.extend_from_slice(&cx.out[sent..]);
                self.taken_by = cx.now.instant + MESSAGE_DEADLINE;
            }
        }
        Some(if next == Next::End { input.len() } else { used })
    }

    pub(super) fn send(
        &mut self,
        _: &mut [u8],
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        if !self.out.is_empty() {
            let Ok(count) = write_some(&self.stream, &self.out[self.sent..]) else {
                return false;
            };
            self.sent += count;
            let now = cx.now.instant;
            if self.sent < self.out.len() {
                // What it took earns the client the time the largest message gives for as much.
                let earned = MESSAGE_DEADLINE * count as u32 / MAX_DNS_WIRE_LEN as u32;
                self.taken_by = (self.taken_by + earned).min(now + MESSAGE_DEADLINE);
                return true;
            }
            self.out = Vec::new();
            self.sent = 0;
            self.used = Use::at(now);
            for more in std::mem::take(&mut self.more) {
                let _ = more.send(());
            }
        }
        self.next != Next::Output || self.resume(Turn::ORDINARY, engine, cx)
    }

    pub(super) fn answer(&mut self, stream: u32, wire: &[u8], then: Then, now: Instant) {
        if self.out.is_empty() {
            self.taken_by = now + MESSAGE_DEADLINE;
        }
        self.used = Use::at(now);
        let gone = wire.is_empty() && !matches!(then, Then::Done { close: false, .. });
        if !gone && !self.session.answer(stream, wire, &mut self.out) {
            self.end();
        }
        match then {
            Then::More(more) => self.more.push(more),
            Then::Done { paid, close } => {
                self.in_flight.count -= 1;
                if let Some(share) = &self.in_flight.share {
                    share.resize(paid, 0);
                }
                if close {
                    self.end();
                }
            }
        }
    }

    /// The listener has stopped.
    pub(super) fn stop(&mut self, now: Instant) {
        if self.out.is_empty() {
            self.taken_by = now + MESSAGE_DEADLINE;
        }
        if self.next != Next::End {
            self.session.stop(&mut self.out);
        }
    }

    pub(super) fn leave(mut self, cx: &Context<'_>) {
        // The poller may watch the socket for as long as whoever takes it holds it.
        if let Err(error) = self.watch.end(cx.poller, &self.stream) {
            self.listener.record("watch", None, &error);
            return;
        }
        self.session.leave(Left {
            stream: self.stream,
            unread: self.unread,
            place: Place::new(self.place, &self.listener),
        });
    }

    /// The connection closes once the queries asked on it have ended.
    fn end(&mut self) {
        self.next = Next::End;
        self.unread = Vec::new();
    }

    pub(super) fn is_overdue(&mut self) {
        self.cut = Some(ErrorKind::TimedOut);
    }

    /// Closes after the last words of the session. A client that was told to leave cut nothing
    /// short. The place it returns is free once dropped.
    pub(super) fn close(mut self, cx: &mut Context<'_>) -> ConnectionGuard {
        let cut = self.cut.filter(|_| self.listener.stopped.get().is_none());
        cx.out.clear();
        self.session.close(cut, &mut cx.out);
        if self.out.is_empty() && !cx.out.is_empty() {
            let _ = write_some(&self.stream, &cx.out);
        }
        self.place
    }

    pub(super) fn hold(
        &mut self,
        asker: Asker,
        packet: Box<[u8]>,
        received: Instant,
        cx: &Context<'_>,
    ) -> bool {
        let len = packet.len();
        self.in_flight
            .leave(cx.connections, cx.fallbacks, len, |paid| {
                Task::Query(Query {
                    packet,
                    asker,
                    identity: None,
                    received,
                    paid,
                })
            })
    }

    pub(super) fn settle(&mut self, cx: &Context<'_>) -> bool {
        let interest = match self.next {
            _ if !self.out.is_empty() => Some(Interest::Write),
            Next::Output => Some(Interest::Write),
            Next::Input => Some(Interest::Read),
            Next::End if self.in_flight.count == 0 => return false,
            Next::Room | Next::Handshake | Next::Leave | Next::End => None,
        };
        let held = self.unread.capacity() + self.out.capacity() + self.session.held();
        if !self.in_flight.resize(cx.connections, self.paid, held) {
            return false;
        }
        self.paid = held;
        let watched = match interest {
            Some(interest) => {
                let tag = WAITER | self.tag.slot;
                self.watch.follow(cx.poller, &self.stream, interest, tag)
            }
            None => self.watch.end(cx.poller, &self.stream),
        };
        if let Err(error) = &watched {
            self.listener.record("watch", None, error);
        }
        watched.is_ok()
    }

    /// When the connection closes should nothing happen on it. None while it waits for the server.
    pub(super) fn due(&self, idle: Option<Duration>) -> Option<Instant> {
        let stopped = self.listener.stopped.get();
        let at = if !self.out.is_empty() {
            Some(self.taken_by)
        } else if !matches!(self.next, Next::Input | Next::Handshake) {
            None
        } else if let Some(by) = self.session.deadline() {
            Some(by)
        } else {
            let idle = idle.unwrap_or(self.listener.idle);
            let idle = stopped.map_or(idle, |_| idle.min(DRAIN_IDLE));
            (self.in_flight.count == 0).then(|| self.used.last + idle)
        };
        let last = stopped.map(|stopped| *stopped + DRAIN_LIMIT);
        at.into_iter().chain(last).min()
    }
}

fn write_some(mut stream: &TcpStream, bytes: &[u8]) -> io::Result<usize> {
    loop {
        match stream.write(bytes) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(0),
            written => return written,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/stream/connection.rs"]
mod tests;
