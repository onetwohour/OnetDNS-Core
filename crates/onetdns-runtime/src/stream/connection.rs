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

use super::fallback::{Fallbacks, Query};
use super::inbox::{Accepted, Then};
use super::{record_accept_error, Listener, Next, Received, Session, MESSAGE_DEADLINE};
use crate::{Asker, Lane, LaneDisposition, Now, RequestCtx, Tag};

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
    pub idle: Duration,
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
        make: impl FnOnce(usize) -> Query,
    ) -> bool {
        let paid = waiting_bytes::<Query>() + len;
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
    connections: &'a ConnectionLimiter,
    fallbacks: &'a Arc<Fallbacks>,
    tag: Tag,
    received: Instant,
    now: Now,
    /// How many more may be left unanswered.
    turns: u32,
}

impl Queries<'_> {
    pub fn now(&self) -> Instant {
        self.now.instant
    }

    /// `stream` comes back with the answer.
    pub fn ask(&mut self, stream: u32, packet: &[u8], ctx: &RequestCtx<'_>) -> Asked<'_> {
        if self.turns == 0 {
            return Asked::Full;
        }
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
                let make = |paid| Query {
                    packet: packet.into(),
                    asker: Asker {
                        src: ctx.src,
                        transport: ctx.transport,
                        tag,
                    },
                    identity: ctx.auth_identity.map(Box::from),
                    received,
                    paid,
                };
                let in_flight = &mut self.in_flight;
                if !in_flight.leave(self.connections, self.fallbacks, packet.len(), make) {
                    return Asked::Silent;
                }
            }
        }
        self.turns -= 1;
        self.in_flight.count += 1;
        Asked::Later
    }
}

/// Dropped in field order: the socket closes before its place is free, and the listener goes
/// last. Its methods return false for it to close.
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
    /// What `unread` and `out` take of the connection's share.
    paid: usize,
    in_flight: InFlight,
    received: Instant,
    idle_since: Instant,
    /// When the client must have taken more of `out`.
    taken_by: Instant,
    /// Who waits for `out` to have left.
    more: Vec<Sender<()>>,
    _place: ConnectionGuard,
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
            idle_since: now,
            taken_by: now,
            more: Vec::new(),
            _place: accepted.place,
            listener: accepted.listener,
        }
    }

    pub(super) fn asked(&self, tag: Tag) -> bool {
        self.tag.generation == tag.generation
    }

    pub(super) fn is_from(&self, listener: &Arc<Listener>) -> bool {
        Arc::ptr_eq(&self.listener, listener)
    }

    pub(super) fn wants_room(&self) -> bool {
        self.next == Next::Room && self.out.is_empty()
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
                self.next = Next::End;
                self.unread = Vec::new();
                return true;
            }
            Ok(count) => &input[..count],
            Err(error) => {
                return matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
            }
        };
        self.received = cx.now.instant;
        self.idle_since = cx.now.instant;
        if !self.unread.is_empty() {
            self.unread.extend_from_slice(input);
            return self.resume(u32::MAX, engine, cx);
        }
        let Some(used) = self.receive(input, u32::MAX, engine, cx) else {
            return false;
        };
        self.unread.extend_from_slice(&input[used..]);
        true
    }

    pub(super) fn resume(
        &mut self,
        turns: u32,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        let mut unread = std::mem::take(&mut self.unread);
        let Some(used) = self.receive(&unread, turns, engine, cx) else {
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
        input: &[u8],
        turns: u32,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> Option<usize> {
        debug_assert!(self.out.is_empty());
        let mut queries = Queries {
            lane: &mut *engine.lane,
            writer: &mut engine.writer,
            in_flight: &mut self.in_flight,
            connections: cx.connections,
            fallbacks: cx.fallbacks,
            tag: self.tag,
            received: self.received,
            now: cx.now,
            turns,
        };
        cx.out.clear();
        let Received { used, next } = self.session.receive(input, &mut queries, &mut cx.out);
        self.next = next;
        if !cx.out.is_empty() {
            let sent = write_some(&self.stream, &cx.out).ok()?;
            if sent < cx.out.len() {
                self.out.extend_from_slice(&cx.out[sent..]);
                self.taken_by = cx.now.instant + MESSAGE_DEADLINE;
            } else {
                self.idle_since = cx.now.instant;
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
            self.idle_since = now;
            for more in std::mem::take(&mut self.more) {
                let _ = more.send(());
            }
        }
        self.next != Next::Output || self.resume(u32::MAX, engine, cx)
    }

    pub(super) fn answer(&mut self, stream: u32, wire: &[u8], then: Then, now: Instant) {
        if self.out.is_empty() {
            self.taken_by = now + MESSAGE_DEADLINE;
        }
        if !wire.is_empty() {
            self.session.answer(stream, wire, &mut self.out);
        }
        match then {
            Then::More(more) => self.more.push(more),
            Then::Done { paid, close } => {
                self.in_flight.count -= 1;
                if let Some(share) = &self.in_flight.share {
                    share.resize(paid, 0);
                }
                if close {
                    self.next = Next::End;
                    self.unread = Vec::new();
                }
            }
        }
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
            .leave(cx.connections, cx.fallbacks, len, |paid| Query {
                packet,
                asker,
                identity: None,
                received,
                paid,
            })
    }

    pub(super) fn settle(&mut self, cx: &Context<'_>) -> bool {
        let interest = match self.next {
            _ if !self.out.is_empty() => Some(Interest::Write),
            Next::Output => Some(Interest::Write),
            Next::Input => Some(Interest::Read),
            Next::End if self.in_flight.count == 0 => return false,
            Next::Room | Next::End => None,
        };
        let held = self.unread.capacity() + self.out.capacity();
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
            record_accept_error("watch", error);
        }
        watched.is_ok()
    }

    /// When the connection closes should nothing happen on it. None while it waits for the server.
    pub(super) fn due(&self, idle: Duration) -> Option<Instant> {
        let stopped = self.listener.stopped.get();
        let at = if !self.out.is_empty() {
            Some(self.taken_by)
        } else if self.next != Next::Input {
            None
        } else if let Some(by) = self.session.deadline() {
            Some(by)
        } else {
            let idle = stopped.map_or(idle, |_| idle.min(DRAIN_IDLE));
            (self.in_flight.count == 0).then(|| self.idle_since + idle)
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
