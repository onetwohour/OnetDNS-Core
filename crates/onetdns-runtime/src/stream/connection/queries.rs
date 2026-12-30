//! What a session asks of the server, and what it has asked.

use std::sync::Arc;
use std::time::Instant;

use onetdns_core::admission::ConnectionLimiter;
use onetdns_core::memory::Share;
use onetdns_core::workers::{waiting_bytes, Flow, Refused};
use onetdns_proto::Writer;

use crate::stream::fallback::{Fallbacks, Query, Task};
use crate::stream::inbox::Promise;
use crate::{Asker, Lane, LaneDisposition, Now, RequestCtx, Tag};

/// What a connection may do with the input it has before others have had their turn.
#[derive(Clone, Copy)]
pub(in crate::stream) struct Turn {
    /// How many queries may be left unanswered.
    pub queries: u32,
    pub handshake: bool,
}

impl Turn {
    pub(super) const ORDINARY: Self = Self {
        queries: u32::MAX,
        handshake: false,
    };
}

#[derive(Default)]
pub(super) struct InFlight {
    pub count: u32,
    flow: Flow,
    /// Taken when the connection first holds something: most over TCP never do.
    pub share: Option<Share>,
}

impl InFlight {
    pub(super) fn resize(
        &mut self,
        from: &ConnectionLimiter,
        current: usize,
        target: usize,
    ) -> bool {
        current == target
            || self
                .share
                .get_or_insert_with(|| from.share())
                .resize(current, target)
    }

    /// False when there is no memory for the query, or no thread.
    pub(super) fn leave(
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

    /// A query that `paid` this has ended.
    pub(super) fn end(&mut self, paid: usize) {
        self.count -= 1;
        if let Some(share) = &self.share {
            share.resize(paid, 0);
        }
    }
}

/// When a connection was last used.
pub(super) struct Use {
    pub last: Instant,
    /// It was used since it was last passed over for closing.
    pub fresh: bool,
}

impl Use {
    /// A connection that has yet to ask anything is of no use so far.
    pub(super) fn none(now: Instant) -> Self {
        Self {
            last: now,
            fresh: false,
        }
    }

    pub(super) fn at(now: Instant) -> Self {
        Self {
            last: now,
            fresh: true,
        }
    }
}

pub enum Asked<'a> {
    Answer(&'a [u8]),

    /// The answer comes through the session's `answer`.
    Later,

    /// The lane has no room. Ask again once `Next::Room` is met.
    Full,

    /// It gets no answer. A connection that carries one message after another closes.
    Silent,
}

pub struct Queries<'a> {
    pub(super) lane: &'a mut dyn Lane,
    pub(super) writer: &'a mut Writer,
    pub(super) in_flight: &'a mut InFlight,
    pub(super) used: &'a mut Use,
    pub(super) connections: &'a ConnectionLimiter,
    pub(super) fallbacks: &'a Arc<Fallbacks>,
    pub(super) tag: Tag,
    pub(super) received: Instant,
    pub(super) now: Now,
    pub(super) turn: Turn,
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
