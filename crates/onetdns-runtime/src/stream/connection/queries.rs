use std::sync::Arc;
use std::time::Instant;

use onetdns_core::admission::ConnectionLimiter;
use onetdns_core::memory::Share;
use onetdns_core::workers::{waiting_bytes, Flow, Refused};
use onetdns_proto::Writer;

use crate::stream::inbox::Promise;
use crate::stream::spare::{Spares, Task, Transfer};
use crate::{Lane, LaneDisposition, Now, Relay, RequestCtx, Tag};

#[derive(Clone, Copy)]
pub(in crate::stream) struct Turn {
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
    fn share(&mut self, from: &ConnectionLimiter) -> &Share {
        self.share.get_or_insert_with(|| from.share())
    }

    pub(super) fn resize(
        &mut self,
        from: &ConnectionLimiter,
        current: usize,
        target: usize,
    ) -> bool {
        current == target || self.share(from).resize(current, target)
    }

    pub(super) fn charge(&mut self, from: &ConnectionLimiter, current: usize, target: usize) {
        if current != target {
            self.share(from).charge(current, target);
        }
    }

    pub(super) fn leave(
        &mut self,
        connections: &ConnectionLimiter,
        spares: &Arc<Spares>,
        len: usize,
        make: impl FnOnce(usize) -> Task,
    ) -> bool {
        let paid = waiting_bytes::<Task>() + len;
        if !self.resize(connections, 0, paid) {
            return false;
        }
        let left = match spares.submit_in_turn(&mut self.flow, paid, || make(paid)) {
            // With every place for an extra thread taken, one of the pool's own starts.
            Err(Refused::Unserved(make)) => {
                spares.start(1).is_ok() && spares.hold_with(paid, make).is_ok()
            }
            left => left.is_ok(),
        };
        if !left {
            self.resize(connections, paid, 0);
        }
        left
    }

    pub(super) fn end(&mut self, paid: usize) {
        self.count -= 1;
        if let Some(share) = &self.share {
            share.resize(paid, 0);
        }
    }
}

pub(super) struct Use {
    pub last: Instant,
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

    Later,

    Full,

    Silent,
}

pub struct Queries<'a> {
    pub(super) lane: &'a mut dyn Lane,
    pub(super) writer: &'a mut Writer,
    pub(super) in_flight: &'a mut InFlight,
    pub(super) used: &'a mut Use,
    pub(super) connections: &'a ConnectionLimiter,
    pub(super) spares: &'a Arc<Spares>,
    pub(super) tag: Tag,
    pub(super) received: Instant,
    pub(super) now: Now,
    pub(super) turn: Turn,
}

impl Queries<'_> {
    pub fn now(&self) -> Instant {
        self.now.instant
    }

    pub fn share(&self) -> Share {
        self.connections.share()
    }

    pub fn handshake(&self) -> bool {
        self.turn.handshake
    }

    /// For one public key operation where the same input may ask for many.
    pub fn take_handshake(&mut self) -> bool {
        std::mem::take(&mut self.turn.handshake)
    }

    pub fn begin(&mut self) {
        self.used.last = self.now.instant;
    }

    pub fn ask(&mut self, stream: u32, packet: &[u8], ctx: &RequestCtx<'_>) -> Asked<'_> {
        let Some(tag) = self.tag_for(stream) else {
            return Asked::Full;
        };
        let received = self.received;
        self.writer.limit_to(ctx.transport.longest_stream_answer());
        let lane = &mut self.lane;
        let taken = lane.submit(packet, ctx, tag, received, self.now, self.writer);
        if taken == LaneDisposition::Transfer {
            let make = |paid| {
                Task::Transfer(Transfer {
                    packet: packet.into(),
                    client: ctx.src,
                    transport: ctx.transport,
                    identity: ctx.auth_identity.map(Box::from),
                    received,
                    tag,
                    paid,
                })
            };
            let in_flight = &mut self.in_flight;
            if !in_flight.leave(self.connections, self.spares, packet.len(), make) {
                return Asked::Silent;
            }
        }
        self.asked(taken)
    }

    pub fn relay(&mut self, stream: u32, relay: Relay<'_>, ctx: &RequestCtx<'_>) -> Asked<'_> {
        let Some(tag) = self.tag_for(stream) else {
            return Asked::Full;
        };
        let taken = self.lane.relay(relay, ctx, tag, self.now, self.writer);
        self.asked(taken)
    }

    fn tag_for(&mut self, stream: u32) -> Option<Tag> {
        if self.turn.queries == 0 {
            return None;
        }
        *self.used = Use::at(self.now.instant);
        self.writer.clear();
        Some(Tag { stream, ..self.tag })
    }

    fn asked(&mut self, taken: LaneDisposition) -> Asked<'_> {
        match taken {
            LaneDisposition::Respond if self.writer.buf.is_empty() => Asked::Silent,
            LaneDisposition::Respond => Asked::Answer(&self.writer.buf),
            LaneDisposition::Full => Asked::Full,
            LaneDisposition::Submitted | LaneDisposition::Transfer => {
                self.turn.queries -= 1;
                self.in_flight.count += 1;
                Asked::Later
            }
        }
    }

    pub fn run(
        &mut self,
        stream: u32,
        holds: usize,
        job: impl FnOnce(Promise) + Send + 'static,
    ) -> bool {
        let inbox = self.spares.work().inbox.clone();
        let tag = Tag { stream, ..self.tag };
        let make = |paid| Task::Job(Promise::new(inbox, tag, paid), Box::new(job));
        let in_flight = &mut self.in_flight;
        if !in_flight.leave(self.connections, self.spares, holds, make) {
            return false;
        }
        *self.used = Use::at(self.now.instant);
        self.in_flight.count += 1;
        true
    }

    pub fn promise(&mut self, stream: u32, holds: usize) -> Option<Promise> {
        if !self.in_flight.resize(self.connections, 0, holds) {
            return None;
        }
        *self.used = Use::at(self.now.instant);
        self.in_flight.count += 1;
        let inbox = self.spares.work().inbox.clone();
        let tag = Tag { stream, ..self.tag };
        Some(Promise::new(inbox, tag, holds))
    }
}
