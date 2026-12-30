//! One connection: what it holds unfinished, and what closes it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::admission::{ConnectionGuard, ConnectionLimiter};
use onetdns_core::memory::Share;
use onetdns_core::poll::Poller;
use onetdns_proto::Writer;

use super::batch::Outgoing;
use super::datagram::Route;
use super::fallback::{Fallbacks, Query, Task};
use super::inbox::{Accepted, Then};
use super::networks::Network;
use super::{Listener, Next, Session};
use crate::{Asker, Lane, Now, Tag};

mod queries;
mod tcp;
#[cfg(any(test, feature = "test-session"))]
mod test_session;
mod udp;

pub(super) use queries::Turn;
pub use queries::{Asked, Queries};
use queries::{InFlight, Use};
use tcp::Tcp;
#[cfg(any(test, feature = "test-session"))]
pub use test_session::{TestQueries, TestSession};
pub(super) use udp::Udp;

pub(super) struct Engine<'a> {
    pub lane: Box<dyn Lane + 'a>,
    pub writer: Writer,
}

pub(super) struct Context<'a> {
    pub poller: &'a Poller,
    pub fallbacks: &'a Arc<Fallbacks>,
    pub connections: &'a Arc<ConnectionLimiter>,
    pub out: Vec<u8>,
    pub outgoing: Outgoing,
    pub now: Now,
    /// What the handler sets for every listener.
    pub idle: Option<Duration>,
}

/// Dropped in field order, so a socket of its own closes before its place is free. Its methods
/// return false for it to close.
pub(super) struct Connection {
    link: Link,
    common: Common,
}

enum Link {
    Tcp(Tcp),
    Udp(Udp),
}

/// What every connection has, whatever carries it.
struct Common {
    tag: Tag,
    next: Next,
    in_flight: InFlight,
    /// What it takes of its share besides what its queries do.
    paid: usize,
    received: Instant,
    /// By a query or an answer. What asks nothing keeps nothing open.
    used: Use,
    place: ConnectionGuard,
    listener: Arc<Listener>,
}

impl Common {
    fn new(tag: Tag, place: ConnectionGuard, listener: Arc<Listener>, now: Instant) -> Self {
        Self {
            tag,
            next: Next::Input,
            in_flight: InFlight::default(),
            paid: 0,
            received: now,
            used: Use::none(now),
            place,
            listener,
        }
    }

    fn queries<'q, 'c: 'q>(
        &'q mut self,
        turn: Turn,
        engine: &'q mut Engine<'_>,
        cx: &Context<'c>,
    ) -> Queries<'q> {
        Queries {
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
        }
    }

    /// False when there is no memory for the bytes it has come to hold.
    fn pay(&mut self, held: usize, cx: &Context<'_>) -> bool {
        let paid = self.in_flight.resize(cx.connections, self.paid, held);
        if paid {
            self.paid = held;
        }
        paid
    }

    /// How many bytes more it could pay for once it has paid for `held`.
    fn room_for(&self, held: usize) -> usize {
        let share = self.in_flight.share.as_ref();
        share.map_or(0, |share| share.room_with(self.paid, held))
    }
}

impl Connection {
    pub(super) fn over_tcp(
        accepted: Accepted,
        session: Box<dyn Session>,
        tag: Tag,
        now: Instant,
    ) -> Self {
        let mut connection = Self {
            link: Link::Tcp(Tcp::new(accepted.stream, session)),
            common: Common::new(tag, accepted.place, accepted.listener, now),
        };
        if connection.common.listener.is_stopped() {
            connection.stop(now);
        }
        connection
    }

    pub(super) fn over_udp(
        udp: Udp,
        place: ConnectionGuard,
        share: Share,
        tag: Tag,
        now: Instant,
    ) -> Self {
        let mut common = Common::new(tag, place, udp.endpoint.listener.clone(), now);
        common.in_flight.share = Some(share);
        Self {
            link: Link::Udp(udp),
            common,
        }
    }

    pub(super) fn asked(&self, tag: Tag) -> bool {
        self.common.tag.generation == tag.generation
    }

    pub(super) fn tag(&self) -> Tag {
        self.common.tag
    }

    pub(super) fn is_from(&self, listener: &Arc<Listener>) -> bool {
        Arc::ptr_eq(&self.common.listener, listener)
    }

    pub(super) fn route(&self) -> Option<Route> {
        match &self.link {
            Link::Tcp(_) => None,
            Link::Udp(udp) => Some(udp.route),
        }
    }

    pub(super) fn is_with(&self, client: SocketAddr) -> bool {
        matches!(&self.link, Link::Udp(udp) if udp.client == client)
    }

    /// Whether it was used since this was last asked.
    pub(super) fn take_use(&mut self) -> bool {
        std::mem::take(&mut self.common.used.fresh)
    }

    /// Tells that it closes for a new connection.
    pub(super) fn record_replaced(&self, network: &Network) {
        let Network { address, count, .. } = network;
        self.common.listener.record(
            "connection_limit",
            None,
            format_args!("closed one of {count} connections from {address} for a new one"),
        );
    }

    /// Whether all it waits for is `next`.
    pub(super) fn waits_for(&self, next: Next) -> bool {
        self.common.next == next
            && match &self.link {
                Link::Tcp(tcp) => tcp.out.is_empty(),
                Link::Udp(_) => true,
            }
    }

    pub(super) fn on_ready(
        &mut self,
        input: &mut [u8],
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        match &mut self.link {
            Link::Tcp(tcp) => tcp.on_ready(&mut self.common, input, engine, cx),
            Link::Udp(_) => true,
        }
    }

    pub(super) fn read(
        &mut self,
        input: &mut [u8],
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        match &mut self.link {
            Link::Tcp(tcp) => tcp.read(&mut self.common, input, engine, cx),
            Link::Udp(_) => true,
        }
    }

    pub(super) fn take(&mut self, datagram: &mut [u8], engine: &mut Engine<'_>, cx: &Context<'_>) {
        if let Link::Udp(udp) = &mut self.link {
            udp.take(&mut self.common, datagram, engine, cx);
        }
    }

    pub(super) fn resume(
        &mut self,
        turn: Turn,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        match &mut self.link {
            Link::Tcp(tcp) => tcp.resume(&mut self.common, turn, engine, cx),
            Link::Udp(udp) => {
                udp.resume(&mut self.common, turn, engine, cx);
                true
            }
        }
    }

    /// Sends what answers have left. Over UDP `settle` does.
    pub(super) fn send(
        &mut self,
        _: &mut [u8],
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        match &mut self.link {
            Link::Tcp(tcp) => tcp.send(&mut self.common, engine, cx),
            Link::Udp(_) => true,
        }
    }

    pub(super) fn answer(&mut self, stream: u32, wire: &[u8], then: Then, now: Instant) {
        let common = &mut self.common;
        common.used = Use::at(now);
        match &mut self.link {
            Link::Tcp(tcp) => tcp.answer(common, stream, wire, then, now),
            Link::Udp(udp) => udp.answer(common, stream, wire, then),
        }
    }

    /// The listener has stopped.
    pub(super) fn stop(&mut self, now: Instant) {
        match &mut self.link {
            Link::Tcp(tcp) => tcp.stop(&self.common, now),
            Link::Udp(udp) => udp.session.stop(now),
        }
    }

    pub(super) fn on_due(
        &mut self,
        _: &mut [u8],
        _: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> bool {
        let now = cx.now.instant;
        let drained = self.drained_by().is_some_and(|by| by <= now);
        match &mut self.link {
            Link::Tcp(tcp) => tcp.on_due(&mut self.common, drained),
            Link::Udp(_) if drained => false,
            Link::Udp(udp) => {
                udp.session.on_timeout(now);
                true
            }
        }
    }

    /// Until when it takes input from the client, once its listener has stopped.
    fn drained_by(&self) -> Option<Instant> {
        let answers = matches!(self.link, Link::Tcp(_))
            && matches!(self.common.next, Next::Output | Next::End);
        let by = self.common.listener.drained_by();
        by.filter(|_| !answers)
    }

    /// The place it returns is free once dropped.
    pub(super) fn close(self, cx: &mut Context<'_>) -> ConnectionGuard {
        let common = self.common;
        match self.link {
            Link::Tcp(tcp) => tcp.close(&common, cx),
            Link::Udp(mut udp) => udp.close(&common, cx),
        }
        common.place
    }

    pub(super) fn hold(
        &mut self,
        asker: Asker,
        packet: Box<[u8]>,
        received: Instant,
        cx: &Context<'_>,
    ) -> bool {
        let common = &mut self.common;
        let len = packet.len();
        let make = |paid| {
            Task::Query(Query {
                packet,
                asker,
                identity: None,
                received,
                paid,
            })
        };
        let in_flight = &mut common.in_flight;
        if in_flight.leave(cx.connections, cx.fallbacks, len, make) {
            return true;
        }
        let Link::Udp(udp) = &mut self.link else {
            return false;
        };
        let then = Then::Done {
            paid: 0,
            close: true,
        };
        udp.answer(common, asker.tag.stream, &[], then);
        true
    }

    pub(super) fn settle(&mut self, cx: &mut Context<'_>) -> bool {
        match &mut self.link {
            Link::Tcp(tcp) => tcp.settle(&mut self.common, cx),
            Link::Udp(udp) => udp.settle(&mut self.common, cx),
        }
    }

    /// When to call `on_due`.
    pub(super) fn due(&self, idle: Option<Duration>) -> Option<Instant> {
        let at = match &self.link {
            Link::Tcp(tcp) => tcp.due(&self.common, idle),
            Link::Udp(udp) => udp.due(&self.common),
        };
        at.into_iter().chain(self.drained_by()).min()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/stream/connection.rs"]
mod tests;
