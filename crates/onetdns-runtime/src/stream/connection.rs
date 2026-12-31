use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::admission::{ConnectionGuard, ConnectionLimiter};
use onetdns_core::memory::Share;
use onetdns_core::poll::Poller;
use onetdns_proto::Writer;

use super::batch::Outgoing;
use super::datagram::Route;
use super::inbox::{Accepted, Then};
use super::networks::Network;
use super::spare::Spares;
use super::{Listener, Next, Session};
use crate::{Lane, Now, Tag};

mod output;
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
pub use test_session::{answer_with, Answering, EachQuery, TestQueries, TestSession};
pub(super) use udp::Udp;

pub(super) struct Engine<'a> {
    pub lane: Box<dyn Lane + 'a>,
    pub writer: Writer,
}

pub(super) struct Context<'a> {
    pub poller: &'a Poller,
    pub spares: &'a Arc<Spares>,
    pub connections: &'a Arc<ConnectionLimiter>,
    pub out: Vec<u8>,
    pub landed: Vec<u8>,
    pub outgoing: Outgoing,
    pub now: Now,
    pub idle: Option<Duration>,
}

/// Dropped in field order, so its socket closes before its place is free.
pub(super) struct Connection {
    link: Link,
    common: Common,
}

enum Link {
    Tcp(Tcp),
    Udp(Udp),
}

struct Common {
    tag: Tag,
    next: Next,
    in_flight: InFlight,
    paid: usize,
    received: Instant,
    /// What asks nothing keeps nothing open.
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
            spares: cx.spares,
            tag: self.tag,
            received: self.received,
            now: cx.now,
            turn,
        }
    }

    fn pay(&mut self, held: usize, cx: &Context<'_>) {
        self.in_flight.charge(cx.connections, self.paid, held);
        self.paid = held;
    }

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
        Self {
            link: Link::Tcp(Tcp::new(accepted.stream, session)),
            common: Common::new(tag, accepted.place, accepted.listener, now),
        }
    }

    pub(super) fn over_udp(
        udp: Udp,
        place: ConnectionGuard,
        share: Share,
        tag: Tag,
        now: Instant,
    ) -> Self {
        let listener = udp.endpoint.outlet.listener.clone();
        let mut common = Common::new(tag, place, listener, now);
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

    pub(super) fn take_use(&mut self) -> bool {
        std::mem::take(&mut self.common.used.fresh)
    }

    pub(super) fn record_replaced(&self, network: &Network) {
        let Network { address, count, .. } = network;
        self.common.listener.record(
            "connection_limit",
            None,
            format_args!("closed one of {count} connections from {address} for a new one"),
        );
    }

    pub(super) fn record_overspent(&self, network: &Network, held: usize) {
        let address = network.address;
        self.common.listener.record(
            "connection_memory",
            None,
            format_args!("closed a connection from {address} that held {held} bytes, more than its part of a full budget"),
        );
    }

    pub(super) fn held(&self) -> usize {
        let share = self.common.in_flight.share.as_ref();
        let itself = match &self.link {
            Link::Tcp(tcp) => tcp.session.paid(),
            Link::Udp(_) => 0,
        };
        share.map_or(0, Share::held) + itself
    }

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

    pub(super) fn answer(&mut self, stream: u32, wire: &[u8], then: Then, cx: &mut Context<'_>) {
        let common = &mut self.common;
        common.used = Use::at(cx.now.instant);
        match &mut self.link {
            Link::Tcp(tcp) => tcp.answer(common, stream, wire, then, cx),
            Link::Udp(udp) => udp.answer(common, stream, wire, then),
        }
    }

    pub(super) fn stop(&mut self, cx: &mut Context<'_>) {
        match &mut self.link {
            Link::Tcp(tcp) => tcp.stop(&self.common, cx),
            Link::Udp(udp) => udp.session.stop(cx.now.instant),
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

    fn drained_by(&self) -> Option<Instant> {
        let answers = matches!(self.link, Link::Tcp(_))
            && matches!(self.common.next, Next::Output | Next::End);
        let by = self.common.listener.drained_by();
        by.filter(|_| !answers)
    }

    pub(super) fn close(self, cx: &mut Context<'_>) -> ConnectionGuard {
        let common = self.common;
        match self.link {
            Link::Tcp(tcp) => tcp.close(&common, cx),
            Link::Udp(mut udp) => udp.close(&common, cx),
        }
        common.place
    }

    pub(super) fn settle(&mut self, cx: &mut Context<'_>) -> bool {
        match &mut self.link {
            Link::Tcp(tcp) => tcp.settle(&mut self.common, cx),
            Link::Udp(udp) => udp.settle(&mut self.common, cx),
        }
    }

    pub(super) fn due(&self, idle: Option<Duration>) -> Option<Instant> {
        let at = match &self.link {
            Link::Tcp(tcp) => tcp.due(&self.common, idle),
            Link::Udp(udp) => udp.session.due(),
        };
        at.into_iter().chain(self.drained_by()).min()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/stream/connection.rs"]
mod tests;
