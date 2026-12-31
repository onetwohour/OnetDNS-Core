use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use onetdns_core::isolation::catch_request;
use onetdns_core::memory::{queue_room, shrink};
use onetdns_core::Counter;

use super::batch::Incoming;
use super::connection::{Context, Engine};
use super::inbox::Promise;
use super::source::Outlet;
use crate::{LaneDisposition, RequestCtx, Tag, Transport};

static RECV_BATCHES: LazyLock<Counter> = LazyLock::new(Counter::default);

static RECV_DATAGRAMS: LazyLock<Counter> = LazyLock::new(Counter::default);

pub fn recv_batch_counters() -> (u64, u64) {
    (RECV_BATCHES.total(), RECV_DATAGRAMS.total())
}

pub trait QueryService: Send + Sync + 'static {
    /// What turns the answer into the datagram that carries it.
    type Envelope: 'static;

    fn transport(&self) -> Transport;

    fn datagram_bytes(&self) -> usize;

    fn open<'d>(
        &self,
        datagram: &'d mut [u8],
        client: SocketAddr,
        reply: &mut Vec<u8>,
    ) -> Opened<'d, Self::Envelope>;

    /// False when no datagram carries `answer`.
    fn seal(&self, envelope: Self::Envelope, answer: &mut Vec<u8>, out: &mut Vec<u8>) -> bool;
}

pub enum Opened<'d, E> {
    Ignore,
    Reply,
    Query {
        packet: &'d [u8],
        limit: usize,
        envelope: E,
    },
    Elsewhere(E, Box<dyn FnOnce(Promise) + 'd>),
}

pub(super) trait Intake {
    fn read(
        &mut self,
        input: &mut [u8],
        incoming: &mut Incoming,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> io::Result<usize>;

    fn let_in(&mut self, engine: &mut Engine<'_>, cx: &mut Context<'_>);

    fn answer(&mut self, stream: u32, wire: &mut Vec<u8>, cx: &mut Context<'_>);

    fn waits(&self) -> bool;

    fn owes(&self) -> usize;
}

pub(super) trait AnyQueryService: Send + Sync {
    fn place_bytes(&self) -> usize;

    fn intake(self: Arc<Self>, outlet: Rc<Outlet>, tag: Tag) -> io::Result<Box<dyn Intake>>;
}

impl<S: QueryService> AnyQueryService for S {
    /// One byte more than it takes, so a longer datagram shows that it is.
    fn place_bytes(&self) -> usize {
        self.datagram_bytes() + 1
    }

    fn intake(self: Arc<Self>, outlet: Rc<Outlet>, tag: Tag) -> io::Result<Box<dyn Intake>> {
        Ok(Box::new(Queue {
            capacity: onetdns_core::udp::receive_buffer(&outlet.socket)?,
            service: self,
            outlet,
            tag,
            asked: Asked::default(),
            waiting: VecDeque::new(),
            bytes: 0,
        }))
    }
}

struct Queue<S: QueryService> {
    service: Arc<S>,
    outlet: Rc<Outlet>,
    tag: Tag,
    asked: Asked<(SocketAddr, S::Envelope)>,
    waiting: VecDeque<Held<S::Envelope>>,
    bytes: usize,
    /// What the kernel would have spent had they stayed unread.
    capacity: usize,
}

struct Query<E> {
    client: SocketAddr,
    received: Instant,
    limit: usize,
    envelope: E,
}

type Held<E> = (Box<[u8]>, Query<E>);

impl<S: QueryService> Queue<S> {
    fn take(
        &mut self,
        datagram: &mut [u8],
        client: SocketAddr,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) {
        let reply = cx.outgoing.next(&self.outlet);
        let (packet, limit, envelope) = match self.service.open(datagram, client, reply) {
            Opened::Ignore => return,
            Opened::Reply => return cx.outgoing.push(client),
            Opened::Query {
                packet,
                limit,
                envelope,
            } => (packet, limit, envelope),
            Opened::Elsewhere(envelope, pass_on) => {
                let stream = self.asked.next();
                self.asked.put(stream, (client, envelope));
                let inbox = cx.spares.work().inbox.clone();
                return pass_on(Promise::new(inbox, Tag { stream, ..self.tag }, 0));
            }
        };
        let query = Query {
            client,
            received: cx.now.instant,
            limit,
            envelope,
        };
        if let Err(query) = self.ask(packet, query, engine, cx) {
            self.keep((packet.into(), query));
        }
    }

    fn ask(
        &mut self,
        packet: &[u8],
        query: Query<S::Envelope>,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> Result<(), Query<S::Envelope>> {
        let stream = self.asked.next();
        let tag = Tag { stream, ..self.tag };
        let ctx = RequestCtx::new(query.client, self.service.transport());
        let Engine { lane, writer } = engine;
        writer.clear();
        writer.limit_to(query.limit);
        match lane.submit(packet, &ctx, tag, query.received, cx.now, writer) {
            LaneDisposition::Respond | LaneDisposition::Transfer => {
                self.send(query.client, query.envelope, &mut writer.buf, cx);
            }
            LaneDisposition::Submitted => self.asked.put(stream, (query.client, query.envelope)),
            LaneDisposition::Full => return Err(query),
        }
        Ok(())
    }

    fn send(
        &mut self,
        client: SocketAddr,
        envelope: S::Envelope,
        answer: &mut Vec<u8>,
        cx: &mut Context<'_>,
    ) {
        if answer.is_empty() {
            return;
        }
        let out = cx.outgoing.next(&self.outlet);
        if self.service.seal(envelope, answer, out) {
            cx.outgoing.push(client);
        }
    }

    /// In a full queue the oldest gives way, since its client gives up first.
    fn keep(&mut self, held: Held<S::Envelope>) {
        self.bytes += Self::cost(&held);
        self.waiting.push_back(held);
        while self.bytes > self.capacity {
            let Some((_, query)) = self.leave(VecDeque::pop_front) else {
                return;
            };
            let detail = "more queries wait than the receive buffer would hold";
            let listener = &self.outlet.listener;
            listener.record("query_dropped", Some(query.client), detail);
        }
    }

    fn leave(
        &mut self,
        end: fn(&mut VecDeque<Held<S::Envelope>>) -> Option<Held<S::Envelope>>,
    ) -> Option<Held<S::Envelope>> {
        let held = end(&mut self.waiting)?;
        self.bytes -= Self::cost(&held);
        if let Some(room) = queue_room(self.waiting.len(), self.waiting.capacity()) {
            self.waiting.shrink_to(room);
        }
        Some(held)
    }

    fn cost((packet, _): &Held<S::Envelope>) -> usize {
        packet.len() + size_of::<Held<S::Envelope>>()
    }
}

impl<S: QueryService> Intake for Queue<S> {
    fn read(
        &mut self,
        input: &mut [u8],
        incoming: &mut Incoming,
        engine: &mut Engine<'_>,
        cx: &mut Context<'_>,
    ) -> io::Result<usize> {
        let place = self.service.place_bytes();
        let received = incoming.receive(&self.outlet.socket, input, place);
        let count = incoming.taken.len();
        if count > 0 {
            RECV_BATCHES.add(1);
            RECV_DATAGRAMS.add(count as u64);
        }
        for (range, client) in incoming.taken.drain(..) {
            if range.len() < place {
                let datagram = &mut input[range];
                let _ = catch_request(|| self.take(datagram, client, engine, cx));
            }
        }
        received.map(|()| count)
    }

    /// The newest first, since its client waits longest from here.
    fn let_in(&mut self, engine: &mut Engine<'_>, cx: &mut Context<'_>) {
        for _ in 0..self.outlet.batch {
            if self.waiting.is_empty() || !engine.lane.has_room() {
                return;
            }
            let Some((packet, query)) = self.leave(VecDeque::pop_back) else {
                return;
            };
            let asked = catch_request(|| self.ask(&packet, query, engine, cx));
            if let Ok(Err(query)) = asked {
                return self.keep((packet, query));
            }
        }
    }

    fn answer(&mut self, stream: u32, wire: &mut Vec<u8>, cx: &mut Context<'_>) {
        if let Some((client, envelope)) = self.asked.take(stream) {
            let _ = catch_request(|| self.send(client, envelope, wire, cx));
        }
    }

    fn waits(&self) -> bool {
        !self.waiting.is_empty()
    }

    fn owes(&self) -> usize {
        self.waiting.len() + self.asked.count
    }
}

struct Asked<T> {
    places: Vec<Option<T>>,
    /// May still name places cut off the end.
    free: Vec<u32>,
    count: usize,
}

impl<T> Default for Asked<T> {
    fn default() -> Self {
        Self {
            places: Vec::new(),
            free: Vec::new(),
            count: 0,
        }
    }
}

impl<T> Asked<T> {
    /// Grows only when none is free, so a place cut off is never named twice.
    fn next(&mut self) -> u32 {
        while let Some(&place) = self.free.last() {
            if (place as usize) < self.places.len() {
                return place;
            }
            self.free.pop();
        }
        self.places.len() as u32
    }

    fn put(&mut self, place: u32, asked: T) {
        self.count += 1;
        match self.places.get_mut(place as usize) {
            Some(empty) => {
                self.free.pop();
                *empty = Some(asked);
            }
            None => self.places.push(Some(asked)),
        }
    }

    fn take(&mut self, place: u32) -> Option<T> {
        let asked = self.places.get_mut(place as usize)?.take()?;
        self.count -= 1;
        self.free.push(place);
        while matches!(self.places.last(), Some(None)) {
            self.places.pop();
        }
        if self.places.is_empty() {
            self.free.clear();
        }
        shrink(&mut self.places);
        shrink(&mut self.free);
        Some(asked)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/stream/intake.rs"]
mod tests;
