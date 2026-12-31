use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use onetdns_core::isolation::catch_request;
use onetdns_core::memory::{queue_room, shrink};
use onetdns_core::poll::Ready;
use onetdns_core::Snapshot;
use onetdns_proto::{Message, RecordType, Writer};
use onetdns_runtime::{Asker, Lane, LaneDisposition, LaneSink, Now, RequestCtx, Tag};

use crate::cache::WireStamp;
use crate::native::handler::{asks_transfer, is_signed, WirePacket};
use crate::native::net::{aside, Cx, LaneNet, Net};
use crate::native::observe::{tap, QueryLog};
use crate::native::{NativeFeatures, NativeServer, MAX_LARGE_QUERY_BYTES};

struct ServerLane<'a, S, F> {
    server: &'a NativeServer,
    net: Rc<LaneNet<'a>>,
    start: S,
    tasks: Vec<Option<Task<F>>>,
    /// May still name slots cut off the end of `tasks`.
    free: Vec<usize>,
    waiting: usize,
    spare: Vec<Work<F>>,
}

type Work<F> = Pin<Box<Option<F>>>;

struct Task<F> {
    asker: Asker,
    work: Work<F>,
}

struct LaneQuery {
    asker: Asker,
    identity: Option<Box<str>>,
    received: Instant,
    /// Kept for what looks at more than the message says: its length, or a signature over it.
    raw: Option<Box<[u8]>>,
    request: Message,
    features: Snapshot<NativeFeatures>,
    stamp: Option<WireStamp>,
}

pub(super) fn open<'a>(server: &'a NativeServer, net: Rc<LaneNet<'a>>) -> impl Lane + 'a {
    let shared = net.clone();
    ServerLane {
        server,
        net,
        start: move |query| serve(server, &shared, query),
        tasks: Vec::new(),
        free: Vec::new(),
        waiting: 0,
        spare: Vec::new(),
    }
}

fn serve<'a>(
    server: &'a NativeServer,
    net: &Rc<LaneNet<'a>>,
    query: LaneQuery,
) -> impl Future<Output = ()> + use<'a> {
    let net = net.clone();
    async move {
        let ctx = RequestCtx {
            src: query.asker.src,
            transport: query.asker.transport,
            raw: query.raw.as_deref(),
            auth_identity: query.identity.as_deref(),
        };
        let (features, request) = (&*query.features, &query.request);
        let log = QueryLog::until_sent(server.events(), query.received);
        let cx = Cx {
            net: Net::Lane(&net),
            log: &log,
            refresh: false,
        };
        let reply = if query.raw.is_some() && is_signed(request) {
            aside(|| server.answer_signed(&cx, features, request, &ctx)).await
        } else {
            server.answer(&cx, features, request, &ctx).await
        };
        let Some(reply) = reply else {
            return;
        };
        let mut out = net.out.borrow_mut();
        let transport = ctx.transport;
        let wire = server.write_reply(features, request, transport, &reply, query.stamp, &mut out);
        log.sent(wire);
        tap(features, &ctx, query.received, wire);
    }
}

impl<S, F> Lane for ServerLane<'_, S, F>
where
    S: Fn(LaneQuery) -> F,
    F: Future<Output = ()>,
{
    fn submit(
        &mut self,
        packet: &[u8],
        ctx: &RequestCtx<'_>,
        tag: Tag,
        received: Instant,
        now: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        let packet = WirePacket::new(packet, &self.server.features);
        let arrived = Now {
            instant: received,
            ..now
        };
        if self.server.wire_local(&packet, ctx, out, arrived) {
            return LaneDisposition::Respond;
        }
        let request = match Message::parse(packet.bytes) {
            Ok(request) => request,
            Err(error) => {
                self.server
                    .refuse_unreadable(packet.bytes, ctx, &error, out);
                return LaneDisposition::Respond;
            }
        };
        if ctx.transport.supports_xfr() && asks_transfer(&request) {
            return LaneDisposition::Transfer;
        }
        let asker = Asker {
            src: ctx.src,
            transport: ctx.transport,
            limit: out.limit() as u16,
            tag,
        };
        let query = LaneQuery::new(&packet, request, ctx, asker, received);
        let slot = self.slot();
        self.net.start(slot, now.instant, query.bytes());
        let mut work = self.spare.pop().unwrap_or_else(|| Box::pin(None));
        work.set(Some((self.start)(query)));
        if !self.net.writing(out, || run(&self.net, &mut work)) {
            self.tasks[slot] = Some(Task { asker, work });
            self.waiting += 1;
            return LaneDisposition::Submitted;
        }
        let refused = out.buf.is_empty() && self.net.refused();
        self.spare.push(work);
        self.release(slot);
        if refused {
            LaneDisposition::Full
        } else {
            LaneDisposition::Respond
        }
    }

    fn has_room(&mut self) -> bool {
        self.net.has_room()
    }

    fn next_wake(&self) -> Option<Instant> {
        self.net.next_wake()
    }

    fn advance(
        &mut self,
        ready: &[Ready],
        now: Instant,
        out: &mut Writer,
        sink: &mut dyn LaneSink,
    ) {
        let net = self.net.clone();
        let busiest = self.waiting;
        net.advance(ready, now);
        net.writing(out, || loop {
            while let Some(slot) = net.next_woken() {
                self.resume(slot, sink);
            }
            if !net.send() {
                break;
            }
        });
        self.trim(busiest);
        self.net.keep_recursion(&self.server.features);
    }
}

impl<S, F: Future<Output = ()>> ServerLane<'_, S, F> {
    fn slot(&mut self) -> usize {
        while let Some(slot) = self.free.pop() {
            if slot < self.tasks.len() {
                return slot;
            }
        }
        self.tasks.push(None);
        self.tasks.len() - 1
    }

    fn resume(&mut self, slot: usize, sink: &mut dyn LaneSink) {
        let Some(task) = self.tasks.get_mut(slot).and_then(Option::as_mut) else {
            return;
        };
        let limit = usize::from(task.asker.limit);
        self.net.out.borrow_mut().limit_to(limit);
        if !run(&self.net, &mut task.work) {
            return;
        }
        sink.answer(&task.asker, &mut self.net.out.borrow_mut().buf);
        if let Some(task) = self.tasks[slot].take() {
            self.spare.push(task.work);
        }
        self.waiting -= 1;
        self.release(slot);
    }

    fn release(&mut self, slot: usize) {
        self.net.end(slot);
        self.free.push(slot);
    }

    fn trim(&mut self, busiest: usize) {
        while matches!(self.tasks.last(), Some(None)) {
            self.tasks.pop();
        }
        let slots = self.tasks.len();
        if slots == 0 {
            self.free.clear();
        }
        if let Some(room) = queue_room(busiest, self.waiting + self.spare.len()) {
            self.spare.truncate(room.saturating_sub(self.waiting));
        }
        shrink(&mut self.spare);
        shrink(&mut self.tasks);
        shrink(&mut self.free);
        self.net.shrink(slots);
    }
}

fn run<F: Future<Output = ()>>(net: &LaneNet<'_>, work: &mut Work<F>) -> bool {
    net.out.borrow_mut().clear();
    let polled = catch_request(|| {
        let query = work.as_mut().as_pin_mut();
        let query = query.expect("a slot keeps its query until it ends");
        query.poll(&mut Context::from_waker(Waker::noop()))
    });
    match polled {
        Ok(Poll::Pending) => return false,
        Ok(Poll::Ready(())) => {}
        Err(_) => net.out.borrow_mut().clear(),
    }
    work.set(None);
    true
}

impl LaneQuery {
    fn new(
        packet: &WirePacket,
        mut request: Message,
        ctx: &RequestCtx<'_>,
        asker: Asker,
        received: Instant,
    ) -> Self {
        let features = packet.features();
        let bytes = packet.bytes;
        let whole = features.harden_large_queries && bytes.len() > MAX_LARGE_QUERY_BYTES
            || request.header.opcode != 0
            || onetdns_dnssec::tsig::contains_tsig(&request);
        if !whole {
            keep_what_answers(&mut request);
        }
        LaneQuery {
            asker,
            identity: ctx.auth_identity.map(Box::from),
            received,
            raw: whole.then(|| bytes.into()),
            request,
            features: features.clone(),
            stamp: packet.stamp(),
        }
    }

    fn bytes(&self) -> usize {
        self.request.footprint() + self.raw.as_ref().map_or(0, |raw| raw.len())
    }
}

/// A query may bring other records, whose names and data would wait with it.
fn keep_what_answers(request: &mut Message) {
    let transfer = asks_transfer(request);
    request.answers = Vec::new();
    if !transfer {
        request.authorities = Vec::new();
    }
    request
        .additionals
        .retain(|record| record.rtype == RecordType::OPT);
    shrink(&mut request.additionals);
}

#[cfg(test)]
#[path = "../../tests/unit/native/lane.rs"]
mod tests;
