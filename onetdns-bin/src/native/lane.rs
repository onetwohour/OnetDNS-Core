use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Waker};
use std::time::Instant;

use onetdns_core::isolation::catch_request;
use onetdns_core::memory::{queue_room, shrink, shrink_after};
use onetdns_core::poll::Ready;
use onetdns_core::Snapshot;
use onetdns_proto::{Message, RecordType, Writer};
use onetdns_runtime::{Asker, Lane, LaneDisposition, LaneSink, Now, RequestCtx, Tag};

use crate::cache::WireStamp;
use crate::native::handler::{asks_transfer, is_signed, WirePacket};
use crate::native::net::{aside, Cx, LaneNet};
use crate::native::observe::{tap, QueryLog};
use crate::native::{NativeFeatures, NativeServer, MAX_LARGE_QUERY_BYTES};

struct ServerLane<'a, S, F> {
    server: &'a NativeServer,
    net: Rc<LaneNet<'a>>,
    start: S,
    tasks: Vec<Option<Task<'a, F>>>,
    /// May still name slots cut off the end of `tasks`.
    free: Vec<usize>,
    waiting_queries: usize,
    spare: Vec<Work<F>>,
}

type Work<F> = Pin<Box<Option<F>>>;

enum Task<'a, F> {
    Query(Asker, Work<F>),
    Renewal(Pin<Box<dyn Future<Output = ()> + 'a>>),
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
        waiting_queries: 0,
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
            net: &net,
            log: &log,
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

impl<'a, S, F> Lane for ServerLane<'a, S, F>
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
        let disposition = if !self.net.writing(out, || run_query(&self.net, &mut work)) {
            self.tasks[slot] = Some(Task::Query(asker, work));
            self.waiting_queries += 1;
            LaneDisposition::Submitted
        } else {
            let refused = out.buf.is_empty() && self.net.refused();
            self.spare.push(work);
            self.release(slot);
            if refused {
                LaneDisposition::Full
            } else {
                LaneDisposition::Respond
            }
        };
        self.renew(now.instant);
        disposition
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
        let busiest = self.waiting_queries;
        net.advance(ready, now);
        net.writing(out, || loop {
            while let Some(slot) = net.next_woken() {
                self.resume(slot, sink);
            }
            self.renew(now);
            if !net.send() {
                break;
            }
        });
        self.trim(busiest);
        self.net.keep_recursion(&self.server.features);
    }
}

impl<'a, S, F: Future<Output = ()>> ServerLane<'a, S, F> {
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
        let ended = match self.tasks.get_mut(slot).and_then(Option::as_mut) {
            Some(Task::Query(asker, work)) => {
                let limit = usize::from(asker.limit);
                self.net.out.borrow_mut().limit_to(limit);
                run_query(&self.net, work)
            }
            Some(Task::Renewal(work)) => run(&self.net, work.as_mut()),
            None => false,
        };
        if !ended {
            return;
        }
        if let Some(Task::Query(asker, work)) = self.tasks[slot].take() {
            sink.answer(&asker, &mut self.net.out.borrow_mut().buf);
            self.spare.push(work);
            self.waiting_queries -= 1;
        }
        self.release(slot);
    }

    fn renew(&mut self, now: Instant) {
        while let Some(renewal) = self.net.next_renewal() {
            let (slot, bytes) = (self.slot(), renewal.bytes());
            let net = self.net.clone();
            let mut work = Box::pin(async move { renewal.run(&net).await });
            let first = || run(&self.net, work.as_mut());
            if self.net.renewing(slot, now, bytes, first) {
                self.release(slot);
            } else {
                self.tasks[slot] = Some(Task::Renewal(work));
            }
        }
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
        if let Some(room) = queue_room(busiest, self.waiting_queries + self.spare.len()) {
            self.spare
                .truncate(room.saturating_sub(self.waiting_queries));
        }
        shrink(&mut self.spare);
        shrink_after(&mut self.tasks, busiest);
        shrink_after(&mut self.free, busiest);
        self.net.shrink(slots, busiest);
    }
}

fn run_query<F: Future<Output = ()>>(net: &LaneNet<'_>, work: &mut Work<F>) -> bool {
    let query = work.as_mut().as_pin_mut();
    let ended = run(net, query.expect("a slot keeps its query until it ends"));
    if ended {
        work.set(None);
    }
    ended
}

fn run<F: Future<Output = ()> + ?Sized>(net: &LaneNet<'_>, work: Pin<&mut F>) -> bool {
    net.out.borrow_mut().clear();
    match catch_request(|| work.poll(&mut Context::from_waker(Waker::noop()))) {
        Ok(polled) => polled.is_ready(),
        Err(_) => {
            net.out.borrow_mut().clear();
            true
        }
    }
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
