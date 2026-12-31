use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

use onetdns_core::isolation::catch_request;
use onetdns_core::memory::{queue_room, shrink, shrink_after};
use onetdns_core::poll::Ready;
use onetdns_proto::{Message, RecordType, Writer};
use onetdns_runtime::{Asker, Lane, LaneDisposition, LaneSink, Now, Relay, RequestCtx, Tag};

use crate::native::handler::{asks_transfer, is_signed};
use crate::native::net::{aside, Cx, LaneNet};
use crate::native::observe::{tap, QueryLog};
use crate::native::relay::relay;
use crate::native::wire::Conditions;
use crate::native::{NativeFeatures, NativeServer, MAX_LARGE_QUERY_BYTES};

struct ServerLane<'a, S, F> {
    server: &'a NativeServer,
    under: Option<Conditions>,
    net: Rc<LaneNet<'a>>,
    start: S,
    tasks: Vec<Option<Task<'a, F>>>,
    /// May still name slots cut off the end of `tasks`.
    free: Vec<usize>,
    waiting: usize,
    spare: Vec<Work<F>>,
}

type Work<F> = Pin<Box<Option<F>>>;
type Aside<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

enum Task<'a, F> {
    Query(Asker, Work<F>),
    Relay(Asker, Aside<'a>),
    Renewal(Aside<'a>),
}

struct LaneQuery {
    asker: Asker,
    limit: u16,
    identity: Option<Box<str>>,
    received: Instant,
    /// Kept for what looks at more than the message says: its length, or a signature over it.
    raw: Option<Box<[u8]>>,
    request: Message,
    under: Conditions,
    passed: bool,
}

pub(super) fn open<'a>(server: &'a NativeServer, net: Rc<LaneNet<'a>>) -> impl Lane + 'a {
    let shared = net.clone();
    ServerLane {
        server,
        under: None,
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
        let (under, request) = (&query.under, &query.request);
        let log = QueryLog::until_sent(server.events(), query.received);
        let cx = Cx {
            net: &net,
            log: &log,
        };
        let reply = if query.raw.is_some() && is_signed(request) {
            aside(|| server.answer_signed(&cx, under, request, &ctx)).await
        } else {
            server.answer(&cx, under, query.passed, request, &ctx).await
        };
        let Some(reply) = reply else {
            return;
        };
        let mut out = net.out.borrow_mut();
        out.limit_to(query.limit.into());
        let transport = ctx.transport;
        let wire = server.write_reply(request, transport, &reply, under.tag(), &mut out);
        log.sent(wire);
        tap(&under.features, &ctx, query.received, wire);
    }
}

impl<'a, S, F> Lane for ServerLane<'a, S, F>
where
    S: Fn(LaneQuery) -> F,
    F: Future<Output = ()>,
{
    fn begin_round(&mut self) {
        if let Some(recorder) = &self.server.recorder {
            recorder.hold_log();
        }
    }

    fn end_round(&mut self) {
        self.under = None;
        if let Some(recorder) = &self.server.recorder {
            recorder.release_log();
        }
    }

    fn stream_idle_timeout(&mut self) -> Option<Duration> {
        let under = self.under.get_or_insert_with(|| self.server.conditions());
        let tenths = under.features.tcp_keepalive_100ms?;
        Some(Duration::from_millis(u64::from(tenths) * 100))
    }

    fn submit(
        &mut self,
        packet: &[u8],
        ctx: &RequestCtx<'_>,
        tag: Tag,
        received: Instant,
        now: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        let arrived = Now {
            instant: received,
            ..now
        };
        let under = self.under.get_or_insert_with(|| self.server.conditions());
        let passed = match self.server.answer_wire(under, packet, ctx, arrived, out) {
            Ok(()) => return LaneDisposition::Respond,
            Err(passed) => passed,
        };
        let mut request = match Message::parse(packet) {
            Ok(request) => request,
            Err(error) => {
                self.server.refuse_unreadable(packet, ctx, &error, out);
                return LaneDisposition::Respond;
            }
        };
        if ctx.transport.supports_xfr() && asks_transfer(&request) {
            return LaneDisposition::Transfer;
        }
        let asker = Asker {
            src: ctx.src,
            transport: ctx.transport,
            tag,
        };
        let query = LaneQuery {
            asker,
            limit: out.limit() as u16,
            identity: ctx.auth_identity.map(Box::from),
            received,
            raw: keep_what_answers(&mut request, packet, &under.features),
            request,
            under: under.clone(),
            passed,
        };
        let slot = self.slot();
        self.net.start(slot, now.instant, query.bytes());
        let mut work = self.spare.pop().unwrap_or_else(|| Box::pin(None));
        work.set(Some((self.start)(query)));
        let disposition = if !self.net.writing(out, || run_query(&self.net, &mut work)) {
            self.tasks[slot] = Some(Task::Query(asker, work));
            self.waiting += 1;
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

    fn relay(
        &mut self,
        asked: Relay<'_>,
        ctx: &RequestCtx<'_>,
        tag: Tag,
        now: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        let under = self.under.get_or_insert_with(|| self.server.conditions());
        let features = under.features.clone();
        let to = match features.relays.find(asked.to) {
            Ok(to) => to.clone(),
            Err(refused) => {
                refused.write_http1(&mut out.buf);
                return LaneDisposition::Respond;
            }
        };
        let slot = self.slot();
        self.net.start(slot, now.instant, asked.message.len());
        if !self.net.admit(None) {
            self.release(slot);
            return LaneDisposition::Full;
        }
        if let Err(refused) = self.server.admit_relay(&features, ctx) {
            self.release(slot);
            refused.write_http1(&mut out.buf);
            return LaneDisposition::Respond;
        }
        let (net, message) = (self.net.clone(), asked.message.to_vec());
        let mut work: Aside<'a> = Box::pin(relay(net, features, to, message));
        let ended = self.net.writing(out, || run(&self.net, work.as_mut()));
        let disposition = if ended {
            self.release(slot);
            LaneDisposition::Respond
        } else {
            let asker = Asker {
                src: ctx.src,
                transport: ctx.transport,
                tag,
            };
            self.tasks[slot] = Some(Task::Relay(asker, work));
            self.waiting += 1;
            LaneDisposition::Submitted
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
        let busiest = self.waiting;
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
            Some(Task::Query(_, work)) => run_query(&self.net, work),
            Some(Task::Relay(_, work) | Task::Renewal(work)) => run(&self.net, work.as_mut()),
            None => false,
        };
        if !ended {
            return;
        }
        let asker = match self.tasks[slot].take() {
            Some(Task::Query(asker, work)) => {
                self.spare.push(work);
                Some(asker)
            }
            Some(Task::Relay(asker, _)) => Some(asker),
            _ => None,
        };
        if let Some(asker) = asker {
            sink.answer(&asker, &mut self.net.out.borrow_mut().buf);
            self.waiting -= 1;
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
        if let Some(room) = queue_room(busiest, self.waiting + self.spare.len()) {
            self.spare.truncate(room.saturating_sub(self.waiting));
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
    fn bytes(&self) -> usize {
        self.request.footprint() + self.raw.as_ref().map_or(0, |raw| raw.len())
    }
}

/// A query may bring other records, whose names and data would wait with it.
fn keep_what_answers(
    request: &mut Message,
    packet: &[u8],
    features: &NativeFeatures,
) -> Option<Box<[u8]>> {
    if features.harden_large_queries && packet.len() > MAX_LARGE_QUERY_BYTES
        || request.header.opcode != 0
        || onetdns_dnssec::tsig::contains_tsig(request)
    {
        return Some(packet.into());
    }
    let transfer = asks_transfer(request);
    request.answers = Vec::new();
    if !transfer {
        request.authorities = Vec::new();
    }
    request
        .additionals
        .retain(|record| record.rtype == RecordType::OPT);
    shrink(&mut request.additionals);
    None
}

#[cfg(test)]
#[path = "../../tests/unit/native/lane.rs"]
mod tests;
