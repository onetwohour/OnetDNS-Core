use std::io::{self, Read, Write};

use onetdns_core::admission::ConnectionLimiter;
use onetdns_core::poll::Poller;
use onetdns_core::workers::Pool;
use onetdns_proto::{Message, Writer};

use super::*;
use crate::stream::answers::Answers;
use crate::stream::spare::{Spare, Spares};
use crate::stream::Service;
use crate::{encode_for, Handler, Lane, LaneDisposition, Now, RequestCtx};

pub struct EachQuery<F>(pub F);

impl<F> Lane for EachQuery<F>
where
    F: FnMut(&[u8], &RequestCtx<'_>, &mut Writer) -> LaneDisposition,
{
    fn submit(
        &mut self,
        packet: &[u8],
        ctx: &RequestCtx<'_>,
        _: Tag,
        _: Instant,
        _: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        (self.0)(packet, ctx, out)
    }
}

pub struct Answering<F>(pub F);

impl<F> Handler for Answering<F>
where
    F: Fn(&Message, &RequestCtx<'_>) -> Option<Message> + Send + Sync + 'static,
{
    fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
        Box::new(EachQuery(
            |packet: &[u8], ctx: &RequestCtx<'_>, out: &mut Writer| {
                answer_with(packet, ctx, out, |request| (self.0)(request, ctx))
            },
        ))
    }
}

pub fn answer_with(
    packet: &[u8],
    ctx: &RequestCtx<'_>,
    out: &mut Writer,
    answer: impl FnOnce(&Message) -> Option<Message>,
) -> LaneDisposition {
    if let Ok(request) = Message::parse(packet) {
        if let Some(response) = answer(&request) {
            encode_for(ctx.transport, &request, &response, out);
        }
    }
    LaneDisposition::Respond
}

struct Nowhere;

impl Answers for Nowhere {
    fn put(&self, _: Tag, _: Vec<u8>, _: Then) {}
}

pub struct TestQueries {
    pub turn: bool,
    used: Use,
    start: Instant,
    now: Now,
    handler: Arc<dyn Handler>,
    pub connections: Arc<ConnectionLimiter>,
    spares: Arc<Spares>,
    in_flight: InFlight,
    writer: Writer,
}

impl TestQueries {
    pub fn new(handler: Arc<dyn Handler>) -> Self {
        let now = Now::read();
        let spare = Spare {
            handler: handler.clone(),
            answers: Arc::new(Nowhere),
        };
        Self {
            turn: true,
            used: Use::none(now.instant),
            start: now.instant,
            now,
            handler,
            connections: onetdns_core::quota::clients().clone(),
            spares: Pool::taking_turns("test-spare", spare, usize::MAX),
            in_flight: InFlight::default(),
            writer: Writer::new(),
        }
    }

    pub fn at(&self, seconds: u64) -> Instant {
        self.start + Duration::from_secs(seconds)
    }

    pub fn move_to(&mut self, seconds: u64) {
        self.now.instant = self.at(seconds);
    }

    pub fn now(&self) -> Instant {
        self.now.instant
    }

    pub fn wait(&mut self, time: Duration) {
        self.now.instant += time;
    }

    pub fn lose_threads(&self) {
        self.spares.close(None);
    }

    pub fn idle(&self) -> (bool, Instant) {
        (self.used.fresh, self.used.last)
    }

    pub fn with<T>(&mut self, ask: impl FnOnce(&mut Queries<'_>) -> T) -> T {
        let poller = Poller::new().unwrap();
        let mut lane = self.handler.lane(&poller);
        ask(&mut Queries {
            lane: &mut *lane,
            writer: &mut self.writer,
            in_flight: &mut self.in_flight,
            used: &mut self.used,
            connections: &self.connections,
            spares: &self.spares,
            tag: Tag::default(),
            received: self.now.instant,
            now: self.now,
            turn: Turn {
                queries: u32::MAX,
                handshake: self.turn,
            },
        })
    }
}

/// Writes arrive as the client's input, and reads take the session's output.
pub struct TestSession {
    pub session: Box<dyn Session>,
    pub queries: TestQueries,
    pub next: Next,
    pub out: Vec<u8>,
    unread: Vec<u8>,
}

impl TestSession {
    pub fn open(service: &impl Service, handler: Arc<dyn Handler>) -> Option<Self> {
        Some(Self {
            session: service.open(([127, 0, 0, 1], 1).into())?,
            queries: TestQueries::new(handler),
            next: Next::Input,
            out: Vec::new(),
            unread: Vec::new(),
        })
    }

    pub fn receive(&mut self, bytes: &[u8]) -> Next {
        self.unread.extend_from_slice(bytes);
        let (session, out) = (&mut self.session, &mut self.out);
        let received = self
            .queries
            .with(|queries| session.receive(&mut self.unread, queries, out));
        self.unread.drain(..received.used);
        self.next = received.next;
        self.next
    }
}

impl Read for TestSession {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = buf.len().min(self.out.len());
        buf[..count].copy_from_slice(&self.out[..count]);
        self.out.drain(..count);
        Ok(count)
    }
}

impl Write for TestSession {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.receive(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
