//! The synchronous path of the stream transports. It may wait on an upstream, so a pool runs it.

use std::sync::mpsc;
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::isolation::catch_request;
use onetdns_core::workers::{Pool, Work};
use onetdns_core::Uptime;
use onetdns_proto::{Message, Writer};

use super::inbox::{Event, Inbox, Promise, Then};
use crate::{
    encode_for, observe, Asker, Handler, Now, RequestCtx, Transmit, Transport, WireDisposition,
};

pub(super) type Fallbacks = Pool<Resolve>;

pub(super) struct Resolve {
    pub handler: Arc<dyn Handler>,
    pub inbox: Arc<Inbox>,
}

pub(super) enum Task {
    Query(Query),
    Job(Promise, Box<dyn FnOnce() -> Option<Vec<u8>> + Send>),
}

pub(super) struct Query {
    pub packet: Box<[u8]>,
    pub asker: Asker,
    pub identity: Option<Box<str>>,
    pub received: Instant,
    /// What it takes of its connection's share until it ends.
    pub paid: usize,
}

impl Work for Resolve {
    type Job = Task;
    type Local = Writer;

    fn local(&self) -> Writer {
        Writer::new()
    }

    fn run(&self, writer: &mut Writer, task: Task) {
        let query = match task {
            Task::Query(query) => query,
            Task::Job(promise, job) => {
                if let Some(wire) = job() {
                    promise.keep(wire);
                }
                return;
            }
        };
        self.handler.begin_round();
        let mut reply = Reply {
            inbox: &self.inbox,
            asker: query.asker,
            paid: query.paid,
            last: Vec::new(),
            close: true,
        };
        let answered = catch_request(|| self.answer(&query, writer, &mut reply));
        reply.close = answered != Ok(true) || reply.last.is_empty();
        drop(reply);
        self.handler.end_round();
    }
}

impl Resolve {
    /// False when the connection is to close.
    fn answer(&self, query: &Query, writer: &mut Writer, reply: &mut Reply<'_>) -> bool {
        let packet = &query.packet;
        let ctx = RequestCtx {
            src: query.asker.src,
            transport: query.asker.transport,
            raw: Some(packet),
            auth_identity: query.identity.as_deref(),
        };
        let now = Now {
            instant: query.received,
            uptime: Uptime::now(),
        };
        writer.clear();
        match self.handler.handle_wire(packet, &ctx, writer, now) {
            WireDisposition::Respond => return !writer.buf.is_empty() && reply.send(&writer.buf),
            WireDisposition::Drop => return false,
            WireDisposition::Fallback => {}
        }
        let request = match Message::parse(packet) {
            Ok(request) => request,
            Err(error) => {
                observe::record_error(ctx.transport.name(), "dns_parse", Some(ctx.src), error);
                // Its framing still marks where the next message starts, so the connection goes on.
                let response = self.handler.handle_unparsable(packet, &ctx);
                return response.is_some_and(|response| {
                    writer.clear();
                    response.try_encode_into(writer).is_ok() && reply.send(&writer.buf)
                });
            }
        };
        let handler = &self.handler;
        // An HTTP response carries one message.
        if ctx.transport == Transport::DoH {
            let mut out = Responses {
                request: &request,
                writer,
                reply,
            };
            return handler.respond(&request, &ctx, query.received, &mut out);
        }
        let sent =
            handler.handle_preencoded_stream(&request, &ctx, writer, &mut |wire| reply.send(wire));
        sent.unwrap_or_else(|| {
            let mut out = Responses {
                request: &request,
                writer,
                reply,
            };
            handler.handle_stream(&request, &ctx, &mut out)
        })
    }
}

struct Responses<'a, 'b> {
    request: &'a Message,
    writer: &'a mut Writer,
    reply: &'a mut Reply<'b>,
}

impl Transmit for Responses<'_, '_> {
    fn send(&mut self, response: &Message) -> Option<&[u8]> {
        let transport = self.reply.asker.transport;
        let wire = encode_for(transport, self.request, response, self.writer);
        self.reply.send(wire).then_some(wire)
    }
}

/// Keeps each message until the next one comes, as the last goes with the end of the query.
struct Reply<'a> {
    inbox: &'a Inbox,
    asker: Asker,
    paid: usize,
    last: Vec<u8>,
    close: bool,
}

impl Reply<'_> {
    /// Waits until the message before has left, so a slow client makes a transfer hold two at most.
    fn send(&mut self, wire: &[u8]) -> bool {
        let before = std::mem::replace(&mut self.last, wire.to_vec());
        if before.is_empty() {
            return true;
        }
        let (more, left) = mpsc::channel();
        self.inbox.post(Event::Answer {
            tag: self.asker.tag,
            wire: before,
            then: Then::More(more),
        });
        let sent = left.recv().is_ok();
        if !sent {
            self.last = Vec::new();
        }
        sent
    }
}

impl Drop for Reply<'_> {
    fn drop(&mut self) {
        self.inbox.post(Event::Answer {
            tag: self.asker.tag,
            wire: std::mem::take(&mut self.last),
            then: Then::Done {
                paid: self.paid,
                close: self.close,
            },
        });
    }
}
