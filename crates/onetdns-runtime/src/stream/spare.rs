use std::net::SocketAddr;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::isolation::catch_request;
use onetdns_core::workers::{Pool, Work};
use onetdns_proto::Writer;

use super::inbox::{Event, Inbox, Promise, Then};
use crate::{Handler, RequestCtx, Tag, Transport};

pub(super) type Spares = Pool<Spare>;

pub(super) struct Spare {
    pub handler: Arc<dyn Handler>,
    pub inbox: Arc<Inbox>,
}

pub(super) enum Task {
    Transfer(Transfer),
    Job(Promise, Box<dyn FnOnce(Promise) + Send>),
}

pub(super) struct Transfer {
    pub packet: Box<[u8]>,
    pub client: SocketAddr,
    pub transport: Transport,
    pub identity: Option<Box<str>>,
    pub received: Instant,
    pub tag: Tag,
    pub paid: usize,
}

impl Work for Spare {
    type Job = Task;
    type Local = Writer;

    fn local(&self) -> Writer {
        Writer::new()
    }

    fn run(&self, writer: &mut Writer, task: Task) {
        let transfer = match task {
            Task::Transfer(transfer) => transfer,
            Task::Job(promise, job) => return job(promise),
        };
        let ctx = RequestCtx {
            src: transfer.client,
            transport: transfer.transport,
            raw: Some(&transfer.packet),
            auth_identity: transfer.identity.as_deref(),
        };
        let mut reply = Reply {
            inbox: &self.inbox,
            tag: transfer.tag,
            paid: transfer.paid,
            last: Vec::new(),
            close: true,
        };
        let (handler, received) = (&self.handler, transfer.received);
        handler.begin_round();
        let sent = catch_request(|| {
            writer.clear();
            let emit = &mut |wire: &[u8]| reply.send(wire);
            handler.transfer(&transfer.packet, &ctx, received, writer, emit)
        });
        reply.close = sent != Ok(true) || reply.last.is_empty();
        drop(reply);
        handler.end_round();
    }
}

/// The last message goes with the end of the transfer, so each waits for the next.
struct Reply<'a> {
    inbox: &'a Inbox,
    tag: Tag,
    paid: usize,
    last: Vec<u8>,
    close: bool,
}

impl Reply<'_> {
    /// Waits for the message before, so a slow client makes a transfer hold two at most.
    fn send(&mut self, wire: &[u8]) -> bool {
        let before = std::mem::replace(&mut self.last, wire.to_vec());
        if before.is_empty() {
            return true;
        }
        let (tell, left) = mpsc::channel();
        let more = move || {
            let _ = tell.send(());
        };
        self.inbox.post(Event::Answer {
            tag: self.tag,
            wire: before,
            then: Then::More(Box::new(more)),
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
            tag: self.tag,
            wire: std::mem::take(&mut self.last),
            then: Then::Done {
                paid: self.paid,
                close: self.close,
            },
        });
    }
}
