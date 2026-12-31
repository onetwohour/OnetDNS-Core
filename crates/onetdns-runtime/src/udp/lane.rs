use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::listen::ACCEPT_RETRY;
use onetdns_core::memory::queue_room;
use onetdns_core::poll::{Interest, Poller, Ready, Watch, WAITER};
use onetdns_core::udp::DRAIN_LIMIT;
use onetdns_proto::Writer;

use super::batch::{recv_failed, send_or_record, Batch};
use super::{hold, on_query, serve_owed, Fallbacks, Held, Reader, FALLBACKS_DROPPED};
use crate::{
    Asker, Handler, Lane, LaneDisposition, LaneSink, Now, RequestCtx, Tag, SERVER_UDP_MAX,
};

/// Opened before the worker's thread starts, so a failure is the server's.
pub(super) struct Post {
    poller: Poller,
    listener: Watch,
    /// What the kernel would have spent had they stayed unread.
    capacity: usize,
}

impl Post {
    pub(super) fn new(sock: &UdpSocket) -> io::Result<Self> {
        let poller = Poller::new()?;
        let mut listener = Watch::default();
        listener.follow(&poller, sock, Interest::Read, WAITER)?;
        Ok(Self {
            poller,
            listener,
            capacity: onetdns_core::udp::receive_buffer(sock)?,
        })
    }
}

pub(super) fn worker<H: Handler>(reader: &Reader<'_, H>, mut post: Post) {
    while reader.read(|| reader.handler.reactor_active()) {
        Driver::new(reader, &mut post).run();
        // The spares read again from here on.
        reader.fallbacks.wake();
    }
}

struct Driver<'a, H> {
    reader: &'a Reader<'a, H>,
    poller: &'a Poller,
    listener: &'a mut Watch,
    intake: Intake<'a>,
    batch: Batch,
    writer: Writer,
    ready: Vec<Ready>,
    now: Instant,
}

impl<'a, H: Handler> Driver<'a, H> {
    fn new(reader: &'a Reader<'a, H>, post: &'a mut Post) -> Self {
        let poller = &post.poller;
        Self {
            reader,
            poller,
            listener: &mut post.listener,
            intake: Intake {
                lane: reader.handler.lane(poller),
                fallbacks: reader.fallbacks,
                waiting: VecDeque::new(),
                bytes: 0,
                capacity: post.capacity,
            },
            batch: Batch::new(reader.batch_size),
            writer: Writer::with_limit(SERVER_UDP_MAX),
            ready: Vec::new(),
            now: Instant::now(),
        }
    }

    fn run(mut self) {
        let spares = self.reader.fallbacks.work();
        while spares.read_with(self.reader.shutdown, |sock| self.drive(sock)) {
            serve_owed(self.reader.fallbacks);
            if self.finished() {
                return;
            }
        }
        if let Some(sock) = spares.socket().as_ref() {
            self.drain(sock);
        }
    }

    fn drive(&mut self, sock: &UdpSocket) {
        let spares = self.reader.fallbacks.work();
        self.now = Instant::now();
        while !self.reader.shutdown.load(Ordering::Relaxed) && !spares.owes() && !self.finished() {
            self.turn(sock, None);
        }
    }

    /// The listener is left alone: at a handover another process reads it now.
    fn drain(&mut self, sock: &UdpSocket) {
        let _ = self.listener.end(self.poller, sock);
        self.now = Instant::now();
        let until = self.reader.fallbacks.work().shared.drain_until.get();
        let until = until.copied().unwrap_or(self.now + DRAIN_LIMIT);
        while self.intake.busy() && self.now < until {
            self.turn(sock, Some(until));
        }
        FALLBACKS_DROPPED.add(self.intake.waiting.len() as u64);
    }

    fn finished(&self) -> bool {
        !self.intake.busy() && !self.reader.handler.reactor_active()
    }

    /// One batch of each kind, or the exchanges in flight would wait behind a backlog.
    fn turn(&mut self, sock: &UdpSocket, until: Option<Instant>) {
        let until = if self.intake.has_next() {
            Some(self.now)
        } else {
            let retry = (!self.intake.waiting.is_empty()).then(|| self.now + ACCEPT_RETRY);
            let wake = self.intake.lane.next_wake();
            wake.into_iter().chain(retry).chain(until).min()
        };
        let timeout = until.map(|until| until.saturating_duration_since(self.now));
        if let Err(error) = self.poller.wait(&mut self.ready, timeout) {
            recv_failed(&error);
        }
        let now = Now::read();
        self.now = now.instant;
        let mut arrived = self.ready.iter();
        let arrived = arrived.position(|event| event.tag == WAITER);

        self.reader.handler.begin_round();
        if let Some(event) = arrived {
            self.ready.swap_remove(event);
            self.batch.take(sock);
            self.batch.answer(sock, |packet, src, writer| {
                self.intake.submit(packet, src, now.instant, now, writer)
            });
        }
        for _ in 0..self.reader.batch_size {
            let Some(query) = self.intake.next() else {
                break;
            };
            let Held {
                packet,
                src,
                received,
            } = query;
            let writer = &mut self.writer;
            if self.intake.submit(&packet, src, received, now, writer) {
                send_or_record(sock, &writer.buf, src);
            }
        }
        let fallbacks = self.intake.fallbacks;
        let mut sink = Sink { sock, fallbacks };
        // Upstream replies are outside input, so a panic one raises ends only this pass.
        let _ = onetdns_core::isolation::catch_request(|| {
            let (ready, writer) = (&self.ready, &mut self.writer);
            let lane = &mut self.intake.lane;
            lane.advance(ready, now.instant, writer, &mut sink);
        });
        self.reader.handler.end_round();
    }
}

struct Intake<'a> {
    lane: Box<dyn Lane + 'a>,
    fallbacks: &'a Arc<Fallbacks>,
    waiting: VecDeque<Held>,
    bytes: usize,
    capacity: usize,
}

impl Intake<'_> {
    fn busy(&self) -> bool {
        self.lane.busy() || !self.waiting.is_empty()
    }

    fn submit(
        &mut self,
        packet: &[u8],
        src: SocketAddr,
        received: Instant,
        now: Now,
        writer: &mut Writer,
    ) -> bool {
        on_query(packet, src, writer, |ctx, writer| {
            let query = || Held {
                packet: packet.into(),
                src,
                received,
            };
            match self.take(packet, ctx, received, now, writer) {
                LaneDisposition::Respond => return !writer.buf.is_empty(),
                LaneDisposition::Submitted => {}
                LaneDisposition::Full => self.keep(query()),
                LaneDisposition::Fallback => {
                    hold(self.fallbacks, Held::bytes(packet.len()), query);
                }
            }
            false
        })
    }

    fn take(
        &mut self,
        packet: &[u8],
        ctx: &RequestCtx<'_>,
        received: Instant,
        now: Now,
        writer: &mut Writer,
    ) -> LaneDisposition {
        let datagram = Tag::default();
        self.lane
            .submit(packet, ctx, datagram, received, now, writer)
    }

    /// In a full queue the oldest gives way, since its client gives up first.
    fn keep(&mut self, query: Held) {
        self.bytes += Held::bytes(query.packet.len());
        self.waiting.push_back(query);
        while self.bytes > self.capacity && self.leave(VecDeque::pop_front).is_some() {
            FALLBACKS_DROPPED.add(1);
        }
    }

    fn has_next(&mut self) -> bool {
        !self.waiting.is_empty() && self.lane.has_room()
    }

    /// The newest first, since its client waits longest from here.
    fn next(&mut self) -> Option<Held> {
        if self.has_next() {
            self.leave(VecDeque::pop_back)
        } else {
            None
        }
    }

    fn leave(&mut self, end: fn(&mut VecDeque<Held>) -> Option<Held>) -> Option<Held> {
        let query = end(&mut self.waiting)?;
        self.bytes -= Held::bytes(query.packet.len());
        if let Some(room) = queue_room(self.waiting.len(), self.waiting.capacity()) {
            self.waiting.shrink_to(room);
        }
        Some(query)
    }
}

struct Sink<'a> {
    sock: &'a UdpSocket,
    fallbacks: &'a Arc<Fallbacks>,
}

impl LaneSink for Sink<'_> {
    fn answer(&mut self, asker: &Asker, wire: &[u8]) {
        if !wire.is_empty() {
            send_or_record(self.sock, wire, asker.src);
        }
    }

    fn hold(&mut self, asker: Asker, packet: Box<[u8]>, received: Instant) {
        hold(self.fallbacks, Held::bytes(packet.len()), || Held {
            packet,
            src: asker.src,
            received,
        });
    }
}

#[cfg(test)]
#[path = "../../tests/unit/udp/lane.rs"]
mod tests;
