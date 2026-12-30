//! For tests: sessions without a socket, whose clock and turns the test sets.

use std::io::{self, Read, Write};

use onetdns_core::workers::Pool;

use super::*;
use crate::stream::fallback::Resolve;
use crate::stream::inbox::Inbox;
use crate::stream::Service;
use crate::Handler;

/// What one session asks, answered by a lane of its own.
pub struct TestQueries {
    /// Whether it is its turn for the work of a handshake.
    pub turn: bool,
    used: Use,
    start: Instant,
    now: Now,
    handler: Arc<dyn Handler>,
    connections: Arc<ConnectionLimiter>,
    fallbacks: Arc<Fallbacks>,
    in_flight: InFlight,
    writer: Writer,
}

impl TestQueries {
    pub fn new(handler: Arc<dyn Handler>) -> Self {
        let now = Now::read();
        let resolve = Resolve {
            handler: handler.clone(),
            inbox: Arc::new(Inbox::new().unwrap()),
        };
        Self {
            turn: true,
            used: Use::none(now.instant),
            start: now.instant,
            now,
            handler,
            connections: ConnectionLimiter::of_process().clone(),
            fallbacks: Pool::taking_turns("test-spare", resolve, usize::MAX),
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

    /// No thread takes a job from now on.
    pub fn lose_threads(&self) {
        self.fallbacks.close(None);
    }

    /// Whether it was used at all, and since when it is idle.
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
            fallbacks: &self.fallbacks,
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
    /// What the session needed last.
    pub next: Next,
    pub out: Vec<u8>,
    unread: Vec<u8>,
}

impl TestSession {
    /// None when the service refuses the client, which comes from loopback.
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
