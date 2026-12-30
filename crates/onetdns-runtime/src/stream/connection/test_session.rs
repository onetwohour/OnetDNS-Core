//! For tests: one session without a socket, whose clock and turns the test sets.

use super::super::fallback::Resolve;
use super::super::inbox::Inbox;
use super::super::Service;
use super::*;
use crate::Handler;
use onetdns_core::workers::Pool;

/// Writes arrive as the client's input, and reads take the session's output.
pub struct TestSession {
    pub session: Box<dyn Session>,
    /// What the session needed last.
    pub next: Next,
    pub out: Vec<u8>,
    /// Whether it is its turn for the work of a handshake.
    pub turn: bool,
    used: Use,
    start: Instant,
    now: Now,
    unread: Vec<u8>,
    handler: Arc<dyn Handler>,
    connections: Arc<ConnectionLimiter>,
    fallbacks: Arc<Fallbacks>,
    in_flight: InFlight,
}

impl TestSession {
    /// None when the service refuses the client, which comes from loopback.
    pub fn open(service: &impl Service, handler: Arc<dyn Handler>) -> Option<Self> {
        let session = service.open(([127, 0, 0, 1], 1).into())?;
        let now = Now::read();
        let resolve = Resolve {
            handler: handler.clone(),
            inbox: Arc::new(Inbox::new().unwrap()),
        };
        Some(Self {
            session,
            next: Next::Input,
            out: Vec::new(),
            turn: true,
            used: Use::none(now.instant),
            start: now.instant,
            now,
            unread: Vec::new(),
            handler,
            connections: Arc::default(),
            fallbacks: Pool::taking_turns("test-spare", resolve, usize::MAX),
            in_flight: InFlight::default(),
        })
    }

    pub fn at(&self, seconds: u64) -> Instant {
        self.start + Duration::from_secs(seconds)
    }

    pub fn move_to(&mut self, seconds: u64) {
        self.now.instant = self.at(seconds);
    }

    /// Whether it was used at all, and since when it is idle.
    pub fn idle(&self) -> (bool, Instant) {
        (self.used.fresh, self.used.last)
    }

    pub fn receive(&mut self, bytes: &[u8]) -> Next {
        self.unread.extend_from_slice(bytes);
        let poller = Poller::new().unwrap();
        let mut lane = self.handler.lane(&poller);
        let mut queries = Queries {
            lane: &mut *lane,
            writer: &mut Writer::new(),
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
        };
        let received = self
            .session
            .receive(&mut self.unread, &mut queries, &mut self.out);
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
