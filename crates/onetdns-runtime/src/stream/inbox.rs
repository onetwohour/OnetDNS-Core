//! What the rest of the process leaves for a loop.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use onetdns_core::admission::ConnectionGuard;
use onetdns_core::poll::Waker;

use super::{DatagramService, Listener, Service};
use crate::Tag;

pub(super) enum Event {
    Listen(Listen),
    Stop(Arc<Listener>),
    /// A connection another loop accepted.
    Connection(Accepted, Arc<dyn Service>),
    /// An empty `wire` is no answer.
    Answer {
        tag: Tag,
        wire: Vec<u8>,
        then: Then,
    },
    /// No listener will come any more.
    End,
}

pub(super) struct Listen {
    pub socket: ListenSocket,
    pub listener: Arc<Listener>,
    pub reading: Sender<()>,
    pub outcome: Sender<io::Result<()>>,
}

/// See `Acceptor` and `Endpoint`, which it becomes.
pub(super) enum ListenSocket {
    Tcp {
        socket: Arc<TcpListener>,
        service: Arc<dyn Service>,
        deal: bool,
    },
    Udp {
        socket: Arc<UdpSocket>,
        service: Arc<dyn DatagramService>,
        at: usize,
    },
}

/// Dropped in field order, as `Connection` is.
pub(super) struct Accepted {
    pub stream: TcpStream,
    pub peer: SocketAddr,
    pub place: ConnectionGuard,
    pub listener: Arc<Listener>,
}

/// Runs in the loop once a message has left, and is dropped if it cannot.
pub(super) type Left = Box<dyn FnOnce() + Send>;

pub(super) enum Then {
    /// More messages answer the query.
    More(Left),
    /// What it `paid` goes back to the connection's share.
    Done { paid: usize, close: bool },
}

/// The answer to something asked on a connection, which code outside the loop gives. The
/// connection closes when it is dropped without one.
pub struct Promise {
    inbox: Arc<Inbox>,
    tag: Tag,
    paid: usize,
    wire: Option<Vec<u8>>,
}

impl Promise {
    pub(super) fn new(inbox: Arc<Inbox>, tag: Tag, paid: usize) -> Self {
        Self {
            inbox,
            tag,
            paid,
            wire: None,
        }
    }

    /// Sends `wire`, which more is to follow. `left` runs in the loop once it has left, and is
    /// dropped if it cannot.
    pub fn send(&self, wire: Vec<u8>, left: impl FnOnce() + Send + 'static) {
        self.inbox.post(Event::Answer {
            tag: self.tag,
            wire,
            then: Then::More(Box::new(left)),
        });
    }

    /// `wire` comes to `Session::answer`, empty or not.
    pub fn keep(mut self, wire: Vec<u8>) {
        self.wire = Some(wire);
    }
}

impl Drop for Promise {
    fn drop(&mut self) {
        let then = Then::Done {
            paid: self.paid,
            close: self.wire.is_none(),
        };
        let (tag, wire) = (self.tag, self.wire.take().unwrap_or_default());
        self.inbox.post(Event::Answer { tag, wire, then });
    }
}

pub(super) struct Inbox {
    /// None once the loop has ended.
    events: Mutex<Option<Vec<Event>>>,
    pub waker: Waker,
}

impl Inbox {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            events: Mutex::new(Some(Vec::new())),
            waker: Waker::new()?,
        })
    }

    /// Wakes the loop only for the first event, as it takes all there are.
    pub(super) fn post(&self, event: Event) {
        let mut events = self.lock();
        let Some(waiting) = events.as_mut() else {
            return;
        };
        waiting.push(event);
        let first = waiting.len() == 1;
        drop(events);
        if first {
            self.waker.wake();
        }
    }

    /// `into` is empty, and its buffer takes the next events.
    pub(super) fn take(&self, into: &mut Vec<Event>) {
        if let Some(events) = self.lock().as_mut() {
            std::mem::swap(events, into);
        }
    }

    /// Drops what waits and what comes later, so nobody waits for the loop.
    pub(super) fn close(&self) {
        let events = self.lock().take();
        drop(events);
    }

    fn lock(&self) -> MutexGuard<'_, Option<Vec<Event>>> {
        self.events.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
