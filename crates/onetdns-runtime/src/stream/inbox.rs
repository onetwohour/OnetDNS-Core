use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use onetdns_core::admission::ConnectionGuard;
use onetdns_core::poll::Waker;

use super::crew::Crew;
use super::intake::AnyQueryService;
use super::{DatagramService, Listener, Service};
use crate::Tag;

pub(super) enum Event {
    Listen(Listen, Sender<io::Result<()>>),
    Help(Arc<Crew>),
    /// A connection that held this much had to go.
    GiveWay(usize),
    Stop(Arc<Listener>),
    Connection(Accepted, Arc<dyn Service>),
    Answer {
        tag: Tag,
        wire: Vec<u8>,
        then: Then,
    },
    End,
}

pub(super) struct Listen {
    pub socket: ListenSocket,
    pub listener: Arc<Listener>,
    pub reading: Sender<()>,
    pub parked: bool,
}

#[derive(Clone)]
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
    Queries {
        socket: Arc<UdpSocket>,
        service: Arc<dyn AnyQueryService>,
        crew: Option<Arc<Crew>>,
    },
}

/// Dropped in field order, as `Connection` is.
pub(super) struct Accepted {
    pub stream: TcpStream,
    pub peer: SocketAddr,
    pub place: ConnectionGuard,
    pub listener: Arc<Listener>,
}

pub(super) type Left = Box<dyn FnOnce() + Send>;

pub(super) enum Then {
    More(Left),
    Done { paid: usize, close: bool },
}

/// The connection closes when it is dropped without an answer.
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

    pub fn send(&self, wire: Vec<u8>, left: impl FnOnce() + Send + 'static) {
        self.inbox.post(Event::Answer {
            tag: self.tag,
            wire,
            then: Then::More(Box::new(left)),
        });
    }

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

    pub(super) fn take(&self, into: &mut Vec<Event>) {
        if let Some(events) = self.lock().as_mut() {
            std::mem::swap(events, into);
        }
    }

    pub(super) fn close(&self) {
        let events = self.lock().take();
        drop(events);
    }

    fn lock(&self) -> MutexGuard<'_, Option<Vec<Event>>> {
        self.events.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
