//! What the rest of the process leaves for a loop.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use onetdns_core::admission::ConnectionGuard;
use onetdns_core::poll::Waker;

use super::Listener;
use crate::Tag;

pub(super) enum Event {
    Listen(Listen),
    Stop(Arc<Listener>),
    /// A connection another loop accepted.
    Connection(Accepted),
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
    pub socket: Arc<TcpListener>,
    pub listener: Arc<Listener>,
    pub reading: Sender<()>,
    /// The connections go to every loop in turn.
    pub deal: bool,
    pub outcome: Sender<io::Result<()>>,
}

/// Dropped in field order, as `Connection` is.
pub(super) struct Accepted {
    pub stream: TcpStream,
    pub peer: SocketAddr,
    pub place: ConnectionGuard,
    pub listener: Arc<Listener>,
}

pub(super) enum Then {
    /// More messages answer the query. Told once this one has left, and dropped if it cannot.
    More(Sender<()>),
    /// What it `paid` goes back to the connection's share.
    Done { paid: usize, close: bool },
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
