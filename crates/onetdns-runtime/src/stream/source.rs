//! The sockets new clients come to.

use std::io;
use std::net::{TcpListener, UdpSocket};
use std::rc::Rc;
use std::sync::mpsc::Sender;
use std::sync::Arc;

use onetdns_core::poll::{Interest, Poller, Watch};
use onetdns_core::udp;

use super::datagram::DatagramService;
use super::event_loop::READ_BYTES;
use super::inbox::ListenSocket;
use super::{Listener, Service};

pub(super) struct Source {
    watch: Watch,
    pub kind: Kind,
}

#[derive(Clone)]
pub(super) enum Kind {
    Tcp(Rc<Acceptor>),
    Udp(Rc<Endpoint>),
}

/// `_reading` goes last: a stop waits until no loop holds one.
pub(super) struct Acceptor {
    pub socket: Arc<TcpListener>,
    pub listener: Arc<Listener>,
    pub service: Arc<dyn Service>,
    /// The connections go to every loop in turn.
    pub deal: bool,
    _reading: Sender<()>,
}

/// A UDP socket, which its connections keep open. `_reading` goes last, as in `Acceptor`.
pub(super) struct Endpoint {
    pub socket: Arc<UdpSocket>,
    pub listener: Arc<Listener>,
    pub service: Arc<dyn DatagramService>,
    /// Its place among the sockets of the listener.
    pub at: usize,
    /// How long a datagram may be.
    pub longest: usize,
    /// How many batches its receive buffer holds.
    pub batches: usize,
    _reading: Sender<()>,
}

impl Endpoint {
    /// How many datagrams come at once, and how many go.
    pub(super) fn batch(&self) -> usize {
        READ_BYTES / self.longest
    }
}

impl Source {
    pub(super) fn new(
        socket: ListenSocket,
        listener: Arc<Listener>,
        reading: Sender<()>,
    ) -> io::Result<Self> {
        let kind = match socket {
            ListenSocket::Tcp {
                socket,
                service,
                deal,
            } => Kind::Tcp(Rc::new(Acceptor {
                socket,
                listener,
                service,
                deal,
                _reading: reading,
            })),
            ListenSocket::Udp {
                socket,
                service,
                at,
            } => Kind::Udp(Rc::new(Endpoint {
                batches: udp::receive_buffer(&socket)?.div_ceil(READ_BYTES),
                socket,
                listener,
                longest: service.datagram_bytes(),
                service,
                at,
                _reading: reading,
            })),
        };
        Ok(Self {
            watch: Watch::default(),
            kind,
        })
    }

    pub(super) fn listener(&self) -> &Listener {
        match &self.kind {
            Kind::Tcp(acceptor) => &acceptor.listener,
            Kind::Udp(endpoint) => &endpoint.listener,
        }
    }

    pub(super) fn follow(&mut self, poller: &Poller, tag: u32) -> io::Result<()> {
        let watch = &mut self.watch;
        match &self.kind {
            Kind::Tcp(acceptor) => watch.follow(poller, &*acceptor.socket, Interest::Read, tag),
            Kind::Udp(endpoint) => watch.follow(poller, &*endpoint.socket, Interest::Read, tag),
        }
    }

    /// Needed before it is dropped, as a duplicate of the socket that another process or listener
    /// holds would keep it watched.
    pub(super) fn unfollow(&mut self, poller: &Poller) {
        let watch = &mut self.watch;
        let _ = match &self.kind {
            Kind::Tcp(acceptor) => watch.end(poller, &*acceptor.socket),
            Kind::Udp(endpoint) => watch.end(poller, &*endpoint.socket),
        };
    }

    /// Whether its listener has stopped and no connection needs the socket.
    pub(super) fn is_over(&self) -> bool {
        self.listener().is_stopped()
            && match &self.kind {
                Kind::Tcp(_) => true,
                Kind::Udp(endpoint) => Rc::strong_count(endpoint) == 1,
            }
    }
}
