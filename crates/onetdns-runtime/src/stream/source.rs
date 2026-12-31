use std::io;
use std::net::{TcpListener, UdpSocket};
use std::rc::Rc;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::poll::{Interest, Poller, Watch};
use onetdns_core::udp;

use super::crew::Crew;
use super::datagram::DatagramService;
use super::inbox::{Listen, ListenSocket};
use super::intake::Intake;
use super::{Listener, Service};
use crate::Tag;

pub(super) struct Source {
    watch: Watch,
    pub kind: Kind,
}

pub(super) enum Kind {
    Tcp(Rc<Acceptor>),
    Udp(Rc<Endpoint>),
    Queries(Port),
}

/// `_reading` goes last: a stop waits until no loop holds one.
pub(super) struct Acceptor {
    pub socket: Arc<TcpListener>,
    pub listener: Arc<Listener>,
    pub service: Arc<dyn Service>,
    pub deal: bool,
    _reading: Sender<()>,
}

pub(super) struct Outlet {
    pub socket: Arc<UdpSocket>,
    pub listener: Arc<Listener>,
    pub batch: usize,
}

pub(super) struct Endpoint {
    pub outlet: Rc<Outlet>,
    pub service: Arc<dyn DatagramService>,
    pub at: usize,
    pub longest: usize,
    pub batches: usize,
    _reading: Sender<()>,
}

pub(super) struct Port {
    pub intake: Box<dyn Intake>,
    pub outlet: Rc<Outlet>,
    pub crew: Option<Arc<Crew>>,
    pub tag: Tag,
    pub parked: bool,
    /// None once it is stopped: another process may read the socket from then on.
    reading: Option<Sender<()>>,
}

impl Port {
    fn reads(&self) -> bool {
        !self.parked && !self.outlet.listener.is_stopped()
    }
}

impl Source {
    pub(super) fn new(listen: Listen, input: usize, tag: Tag, at: usize) -> io::Result<Self> {
        let Listen {
            socket,
            listener,
            reading,
            parked,
        } = listen;
        let outlet = |socket, longest| {
            Rc::new(Outlet {
                socket,
                listener: listener.clone(),
                batch: input / longest,
            })
        };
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
            } => {
                let longest = service.datagram_bytes();
                Kind::Udp(Rc::new(Endpoint {
                    batches: udp::receive_buffer(&socket)?.div_ceil(input),
                    outlet: outlet(socket, longest),
                    longest,
                    service,
                    at,
                    _reading: reading,
                }))
            }
            ListenSocket::Queries {
                socket,
                service,
                crew,
            } => {
                let outlet = outlet(socket, service.place_bytes());
                Kind::Queries(Port {
                    intake: service.intake(outlet.clone(), tag)?,
                    outlet,
                    parked: parked && crew.as_ref().is_some_and(|crew| crew.park(at)),
                    crew,
                    tag,
                    reading: Some(reading),
                })
            }
        };
        Ok(Self {
            watch: Watch::default(),
            kind,
        })
    }

    pub(super) fn listener(&self) -> &Arc<Listener> {
        match &self.kind {
            Kind::Tcp(acceptor) => &acceptor.listener,
            Kind::Udp(endpoint) => &endpoint.outlet.listener,
            Kind::Queries(port) => &port.outlet.listener,
        }
    }

    pub(super) fn follow(&mut self, poller: &Poller, tag: u32) -> io::Result<()> {
        let watch = &mut self.watch;
        let outlet = match &self.kind {
            Kind::Tcp(acceptor) => {
                return watch.follow(poller, &*acceptor.socket, Interest::Read, tag);
            }
            Kind::Udp(endpoint) => &endpoint.outlet,
            Kind::Queries(port) if !port.reads() => return Ok(()),
            Kind::Queries(port) => &port.outlet,
        };
        watch.follow(poller, &*outlet.socket, Interest::Read, tag)
    }

    /// A duplicate that another holder keeps open would keep it watched.
    pub(super) fn unfollow(&mut self, poller: &Poller) {
        let watch = &mut self.watch;
        let _ = match &self.kind {
            Kind::Tcp(acceptor) => watch.end(poller, &*acceptor.socket),
            Kind::Udp(endpoint) => watch.end(poller, &*endpoint.outlet.socket),
            Kind::Queries(port) => watch.end(poller, &*port.outlet.socket),
        };
    }

    /// One that owes nothing is over at once, and its socket closes before `reading` goes.
    pub(super) fn stop(&mut self, poller: &Poller) {
        let Kind::Queries(port) = &mut self.kind else {
            return;
        };
        let _ = self.watch.end(poller, &*port.outlet.socket);
        if port.intake.owes() > 0 {
            port.reading = None;
        }
    }

    pub(super) fn port(&self) -> Option<&Port> {
        match &self.kind {
            Kind::Queries(port) => Some(port),
            _ => None,
        }
    }

    pub(super) fn port_mut(&mut self) -> Option<&mut Port> {
        match &mut self.kind {
            Kind::Queries(port) => Some(port),
            _ => None,
        }
    }

    pub(super) fn drained_by(&self) -> Option<Instant> {
        self.port()?.outlet.listener.drained_by()
    }

    pub(super) fn is_over(&self, now: Instant) -> bool {
        self.listener().is_stopped()
            && match &self.kind {
                Kind::Tcp(_) => true,
                Kind::Udp(endpoint) => Rc::strong_count(endpoint) == 1,
                Kind::Queries(port) => {
                    port.intake.owes() == 0 || self.drained_by().is_some_and(|by| by <= now)
                }
            }
    }
}
