use std::net::{SocketAddr, TcpListener, UdpSocket};
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use std::time::{Duration, Instant};

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use onetdns_core::signal;
use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;
use onetdns_runtime::stream::StreamListener;

use crate::tls_material::slots::TicketKeys;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod wire;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SocketRole {
    Do53,
    Dot,
    Doh,
    Doq,
    Doh3,
    Dnscrypt,
    Control,
}

impl SocketRole {
    pub(crate) fn label(self) -> &'static str {
        match self {
            SocketRole::Do53 => "Plain DNS",
            SocketRole::Dot => "DoT",
            SocketRole::Doh => "DoH",
            SocketRole::Doq => "DoQ",
            SocketRole::Doh3 => "DoH3",
            SocketRole::Dnscrypt => "DNSCrypt",
            SocketRole::Control => "dashboard",
        }
    }
}

#[derive(Debug)]
pub(crate) enum ListeningSocket {
    Udp(UdpSocket),
    Tcp(TcpListener),
}

/// Port 0 never matches: the configured address differs from the bound one.
#[derive(Default)]
pub(crate) struct SocketPool {
    entries: Vec<(SocketRole, SocketAddr, ListeningSocket)>,
    tickets: TicketKeys,
}

/// Leaves the keys out.
impl std::fmt::Debug for SocketPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketPool")
            .field("entries", &self.entries)
            .finish_non_exhaustive()
    }
}

impl SocketPool {
    pub(crate) fn put_ticket_keys(&mut self, keys: TicketKeys) {
        self.tickets = keys;
    }

    pub(crate) fn take_ticket_keys(&mut self) -> TicketKeys {
        std::mem::take(&mut self.tickets)
    }

    pub(crate) fn put(&mut self, role: SocketRole, addr: SocketAddr, socket: ListeningSocket) {
        self.entries.push((role, addr, socket));
    }

    pub(crate) fn put_udp(&mut self, role: SocketRole, addr: SocketAddr, sockets: Vec<UdpSocket>) {
        let sockets = sockets.into_iter().map(ListeningSocket::Udp);
        self.entries
            .extend(sockets.map(|socket| (role, addr, socket)));
    }

    pub(crate) fn put_tcp(
        &mut self,
        role: SocketRole,
        listener: &StreamListener,
    ) -> std::io::Result<()> {
        let sockets = listener.sockets()?.into_iter();
        self.entries
            .extend(sockets.map(|socket| (role, listener.addr(), ListeningSocket::Tcp(socket))));
        Ok(())
    }

    pub(crate) fn take_udp(&mut self, role: SocketRole, addr: SocketAddr) -> Vec<UdpSocket> {
        self.take(role, addr, |socket| match socket {
            ListeningSocket::Udp(socket) => Ok(socket),
            other => Err(other),
        })
    }

    pub(crate) fn take_tcp(&mut self, role: SocketRole, addr: SocketAddr) -> Vec<TcpListener> {
        self.take(role, addr, |socket| match socket {
            ListeningSocket::Tcp(socket) => Ok(socket),
            other => Err(other),
        })
    }

    fn take<T>(
        &mut self,
        role: SocketRole,
        addr: SocketAddr,
        mut kind: impl FnMut(ListeningSocket) -> Result<T, ListeningSocket>,
    ) -> Vec<T> {
        let mut taken = Vec::new();
        let mut kept = Vec::with_capacity(self.entries.len());
        for (entry_role, entry_addr, socket) in self.entries.drain(..) {
            if entry_role != role || entry_addr != addr {
                kept.push((entry_role, entry_addr, socket));
                continue;
            }
            match kind(socket) {
                Ok(socket) => taken.push(socket),
                Err(socket) => kept.push((entry_role, entry_addr, socket)),
            }
        }
        self.entries = kept;
        taken
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn describe(&self) -> String {
        let mut names: Vec<String> = self
            .entries
            .iter()
            .map(|(role, addr, socket)| {
                let kind = match socket {
                    ListeningSocket::Udp(_) => "udp",
                    ListeningSocket::Tcp(_) => "tcp",
                };
                format!("{role:?}/{kind}/{addr}")
            })
            .collect();
        names.dedup();
        names.join(",")
    }
}

#[derive(Debug)]
pub(crate) enum FromPredecessor {
    /// The QUIC sockets are no longer read on this side.
    Sockets(SocketPool),
    Released(Carried),
}

#[derive(Debug, Default)]
pub(crate) struct Carried {
    pub(crate) stats: Option<Vec<u8>>,
    pub(crate) upstreams: Option<String>,
    pub(crate) sessions: Option<Vec<u8>>,
    pub(crate) jobs: Option<String>,
    pub(crate) guesses: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FromSuccessor {
    Request,
    Reading,
    Ready,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LinkError {
    Gone,
    TimedOut,
    Aborted,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    Unreadable,
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            LinkError::Gone => "the other process ended",
            LinkError::TimedOut => "the other process did not answer in time",
            LinkError::Aborted => "stopped while waiting",
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            LinkError::Unreadable => "the other process sent a message this one cannot read",
        })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
const LINK_POLL: Duration = Duration::from_millis(200);

pub(crate) struct Link<Out, In> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    stream: wire::Stream,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    messages: std::marker::PhantomData<fn(Out) -> In>,
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    tx: mpsc::Sender<Out>,
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    rx: mpsc::Receiver<In>,
}

pub(crate) type SuccessorLink = Link<FromPredecessor, FromSuccessor>;

pub(crate) type PredecessorLink = Link<FromSuccessor, FromPredecessor>;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
impl<Out, In> Link<Out, In> {
    pub(crate) fn send(&self, message: Out) -> Result<(), LinkError> {
        self.tx.send(message).map_err(|_| LinkError::Gone)
    }

    pub(crate) fn recv(&self, deadline: Instant, stop: &[&Signal]) -> Result<In, LinkError> {
        loop {
            if signal::any_raised(stop) {
                return Err(LinkError::Aborted);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(LinkError::TimedOut);
            }
            match self.rx.recv_timeout(left.min(LINK_POLL)) {
                Ok(message) => return Ok(message),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(LinkError::Gone),
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Links {
    pub(crate) predecessor: Mutex<Option<PredecessorLink>>,
    successor: Mutex<Offer>,
}

#[derive(Default)]
struct Offer {
    link: Option<SuccessorLink>,
    made: Arc<Signal>,
}

impl Links {
    pub(crate) fn offer(&self, link: SuccessorLink) {
        let mut offer = self.successor.lock_recover();
        offer.link = Some(link);
        offer.made.raise();
    }

    pub(crate) fn take_successor(&self) -> Option<SuccessorLink> {
        let mut offer = self.successor.lock_recover();
        let link = offer.link.take()?;
        offer.made = Arc::default();
        Some(link)
    }

    pub(crate) fn offered(&self) -> Arc<Signal> {
        self.successor.lock_recover().made.clone()
    }
}

#[cfg(test)]
#[path = "../tests/unit/link/testing.rs"]
pub(crate) mod testing;

#[cfg(test)]
#[path = "../tests/unit/link.rs"]
mod tests;
