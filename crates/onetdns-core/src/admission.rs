use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::memory::{Budget, Holder, Share};

/// What it takes in this process; the kernel takes about as much for a socket.
pub const CONNECTION_BYTES: usize = 4 << 10;

pub struct ConnectionLimiter {
    max_sockets: Box<dyn Fn() -> usize + Send + Sync>,
    sockets: AtomicUsize,
    places: Share,
    contents: Arc<Budget>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Socket {
    Own,
    Shared,
}

impl Socket {
    fn bytes(self) -> usize {
        match self {
            Socket::Own => 2 * CONNECTION_BYTES,
            Socket::Shared => CONNECTION_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lack {
    Descriptors,
    Memory,
}

pub struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
    socket: Socket,
}

impl ConnectionLimiter {
    pub fn new(
        max_sockets: impl Fn() -> usize + Send + Sync + 'static,
        memory: fn() -> usize,
    ) -> Self {
        let contents = Budget::new(Holder::Connections.bytes());
        let places = Budget::following(memory);
        Self::paid_by(max_sockets, Arc::new(places), Arc::new(contents))
    }

    pub(crate) fn paid_by(
        max_sockets: impl Fn() -> usize + Send + Sync + 'static,
        places: Arc<Budget>,
        contents: Arc<Budget>,
    ) -> Self {
        Self {
            max_sockets: Box::new(max_sockets),
            sockets: AtomicUsize::new(0),
            places: Share::new(places),
            contents,
        }
    }

    pub(crate) fn sockets(&self) -> usize {
        self.sockets.load(Ordering::Relaxed)
    }

    pub(crate) fn held(&self) -> usize {
        self.places.held()
    }

    pub fn share(&self) -> Share {
        Share::new(self.contents.clone())
    }

    /// Refused at a limit, where a connection that closes can still pass its place on.
    pub fn try_acquire(self: &Arc<Self>, socket: Socket) -> Result<ConnectionGuard, Lack> {
        if socket == Socket::Own && !self.take_socket() {
            return Err(Lack::Descriptors);
        }
        if !self.places.resize(0, socket.bytes()) {
            if socket == Socket::Own {
                self.sockets.fetch_sub(1, Ordering::Relaxed);
            }
            return Err(Lack::Memory);
        }
        Ok(ConnectionGuard {
            limiter: self.clone(),
            socket,
        })
    }

    pub fn is_full(&self) -> bool {
        self.places.room() < Socket::Shared.bytes()
    }

    fn take_socket(&self) -> bool {
        let limit = (self.max_sockets)();
        let one_more = |open: usize| (open < limit).then_some(open + 1);
        self.sockets
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, one_more)
            .is_ok()
    }

    pub fn is_over(&self) -> bool {
        !self.places.fits()
    }

    pub fn overspent(&self) -> Option<usize> {
        self.contents.overspent()
    }
}

impl ConnectionGuard {
    pub fn pass_on(mut self, socket: Socket) -> Option<Self> {
        let limiter = &self.limiter;
        match (self.socket, socket) {
            (Socket::Shared, Socket::Own) if !limiter.take_socket() => return None,
            (Socket::Own, Socket::Shared) => {
                limiter.sockets.fetch_sub(1, Ordering::Relaxed);
            }
            _ => {}
        }
        limiter.places.overdraw(socket.bytes());
        limiter.places.resize(self.socket.bytes(), 0);
        self.socket = socket;
        Some(self)
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let limiter = &self.limiter;
        limiter.places.resize(self.socket.bytes(), 0);
        if self.socket == Socket::Own {
            limiter.sockets.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// One IPv6 host can change addresses within its /64.
pub fn client_network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

#[cfg(test)]
#[path = "../tests/unit/admission.rs"]
mod tests;
