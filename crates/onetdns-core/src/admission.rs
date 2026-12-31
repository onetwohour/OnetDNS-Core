use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use crate::memory::{Budget, Holder, Share};
use crate::{udp, upstream};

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

type Process = OnceLock<Arc<ConnectionLimiter>>;

static CLIENTS: Process = OnceLock::new();

static MANAGERS: Process = OnceLock::new();

fn sockets_of(limiter: &Process) -> usize {
    let sockets = |limiter: &Arc<ConnectionLimiter>| limiter.sockets.load(Ordering::Relaxed);
    limiter.get().map_or(0, sockets)
}

pub(crate) fn sockets() -> usize {
    sockets_of(&CLIENTS) + sockets_of(&MANAGERS)
}

/// Half of what the others leave, so some are always left for listeners and files.
pub(crate) fn descriptors_beside(taken: usize) -> usize {
    udp::descriptor_limit().saturating_sub(taken) / 2
}

pub(crate) fn client_bytes() -> usize {
    CLIENTS.get().map_or(0, |clients| clients.places.held())
}

fn memory() -> usize {
    Holder::OpenConnections.with_lent(Holder::Exchanges, upstream::bytes())
}

impl ConnectionLimiter {
    pub fn of_process() -> &'static Arc<Self> {
        CLIENTS.get_or_init(|| {
            Arc::new(Self::paid_by(
                || descriptors_beside(upstream::open() + sockets_of(&MANAGERS)),
                Arc::new(Budget::following(memory)),
                Holder::Connections.budget().clone(),
            ))
        })
    }

    /// Apart from the DNS clients', so those cannot keep the users out.
    pub fn of_management() -> &'static Arc<Self> {
        MANAGERS.get_or_init(|| {
            let connections = Holder::ControlConnections.budget();
            Arc::new(Self::paid_by(
                || descriptors_beside(upstream::open() + sockets_of(&CLIENTS)),
                connections.clone(),
                connections.clone(),
            ))
        })
    }

    pub fn new(
        max_sockets: impl Fn() -> usize + Send + Sync + 'static,
        memory: fn() -> usize,
    ) -> Self {
        let contents = Budget::new(Holder::Connections.bytes());
        let places = Budget::following(memory);
        Self::paid_by(max_sockets, Arc::new(places), Arc::new(contents))
    }

    fn paid_by(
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
