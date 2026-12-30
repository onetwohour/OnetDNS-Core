use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::memory::{Budget, Holder, Share};

/// The most a connection that asks nothing takes in this process, whatever it speaks. The kernel
/// takes about as much for a socket of its own.
pub const CONNECTION_BYTES: usize = 4 << 10;

/// Client connections open at once over every transport of a process that keeps them, and the
/// memory for what they bring.
#[derive(Debug)]
pub struct ConnectionLimiter {
    /// How many may have a socket of their own. Each of those holds a descriptor, so by default
    /// they may take half the descriptor limit and leave the rest to upstream sockets, listeners
    /// and files.
    max_sockets: usize,
    /// Bytes they may take now.
    memory: fn() -> usize,
    /// Bytes they take, in units of `CONNECTION_BYTES`.
    taken: AtomicUsize,
    sockets: AtomicUsize,
    /// Pays for the input, queries and output they hold.
    contents: Arc<Budget>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Socket {
    Own,
    /// Its listener's, as over QUIC.
    Shared,
}

impl Socket {
    /// What a connection with it takes, in units of `CONNECTION_BYTES`.
    fn units(self) -> usize {
        match self {
            Socket::Own => 2,
            Socket::Shared => 1,
        }
    }
}

/// What is missing for one more connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lack {
    Descriptors,
    Memory,
}

/// A taken slot, returned on drop however the connection ends.
pub struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
    socket: Socket,
}

impl Default for ConnectionLimiter {
    fn default() -> Self {
        Self {
            contents: Holder::Connections.budget().clone(),
            ..Self::new(crate::udp::descriptor_limit() / 2, memory)
        }
    }
}

/// What connections may take now: their own part, and what the holders that count their bytes
/// leave of theirs. A holder that comes to need its part gets it back, for a connection can close
/// at any time.
fn memory() -> usize {
    use Holder::{
        Connections, ControlRequests, DohRequests, HandshakeMessages, OpenConnections,
        QueryLogWrites, UpstreamResponses,
    };
    let lenders = [
        Connections,
        ControlRequests,
        DohRequests,
        UpstreamResponses,
        HandshakeMessages,
        QueryLogWrites,
    ];
    let lent = lenders.iter().map(|holder| holder.budget().unused());
    OpenConnections.bytes() + lent.sum::<usize>()
}

/// Adds `more` to `count`, unless that takes it past `limit`.
fn take(count: &AtomicUsize, more: usize, limit: usize) -> bool {
    let taken = |count: usize| Some(count + more).filter(|taken| *taken <= limit);
    count
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, taken)
        .is_ok()
}

impl ConnectionLimiter {
    pub fn new(max_sockets: usize, memory: fn() -> usize) -> Self {
        Self {
            max_sockets,
            memory,
            taken: AtomicUsize::new(0),
            sockets: AtomicUsize::new(0),
            contents: Arc::new(Budget::new(Holder::Connections.bytes())),
        }
    }

    /// One connection's share of the memory for what they hold.
    pub fn share(&self) -> Share {
        Share::new(self.contents.clone())
    }

    fn room(&self) -> usize {
        (self.memory)() / CONNECTION_BYTES
    }

    /// Refused at a limit, where a connection that closes can still pass its place on.
    pub fn try_acquire(self: &Arc<Self>, socket: Socket) -> Result<ConnectionGuard, Lack> {
        if socket == Socket::Own && !take(&self.sockets, 1, self.max_sockets) {
            return Err(Lack::Descriptors);
        }
        if !take(&self.taken, socket.units(), self.room()) {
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

    /// Whether they take more than there is room for, as when others come to need their memory.
    pub fn is_over(&self) -> bool {
        self.taken.load(Ordering::Relaxed) > self.room()
    }
}

impl ConnectionGuard {
    /// The place of a connection that has closed, for a new one. None when that one needs a
    /// descriptor that is not left. One that takes more than the closed one did may take the
    /// connections over their room.
    pub fn pass_on(mut self, socket: Socket) -> Option<Self> {
        let limiter = &self.limiter;
        match (self.socket, socket) {
            (Socket::Shared, Socket::Own) if !take(&limiter.sockets, 1, limiter.max_sockets) => {
                return None;
            }
            (Socket::Own, Socket::Shared) => {
                limiter.sockets.fetch_sub(1, Ordering::Relaxed);
            }
            _ => {}
        }
        limiter.taken.fetch_add(socket.units(), Ordering::Relaxed);
        limiter
            .taken
            .fetch_sub(self.socket.units(), Ordering::Relaxed);
        self.socket = socket;
        Some(self)
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let limiter = &self.limiter;
        limiter
            .taken
            .fetch_sub(self.socket.units(), Ordering::Relaxed);
        if self.socket == Socket::Own {
            limiter.sockets.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// The network a per-client limit counts: an IPv4 address, or the /64 holding an IPv6 address,
/// since one IPv6 host can change addresses within its /64. An IPv4-mapped address counts as its
/// IPv4 address.
pub fn client_network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

#[cfg(test)]
#[path = "../tests/unit/admission.rs"]
mod tests;
