use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::memory::{Budget, Holder, Share};

/// What a connection that asks nothing takes: at most half of it in this process, whatever it
/// speaks, and about as much in the kernel for its socket.
pub const CONNECTION_BYTES: usize = 8 << 10;

/// Client connections open at once over every TCP transport of a process, and the memory for what
/// they bring. Each holds a descriptor, so by default they may take half the descriptor limit and
/// leave the rest to upstream sockets, listeners and files.
#[derive(Debug)]
pub struct ConnectionLimiter {
    max: usize,
    /// Bytes they may take now, `CONNECTION_BYTES` each.
    memory: fn() -> usize,
    open: AtomicUsize,
    /// Pays for the input, queries and output they hold.
    contents: Arc<Budget>,
}

/// A taken slot, returned on drop however the connection ends.
pub struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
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
        QueryLogWrites, QuicConnections, UpstreamResponses,
    };
    let lenders = [
        QuicConnections,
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

impl ConnectionLimiter {
    pub fn new(max: usize, memory: fn() -> usize) -> Self {
        Self {
            max,
            memory,
            open: AtomicUsize::new(0),
            contents: Arc::new(Budget::new(Holder::Connections.bytes())),
        }
    }

    /// One connection's share of the memory for what they hold.
    pub fn share(&self) -> Share {
        Share::new(self.contents.clone())
    }

    fn room(&self) -> usize {
        self.max.min((self.memory)() / CONNECTION_BYTES)
    }

    /// None at the limit. A connection that closes can still give its place to another.
    pub fn try_acquire(self: &Arc<Self>) -> Option<ConnectionGuard> {
        let room = self.room();
        self.open
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |open| {
                (open < room).then_some(open + 1)
            })
            .ok()
            .map(|_| ConnectionGuard {
                limiter: self.clone(),
            })
    }

    /// Whether more are open than there is room for, now that others need their memory.
    pub fn is_over(&self) -> bool {
        self.open.load(Ordering::Relaxed) > self.room()
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.limiter.open.fetch_sub(1, Ordering::Relaxed);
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
