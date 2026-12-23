use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::memory::{Budget, Holder, Share};

/// Client connections open at once over every TCP transport of a process, and the memory those
/// without a thread hold of their first frame. Each connection holds a descriptor, so by default
/// they may take half the descriptor limit and leave the rest to upstream sockets, listeners and
/// files.
#[derive(Debug)]
pub struct ConnectionLimiter {
    max: usize,
    open: AtomicUsize,
    first_frames: Arc<Budget>,
}

/// A taken slot, returned on drop however the connection ends.
pub struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
}

impl Default for ConnectionLimiter {
    fn default() -> Self {
        Self::with_max(crate::udp::descriptor_limit() / 2)
    }
}

impl ConnectionLimiter {
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self::with_max(max))
    }

    fn with_max(max: usize) -> Self {
        Self {
            max,
            open: AtomicUsize::new(0),
            first_frames: Arc::new(Budget::new(Holder::FirstFrames.bytes())),
        }
    }

    /// A share of the memory connections may hold of their first frame before a thread takes them.
    pub fn first_frame_share(&self) -> Share {
        Share::new(self.first_frames.clone())
    }

    /// `None` at the limit; the caller closes the connection.
    pub fn try_acquire(self: &Arc<Self>) -> Option<ConnectionGuard> {
        self.open
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |open| {
                (open < self.max).then_some(open + 1)
            })
            .ok()
            .map(|_| ConnectionGuard {
                limiter: self.clone(),
            })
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
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_full_limiter_refuses_until_a_connection_closes() {
        let limiter = ConnectionLimiter::new(2);
        let first = limiter.try_acquire().unwrap();
        let second = limiter.try_acquire().unwrap();
        assert!(limiter.try_acquire().is_none(), "한도를 넘겨 받았습니다");

        drop(first);
        assert!(
            limiter.try_acquire().is_some(),
            "닫힌 연결의 자리를 돌려받지 못했습니다"
        );
        drop(second);
    }

    #[test]
    fn connections_take_half_the_descriptor_limit() {
        assert_eq!(
            ConnectionLimiter::default().max,
            crate::udp::descriptor_limit() / 2
        );
    }

    #[test]
    fn client_network_is_the_ipv4_address_or_the_ipv6_64() {
        assert_eq!(
            client_network(ip("2001:db8:1:2:aaaa::1")),
            client_network(ip("2001:db8:1:2:bbbb::2"))
        );
        assert_eq!(
            client_network(ip("2001:db8:1:2:aaaa::1")),
            ip("2001:db8:1:2::")
        );
        assert_ne!(
            client_network(ip("2001:db8:1:2::1")),
            client_network(ip("2001:db8:1:3::1"))
        );
        assert_eq!(client_network(ip("::ffff:192.0.2.1")), ip("192.0.2.1"));
        assert_ne!(
            client_network(ip("192.0.2.1")),
            client_network(ip("192.0.2.2"))
        );
    }
}
