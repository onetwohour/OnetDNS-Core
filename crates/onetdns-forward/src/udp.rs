//! UDP exchanges with an upstream, over sockets each thread pools and replaces after a fixed number
//! of uses, so the source port keeps changing.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use onetdns_proto::Message;

use crate::authority::questions_case_exact;
use crate::connect::outgoing_bind;
use crate::deadline::deadline_after;
use crate::tcp_query::tcp_exchange;
use crate::{io_err, reserve_within, validate_response, ForwardError};

thread_local! {
    /// Reused per thread instead of allocated per query.
    pub(crate) static UDP_RECV_BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0; 65_535]);

    static UDP_SOCKET_POOL: RefCell<HashMap<SocketAddr, UdpSocketPool>> =
        RefCell::new(HashMap::new());
}

pub(crate) const UDP_SOCKET_POOL_SIZE: usize = 16;

/// Sockets kept by every thread's pool together. Each is a file descriptor and the threads that
/// exchange are many, so past the limit a socket serves one exchange and is closed.
static UDP_SOCKETS_KEPT: AtomicUsize = AtomicUsize::new(0);

/// A quarter of the descriptor limit, leaving the rest to listeners and connections.
fn udp_sockets_kept_max() -> usize {
    onetdns_core::udp::descriptor_limit() / 4
}

/// Source port randomization is one leg of the cache poisoning defense. Reusing a socket
/// indefinitely exposes one port for long and weakens it, so sockets are reopened after this many
/// uses.
const UDP_SOCKET_POOL_MAX_USES: u32 = 16;

pub(crate) struct PooledUdpSocket {
    pub(crate) sock: UdpSocket,
    uses: u32,

    /// The receive timeout currently set.
    rcv_timeout: Option<Duration>,

    nonblocking: bool,

    /// Counted by this thread's pool and `UDP_SOCKETS_KEPT`; otherwise closed after one exchange.
    kept: bool,
}

/// Resetting the timeout each time costs a system call per socket; skip it when the cached value is
/// close to the time left.
fn rcv_timeout_reusable(cached: Option<Duration>, remaining: Duration) -> bool {
    match cached {
        Some(cached) => {
            cached <= remaining && remaining.saturating_sub(cached) <= Duration::from_millis(1)
        }
        None => false,
    }
}

#[derive(Default)]
/// Thread-local, so no locks.
struct UdpSocketPool {
    idle: Vec<PooledUdpSocket>,
    owned: usize,
}

impl Drop for UdpSocketPool {
    fn drop(&mut self) {
        UDP_SOCKETS_KEPT.fetch_sub(self.owned, Ordering::Relaxed);
    }
}

/// In the mode asked for; a socket is switched only when its last user wanted the other.
pub(crate) fn take_pooled_udp_socket(
    bind: SocketAddr,
    nonblocking: bool,
) -> std::io::Result<PooledUdpSocket> {
    let mut socket = pooled_udp_socket(bind)?;
    if socket.nonblocking != nonblocking {
        if let Err(error) = socket.sock.set_nonblocking(nonblocking) {
            discard_pooled_udp_socket(bind, socket);
            return Err(error);
        }
        socket.nonblocking = nonblocking;
    }
    Ok(socket)
}

fn pooled_udp_socket(bind: SocketAddr) -> std::io::Result<PooledUdpSocket> {
    let reused = UDP_SOCKET_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        let entry = pool.entry(bind).or_default();
        loop {
            // Grows to its full size first, so queries spread over distinct ports.
            let growing = entry.owned < UDP_SOCKET_POOL_SIZE
                && UDP_SOCKETS_KEPT.load(Ordering::Relaxed) < udp_sockets_kept_max();
            if growing || entry.idle.is_empty() {
                return None;
            }
            let index = u64::from_le_bytes(onetdns_core::ephemeral_random_array::<8>()) as usize
                % entry.idle.len();
            let mut picked = entry.idle.swap_remove(index);
            if picked.uses < UDP_SOCKET_POOL_MAX_USES {
                picked.uses += 1;
                return Some(picked);
            }
            entry.owned -= 1;
            UDP_SOCKETS_KEPT.fetch_sub(1, Ordering::Relaxed);
        }
    });
    if let Some(socket) = reused {
        return Ok(socket);
    }
    let sock = onetdns_core::udp::outgoing(bind)?;
    let kept = UDP_SOCKET_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        let entry = pool.entry(bind).or_default();
        let kept = entry.owned < UDP_SOCKET_POOL_SIZE
            && reserve_within(&UDP_SOCKETS_KEPT, udp_sockets_kept_max());
        entry.owned += usize::from(kept);
        kept
    });
    Ok(PooledUdpSocket {
        sock,
        uses: 1,
        rcv_timeout: None,
        nonblocking: false,
        kept,
    })
}

/// Closes it past the use limit, and when it is not kept.
pub(crate) fn return_pooled_udp_socket(bind: SocketAddr, socket: PooledUdpSocket) {
    if !socket.kept {
        return;
    }
    UDP_SOCKET_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        let entry = pool.entry(bind).or_default();
        if entry.idle.len() < UDP_SOCKET_POOL_SIZE {
            entry.idle.push(socket);
        } else {
            entry.owned = entry.owned.saturating_sub(1);
            UDP_SOCKETS_KEPT.fetch_sub(1, Ordering::Relaxed);
        }
    });
}

/// Called on a suspected spoofed response: the attacker already knows that port, and reusing it
/// would send the next query from it too.
pub(crate) fn discard_pooled_udp_socket(bind: SocketAddr, mut socket: PooledUdpSocket) {
    unpool_udp_socket(bind, &mut socket);
}

/// Takes the socket off this thread's pool; it is then closed or handed to another thread.
pub(crate) fn unpool_udp_socket(bind: SocketAddr, socket: &mut PooledUdpSocket) {
    if !std::mem::take(&mut socket.kept) {
        return;
    }
    UDP_SOCKET_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        let entry = pool.entry(bind).or_default();
        entry.owned = entry.owned.saturating_sub(1);
    });
    UDP_SOCKETS_KEPT.fetch_sub(1, Ordering::Relaxed);
}

/// The EDNS UDP size advertised to upstream and authoritative servers. OPT is hop by hop (RFC
/// 6891), so a client's larger size is not passed on: answers that large would arrive fragmented,
/// and fragments are often lost. A larger answer comes back truncated and is fetched over TCP.
pub const UPSTREAM_UDP_PAYLOAD: u16 = onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD;

/// Answers whose ID or question does not match the query are dropped. A truncated answer is asked
/// again over TCP.
pub(crate) fn udp_exchange(
    upstream: SocketAddr,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    timeout: Duration,
    require_exact_question_case: bool,
) -> Result<Message, ForwardError> {
    // Opening a socket counts against the timeout; it can take long enough to leave the next
    // upstream no time.
    let deadline = deadline_after(timeout);
    let mut saw_case_mismatch = false;
    let answer = udp_roundtrip(upstream, wire, deadline, |bytes| {
        let resp = Message::parse_udp_reply(bytes)?;
        validate_response(request, &resp, Some(wire_id)).ok()?;
        if require_exact_question_case && !questions_case_exact(&request.questions, &resp.questions)
        {
            saw_case_mismatch = true;
            return None;
        }
        Some(resp)
    });
    let resp = match answer {
        Err(ForwardError::Timeout) if saw_case_mismatch => return Err(ForwardError::BadResponse),
        answer => answer?,
    };
    if !resp.header.truncated {
        return Ok(resp);
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ForwardError::Timeout);
    }
    tcp_exchange(upstream, wire, wire_id, request, remaining)
}

/// Sends `packet` to `dest` and returns the first datagram from `dest` that `accept` takes. The rest
/// are dropped, so a spoofed answer cannot take the real one's place, and the loop never runs past
/// the deadline, so a flood of them cannot extend the budget. The socket goes back to the pool only
/// after an accepted reply.
pub(crate) fn udp_roundtrip<T>(
    dest: SocketAddr,
    packet: &[u8],
    deadline: Instant,
    accept: impl FnMut(&[u8]) -> Option<T>,
) -> Result<T, ForwardError> {
    let bind = outgoing_bind(dest);
    let mut socket = take_pooled_udp_socket(bind, false).map_err(io_err)?;
    let result = socket.roundtrip(dest, packet, deadline, accept);
    if result.is_ok() {
        return_pooled_udp_socket(bind, socket);
    } else {
        discard_pooled_udp_socket(bind, socket);
    }
    result
}

impl PooledUdpSocket {
    fn roundtrip<T>(
        &mut self,
        dest: SocketAddr,
        packet: &[u8],
        deadline: Instant,
        mut accept: impl FnMut(&[u8]) -> Option<T>,
    ) -> Result<T, ForwardError> {
        self.sock.send_to(packet, dest).map_err(io_err)?;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ForwardError::Timeout);
            }
            if !rcv_timeout_reusable(self.rcv_timeout, remaining) {
                self.sock
                    .set_read_timeout(Some(remaining))
                    .map_err(io_err)?;
                self.rcv_timeout = Some(remaining);
            }
            let received = UDP_RECV_BUFFER.with(|slot| -> std::io::Result<Option<T>> {
                let mut buf = slot.borrow_mut();
                let (n, from) = self.sock.recv_from(&mut buf)?;
                // Datagrams from elsewhere are dropped before paying for `accept`.
                Ok(if from == dest {
                    accept(&buf[..n])
                } else {
                    None
                })
            });
            match received {
                Ok(Some(value)) => return Ok(value),
                Ok(None) => {}
                // A reused timeout may be up to 1 ms short, and a socket timeout can end slightly
                // early; the loop's start ends the exchange once the deadline has passed.
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(e) => return Err(io_err(e)),
            }
        }
    }
}

/// The sockets this thread keeps for `bind`: how many are idle, and how many it owns in all.
#[cfg(test)]
pub(crate) fn udp_pool_counts(bind: SocketAddr) -> (usize, usize) {
    UDP_SOCKET_POOL.with(|pool| {
        pool.borrow()
            .get(&bind)
            .map_or((0, 0), |entry| (entry.idle.len(), entry.owned))
    })
}

#[cfg(test)]
mod tests;
