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
    pub(crate) rcv_timeout: Option<Duration>,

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
    let sock = onetdns_core::udp::bind(bind)?;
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
pub const UPSTREAM_UDP_PAYLOAD: u16 = 1232;

/// Takes a socket from the pool.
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
    let bind = outgoing_bind(upstream);
    let mut socket = take_pooled_udp_socket(bind, false).map_err(io_err)?;
    let mut exchange = ExchangeSocket {
        sock: &socket.sock,
        rcv_timeout: socket.rcv_timeout,
    };
    let result = udp_exchange_on(
        &mut exchange,
        upstream,
        wire,
        wire_id,
        request,
        deadline,
        require_exact_question_case,
    );
    socket.rcv_timeout = exchange.rcv_timeout;

    if result.is_ok() {
        return_pooled_udp_socket(bind, socket);
    } else {
        discard_pooled_udp_socket(bind, socket);
    }
    result
}

struct ExchangeSocket<'a> {
    sock: &'a UdpSocket,
    rcv_timeout: Option<Duration>,
}

/// Keeps receiving until the deadline, dropping answers whose ID or question does not match, so
/// spoofing attempts cannot take the real answer's place. The loop never runs past the deadline, so
/// flooding invalid answers cannot extend the query budget. Retries over TCP on TC.
fn udp_exchange_on(
    exchange: &mut ExchangeSocket<'_>,
    upstream: SocketAddr,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    deadline: Instant,
    require_exact_question_case: bool,
) -> Result<Message, ForwardError> {
    let sock = exchange.sock;
    sock.send_to(wire, upstream).map_err(io_err)?;
    let mut saw_case_mismatch = false;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(if saw_case_mismatch {
                ForwardError::BadResponse
            } else {
                ForwardError::Timeout
            });
        }

        if !rcv_timeout_reusable(exchange.rcv_timeout, remaining) {
            sock.set_read_timeout(Some(remaining)).map_err(io_err)?;
            exchange.rcv_timeout = Some(remaining);
        }
        let received = UDP_RECV_BUFFER.with(|slot| {
            let mut buf = slot.borrow_mut();
            sock.recv_from(&mut buf).map(|(n, from)| {
                // Only datagrams from the upstream we queried are parsed; mismatched sources are
                // dropped below anyway, so filter before paying for the parse.
                if from == upstream {
                    (from, Message::parse_udp_reply(&buf[..n]))
                } else {
                    (from, None)
                }
            })
        });
        let (from, parsed) = match received {
            Ok(v) => v,
            // A reused timeout may be up to 1 ms short, and a socket timeout can end slightly early;
            // the loop's start ends the exchange once the deadline has passed.
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(io_err(e)),
        };

        if from != upstream {
            continue;
        }
        let Some(resp) = parsed else {
            continue;
        };
        if validate_response(request, &resp, Some(wire_id)).is_err() {
            continue;
        }
        if require_exact_question_case && !questions_case_exact(&request.questions, &resp.questions)
        {
            saw_case_mismatch = true;
            continue;
        }
        if resp.header.truncated {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ForwardError::Timeout);
            }
            return tcp_exchange(upstream, wire, wire_id, request, remaining);
        }
        return Ok(resp);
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
