//! UDP exchanges with an upstream, each from a socket of its own on a random port.

use std::cell::RefCell;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use onetdns_core::upstream;
use onetdns_proto::Message;

use crate::authority::questions_case_exact;
use crate::connect::outgoing_bind;
use crate::deadline::deadline_after;
use crate::tcp_query::tcp_exchange;
use crate::{io_err, validate_response, ForwardError};

thread_local! {
    /// Reused per thread instead of allocated per query.
    pub(crate) static UDP_RECV_BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0; 65_535]);
}

/// A socket for one query to `dest`. It closes with the exchange, so a port an attacker saw never
/// carries another query (RFC 5452).
pub(crate) fn query_socket(
    dest: SocketAddr,
    nonblocking: bool,
) -> io::Result<upstream::Socket<UdpSocket>> {
    let socket = upstream::udp(outgoing_bind(dest))?;
    if nonblocking {
        socket.set_nonblocking(true)?;
    }
    Ok(socket)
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
/// the deadline, so a flood of them cannot extend the budget.
pub(crate) fn udp_roundtrip<T>(
    dest: SocketAddr,
    packet: &[u8],
    deadline: Instant,
    mut accept: impl FnMut(&[u8]) -> Option<T>,
) -> Result<T, ForwardError> {
    let socket = query_socket(dest, false).map_err(io_err)?;
    socket.send_to(packet, dest).map_err(io_err)?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ForwardError::Timeout);
        }
        socket.set_read_timeout(Some(remaining)).map_err(io_err)?;
        let received = UDP_RECV_BUFFER.with(|slot| -> io::Result<Option<T>> {
            let mut buf = slot.borrow_mut();
            let (n, from) = socket.recv_from(&mut buf)?;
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
            // A socket timeout can end slightly early; the loop's start ends the exchange once the
            // deadline has passed.
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(io_err(e)),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/udp.rs"]
mod tests;
