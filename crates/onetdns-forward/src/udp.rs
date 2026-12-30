//! UDP exchanges with an upstream, each from a socket of its own on a random port.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use onetdns_core::upstream;
use onetdns_proto::Message;

use crate::connect::outgoing_bind;
use crate::deadline::{deadline_after, Resend};
use crate::tcp_query::tcp_exchange;
use crate::{validate_response, ForwardError};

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
) -> Result<Message, ForwardError> {
    // Opening a socket counts against the timeout; it can take long enough to leave the next
    // upstream no time.
    let deadline = deadline_after(timeout);
    let resp = udp_roundtrip(upstream, wire, deadline, |bytes| {
        let resp = Message::parse_udp_reply(bytes)?;
        validate_response(request, &resp, Some(wire_id)).ok()?;
        Some(resp)
    })?;
    if !resp.header.truncated {
        return Ok(resp);
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ForwardError::Timeout);
    }
    tcp_exchange(upstream, wire, wire_id, request, remaining)
}

/// Sends `packet` to `dest`, again each time `Resend` says so, and returns the first datagram from
/// `dest` that `accept` takes. The rest are dropped, so a spoofed answer cannot take the real one's
/// place, and the loop never runs past the deadline, so a flood of them cannot extend the budget.
pub(crate) fn udp_roundtrip<T>(
    dest: SocketAddr,
    packet: &[u8],
    deadline: Instant,
    mut accept: impl FnMut(&[u8]) -> Option<T>,
) -> Result<T, ForwardError> {
    let socket = upstream::udp(outgoing_bind(dest))?;
    socket.send_to(packet, dest)?;
    let mut resend = Resend::new(None, Instant::now());
    loop {
        let now = Instant::now();
        if deadline <= now {
            return Err(ForwardError::Timeout);
        }
        if resend.due(now) {
            socket.send_to(packet, dest)?;
        }
        let wait = resend.at().min(deadline).saturating_duration_since(now);
        socket.set_read_timeout(Some(wait))?;
        // Datagrams from elsewhere are dropped before paying for `accept`.
        let received = onetdns_core::udp::receive(&socket, |bytes, from| {
            (from == dest).then(|| accept(bytes)).flatten()
        });
        match received {
            Ok(Some(value)) => return Ok(value),
            Ok(None) => {}
            // A socket timeout can end slightly early; the loop's start ends the exchange once the
            // deadline has passed.
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(ForwardError::from(e)),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/udp.rs"]
mod tests;
