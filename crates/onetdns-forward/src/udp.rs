use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use onetdns_core::upstream;
use onetdns_proto::Message;

use crate::connect::outgoing_bind;
use crate::deadline::{deadline_after, Resend};
use crate::exchange::over_tcp;
use crate::{validate_response, ForwardError};

/// OPT is hop by hop (RFC 6891). Larger answers would arrive in fragments, often lost.
pub const UPSTREAM_UDP_PAYLOAD: u16 = onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD;

pub(crate) fn udp_exchange(
    upstream: SocketAddr,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    timeout: Duration,
    patience: Duration,
) -> Result<Message, ForwardError> {
    // Opening a socket counts too, as it can take long.
    let deadline = deadline_after(timeout);
    let resp = udp_roundtrip(upstream, wire, deadline, patience, |bytes| {
        let resp = Message::parse_udp_reply(bytes, None)?;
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
    over_tcp(upstream, wire, wire_id, request, remaining)
}

/// Strays are dropped and the deadline stands, so a flood cannot extend the budget.
pub(crate) fn udp_roundtrip<T>(
    dest: SocketAddr,
    packet: &[u8],
    deadline: Instant,
    patience: Duration,
    mut accept: impl FnMut(&[u8]) -> Option<T>,
) -> Result<T, ForwardError> {
    let socket = upstream::udp(outgoing_bind(dest))?;
    socket.send_to(packet, dest)?;
    let mut resend = Resend::new(Some(patience), Instant::now());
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
        let received = onetdns_core::udp::receive(&socket, |bytes, from| {
            (from == dest).then(|| accept(bytes)).flatten()
        });
        match received {
            Ok(Some(value)) => return Ok(value),
            Ok(None) => {}
            // A socket timeout can end slightly early; the loop's start checks the deadline.
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(ForwardError::from(e)),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/udp.rs"]
mod tests;
