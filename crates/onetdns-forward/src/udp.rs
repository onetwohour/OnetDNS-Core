use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use onetdns_core::upstream;

use crate::connect::outgoing_bind;
use crate::deadline::Resend;
use crate::ForwardError;

/// OPT is hop by hop (RFC 6891). Larger answers would arrive in fragments, often lost.
pub const UPSTREAM_UDP_PAYLOAD: u16 = onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD;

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
