//! Admission: a request gets a thread once all of it has arrived, in memory its share pays for.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::memory::{Budget, Buffer, Holder, Share};
use onetdns_core::pace::Pace;

use super::http::{overloaded, Halt};

/// The memory the requests of every management listener may hold until they are answered. It is
/// apart from that of the DNS listeners, so filling a DNS port does not keep anyone off this API.
pub fn request_budget() -> Arc<Budget> {
    Holder::ControlRequests.budget().clone()
}

/// A request that is still coming in.
pub(super) struct Arriving {
    received: Buffer,
    scan: RequestScan,
    pace: Pace,
}

impl Arriving {
    pub(super) fn new(requests: &Arc<Budget>) -> Self {
        Self {
            received: Buffer::new(Share::new(requests.clone())),
            scan: RequestScan::Head { searched: 0 },
            pace: Pace::default(),
        }
    }

    /// Takes what the parser will read of `input`. True once the request is whole.
    pub(super) fn take(
        &mut self,
        mut input: &[u8],
        limit: usize,
        now: Instant,
        peer: SocketAddr,
    ) -> Result<bool, Halt> {
        self.pace.moved(input.len(), now);
        loop {
            let required = self.scan.required(&self.received, limit);
            let missing = required.saturating_sub(self.received.len());
            if missing == 0 {
                return Ok(true);
            }
            if !self.received.share().fits() {
                return Err(overloaded(Some(peer)));
            }
            if input.is_empty() {
                return Ok(false);
            }
            let (more, rest) = input.split_at(missing.min(input.len()));
            if !self.received.extend(more, required) {
                return Err(overloaded(Some(peer)));
            }
            input = rest;
        }
    }

    /// Whether any of it has arrived.
    pub(super) fn begun(&self) -> bool {
        !self.received.is_empty()
    }

    /// When more of it must have arrived.
    pub(super) fn by(&self) -> Option<Instant> {
        self.pace.by()
    }

    pub(super) fn into_received(self) -> Buffer {
        self.received
    }
}

/// How far a request has been read.
enum RequestScan {
    /// The head has not ended within the first `searched` bytes.
    Head { searched: usize },
    /// The head has ended, and the parser will read `required` bytes in all.
    Body { required: usize },
}

impl RequestScan {
    /// Total bytes the parser will read, as far as `received` tells; `received` extends what the
    /// last call saw. Only new bytes are searched for the end of the head.
    fn required(&mut self, received: &[u8], limit: usize) -> usize {
        const END: &[u8] = b"\r\n\r\n";
        match *self {
            Self::Body { required } => required,
            Self::Head { searched } => {
                let Some(at) = received[searched..]
                    .windows(END.len())
                    .position(|window| window == END)
                else {
                    // The end may straddle the next read.
                    *self = Self::Head {
                        searched: received.len().saturating_sub(END.len() - 1),
                    };
                    // Until it ends, a head may take all the memory for requests.
                    return limit;
                };
                let required =
                    control_request_required_bytes(received, searched + at + END.len(), limit);
                *self = Self::Body { required };
                required
            }
        }
    }
}

/// Total bytes the parser will read for a request whose headers are complete. Admits nothing:
/// only a single valid Content-Length is waited for; duplicates, malformed values,
/// Transfer-Encoding and requests longer than `limit` count as ready at the headers, so the parser
/// rejects them at once.
fn control_request_required_bytes(header: &[u8], header_end: usize, limit: usize) -> usize {
    let Ok(text) = std::str::from_utf8(&header[..header_end]) else {
        return header_end;
    };
    let mut content_length = None;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((name, raw_value)) = line.split_once(':') else {
            return header_end;
        };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return header_end;
        }
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if content_length.is_some() {
            return header_end;
        }
        let value = raw_value.trim_matches([' ', '\t']);
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return header_end;
        }
        let Ok(length) = value.parse::<usize>() else {
            return header_end;
        };
        content_length = Some(length);
    }
    header_end
        .checked_add(content_length.unwrap_or(0))
        .filter(|&required| required <= limit)
        .unwrap_or(header_end)
}

#[cfg(test)]
#[path = "../../tests/unit/api/admission.rs"]
mod tests;
