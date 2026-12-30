//! How long a client has to send a message, or to take one.

use std::time::{Duration, Instant};

use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

/// For the largest DNS message, and what a client gets to begin any other with.
pub const MESSAGE_DEADLINE: Duration = Duration::from_secs(10);

/// When what a client has begun must be whole.
#[derive(Default)]
pub struct Pace(Option<Instant>);

impl Pace {
    pub fn begin(&mut self, now: Instant) {
        self.0 = Some(now + MESSAGE_DEADLINE);
    }

    /// `bytes` that moved earn the client the time the largest DNS message gives for as many.
    pub fn moved(&mut self, bytes: usize, now: Instant) {
        let earned = MESSAGE_DEADLINE * bytes as u32 / MAX_DNS_WIRE_LEN as u32;
        let latest = now + MESSAGE_DEADLINE;
        self.0 = Some(self.0.map_or(latest, |by| (by + earned).min(latest)));
    }

    pub fn rest(&mut self) {
        self.0 = None;
    }

    pub fn by(&self) -> Option<Instant> {
        self.0
    }
}

#[cfg(test)]
#[path = "../tests/unit/pace.rs"]
mod tests;
