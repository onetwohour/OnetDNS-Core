use std::time::{Duration, Instant};

use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

use crate::tcp::SUSPECT_AFTER;

pub const MESSAGE_DEADLINE: Duration = SUSPECT_AFTER;

#[derive(Default)]
pub struct Pace(Option<Instant>);

impl Pace {
    pub fn begin(&mut self, now: Instant) {
        self.0 = Some(now + MESSAGE_DEADLINE);
    }

    /// At the rate the largest DNS message gets.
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
