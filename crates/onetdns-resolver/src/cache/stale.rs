//! RFC 8767.

use std::time::Duration;

use onetdns_proto::{ede_code, Edns, Message, Record, RecordType};

use super::entry::Entry;

#[derive(Clone, Copy)]
pub struct StaleRules {
    pub window_secs: u64,
    pub reply_ttl: u32,
    pub failures_restart_window: bool,
    /// None waits until the renewal fails.
    pub patience: Option<Duration>,
}

impl StaleRules {
    pub(super) fn keeps(&self, entry: &Entry, age: u32) -> bool {
        let lifetime = entry.lifetime_secs();
        let restarted = if self.failures_restart_window {
            entry.marks().due().saturating_sub(lifetime)
        } else {
            0
        };
        entry.marks().stale_ok()
            && u64::from(age - lifetime) < self.window_secs.saturating_add(restarted.into())
    }

    pub(super) fn mark(&self, answer: &mut Message) {
        answer.header.authentic_data = false;
        answer
            .additionals
            .retain(|record| record.rtype != RecordType::OPT);
        let ttl = self.reply_ttl.max(1);
        let rest = answer.authorities.iter_mut().chain(&mut answer.additionals);
        for record in answer.answers.iter_mut().chain(rest) {
            record.ttl = ttl;
        }
        answer.additionals.push(notice());
    }
}

fn notice() -> Record {
    let mut edns = Edns::default();
    edns.push_ede(ede_code::STALE_ANSWER, "stale answer");
    edns.try_to_record().expect("one short option always fits")
}

#[cfg(test)]
#[path = "../../tests/unit/cache/stale.rs"]
mod tests;
