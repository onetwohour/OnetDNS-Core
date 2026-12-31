//! RFC 8767.

use std::time::Duration;

use onetdns_core::Uptime;
use onetdns_proto::{ede_code, Edns, Message, Record, RecordType};

use super::entry::Entry;
use super::key::KeyRef;
use super::store::{parse, NativeCache};

#[derive(Clone, Copy)]
pub(crate) struct StaleRules {
    pub(crate) window_secs: u64,
    pub(crate) reply_ttl: u32,
    pub(crate) failures_restart_window: bool,
    /// None waits until the renewal fails.
    pub(crate) patience: Option<Duration>,
}

impl NativeCache {
    fn overtime(&self, entry: &Entry) -> Option<u64> {
        let rules = self.stale.filter(|_| entry.marks().stale_ok())?;
        if !rules.failures_restart_window {
            return Some(rules.window_secs);
        }
        let restarted = entry.marks().due().saturating_sub(entry.lifetime_secs());
        Some(rules.window_secs.saturating_add(restarted.into()))
    }

    pub(super) fn lasts(&self, entry: &Entry, age: u32) -> bool {
        if !entry.is_expired_at(age) {
            return true;
        }
        let over = u64::from(age - entry.lifetime_secs());
        self.overtime(entry).is_some_and(|overtime| over < overtime)
    }

    pub(super) fn stale(&self, key: KeyRef<'_>, request: &Message) -> Option<Message> {
        let entry = self.find(key)?;
        let age = entry.age(Uptime::now());
        if !entry.is_expired_at(age) || !self.lasts(&entry, age) {
            return None;
        }
        let mut stale = parse(&entry, request, 0)?;
        drop(entry);
        stale.header.authentic_data = false;
        stale
            .additionals
            .retain(|record| record.rtype != RecordType::OPT);
        let ttl = self.stale?.reply_ttl.max(1);
        let rest = stale.authorities.iter_mut().chain(&mut stale.additionals);
        for record in stale.answers.iter_mut().chain(rest) {
            record.ttl = ttl;
        }
        stale.additionals.push(notice());
        Some(stale)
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
