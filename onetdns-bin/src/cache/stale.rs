//! RFC 8767.

use std::time::Duration;

use onetdns_core::Uptime;
use onetdns_proto::{ede_code, Edns, Message, Record, RecordType, ResponseCode};

use super::answer::reply;
use super::key::KeyRef;
use super::store::NativeCache;
use super::table::Slot;

#[derive(Clone, Copy)]
pub(crate) struct StaleRules {
    pub(crate) window_secs: u64,
    pub(crate) reply_ttl: u32,
    pub(crate) failures_restart_window: bool,
    /// None waits until the renewal fails.
    pub(crate) patience: Option<Duration>,
}

impl NativeCache {
    fn overtime(&self, slot: &Slot) -> Option<u64> {
        let rules = self.stale.filter(|_| slot.marks.stale_ok())?;
        if !rules.failures_restart_window {
            return Some(rules.window_secs);
        }
        let restarted = slot.marks.due().saturating_sub(slot.entry.lifetime_secs());
        Some(rules.window_secs.saturating_add(restarted.into()))
    }

    pub(super) fn lasts(&self, slot: &Slot, age: u32) -> bool {
        if !slot.entry.is_expired_at(age) {
            return true;
        }
        let over = u64::from(age - slot.entry.lifetime_secs());
        self.overtime(slot).is_some_and(|overtime| over < overtime)
    }

    pub(super) fn stale(&self, key: KeyRef<'_>, request: &Message) -> Option<Message> {
        let slot = self.find(key)?;
        let age = slot.entry.elapsed_secs(Uptime::now());
        if !slot.entry.is_expired_at(age) || !self.lasts(&slot, age) {
            return None;
        }
        let overtime = self.overtime(&slot)?;
        let reply_ttl = self.stale?.reply_ttl.max(1);
        let sections = slot.entry.stored_sections()?;
        drop(slot);
        let [answers, authorities, mut additionals] = sections.map(|mut records| {
            records.retain_mut(|record| {
                let until = u64::from(record.ttl).saturating_add(overtime);
                record.ttl = reply_ttl;
                record.rtype != RecordType::OPT && u64::from(age) < until
            });
            records
        });
        additionals.push(notice());
        let sections = [answers, authorities, additionals];
        Some(reply(request, ResponseCode::NoError.0, false, sections))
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
