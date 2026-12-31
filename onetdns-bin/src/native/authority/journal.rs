use std::collections::VecDeque;
use std::sync::Arc;

use onetdns_authority::{budget, Zone};
use onetdns_core::memory::{queue_entry_bytes, queue_room, Share};

use crate::zones::serial_gt;

struct ZoneDelta {
    from: u32,
    to: u32,
    records: Arc<[u8]>,
}

impl ZoneDelta {
    fn held(&self) -> usize {
        queue_entry_bytes::<Self>() + 2 * size_of::<usize>() + self.records.len()
    }
}

pub struct ZoneJournal {
    deltas: VecDeque<ZoneDelta>,
    wire_bytes: usize,
    share: Share,
}

impl Default for ZoneJournal {
    fn default() -> Self {
        Self {
            deltas: VecDeque::new(),
            wire_bytes: 0,
            share: budget::share(),
        }
    }
}

impl ZoneJournal {
    pub fn record(&mut self, old: &Zone, new: &Zone) {
        let (from, to) = (old.soa().serial, new.soa().serial);
        if !serial_gt(to, from) {
            // A secondary at this serial may hold either version, so no change leads on from it.
            if !old.same_records(new, |_| true) {
                self.clear();
            }
            return;
        }
        let [deleted, added] = old.changes(new);
        if self.deltas.back().is_some_and(|last| last.to != from) {
            self.clear();
        }
        let mut records = Vec::new();
        for (soa, changed) in [(old.wire_soa(), deleted), (new.wire_soa(), added)] {
            for record in soa.into_iter().chain(changed) {
                record.append_to(&mut records);
            }
        }
        let delta = ZoneDelta {
            from,
            to,
            records: records.into(),
        };
        // IXFR sends the SOA twice around the changes, AXFR once more than the zone has it.
        let limit = new.wire_bytes() - new.wire_soa().map_or(0, |soa| soa.wire_bytes());
        let bytes = delta.records.len();
        while self.wire_bytes + bytes >= limit || !self.share.resize(0, delta.held()) {
            if !self.drop_oldest() {
                return;
            }
        }
        self.wire_bytes += bytes;
        self.deltas.push_back(delta);
    }

    fn drop_oldest(&mut self) -> bool {
        let Some(delta) = self.deltas.pop_front() else {
            return false;
        };
        self.wire_bytes -= delta.records.len();
        self.share.resize(delta.held(), 0);
        if let Some(room) = queue_room(self.deltas.len(), self.deltas.capacity()) {
            self.deltas.shrink_to(room);
        }
        true
    }

    fn clear(&mut self) {
        while self.drop_oldest() {}
    }

    pub fn changes_since(&self, from: u32, zone: &Zone) -> Option<Vec<Arc<[u8]>>> {
        self.deltas
            .back()
            .filter(|last| last.to == zone.soa().serial)?;
        let first = self.deltas.iter().rposition(|delta| delta.from == from)?;
        let changes = self.deltas.range(first..);
        Some(changes.map(|delta| delta.records.clone()).collect())
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/native/authority/journal.rs"]
mod tests;
