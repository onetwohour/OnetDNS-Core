use std::sync::Arc;

use onetdns_core::{FilterVerdict, Uptime};
use onetdns_proto::Record;

pub(super) struct StructuredEntry {
    pub(super) answers: Box<[Record]>,
    pub(super) authorities: Box<[Record]>,
    pub(super) additionals: Box<[Record]>,
    pub(super) inserted: Uptime,

    pub(super) lifetime_secs: u32,
    pub(super) rcode: u16,
    pub(super) authentic: bool,
}

/// The fast paths skip the response policy, so they never take one of these.
pub(super) struct NsRuleEntry {
    pub(super) answer: StructuredEntry,
    pub(super) rule: FilterVerdict,
}

/// Without it promotion would take another layer's answer for a fixed one.
pub(super) struct LocalWireMarker;

impl StructuredEntry {
    fn elapsed_secs(&self, now: Uptime) -> u32 {
        u32::try_from(now.saturating_duration_since(self.inserted).as_secs()).unwrap_or(u32::MAX)
    }

    fn is_expired_at(&self, elapsed_secs: u32) -> bool {
        elapsed_secs >= self.lifetime_secs
    }

    fn remaining_lifetime(&self, now: Uptime) -> Option<u32> {
        let elapsed = self.elapsed_secs(now);
        let remaining = self.lifetime_secs.saturating_sub(elapsed);
        (remaining > 0).then_some(remaining)
    }

    fn footprint(&self) -> usize {
        let records = [&self.answers, &self.authorities, &self.additionals]
            .into_iter()
            .flat_map(|section| section.iter());
        std::mem::size_of::<Self>() + records.map(Record::footprint).sum::<usize>()
    }
}

#[derive(Clone)]
pub(super) enum Entry {
    Structured(Arc<StructuredEntry>),

    NsRule(Arc<NsRuleEntry>),

    Wire(super::wire::WireEntry),

    LocalWire(super::wire::WireEntry),

    LocalWireMarker(Arc<LocalWireMarker>),

    Failure { until: Uptime, secs: u16 },
}

impl Entry {
    pub(super) fn elapsed_secs(&self, now: Uptime) -> u32 {
        match self {
            Self::Structured(entry) => entry.elapsed_secs(now),
            Self::NsRule(entry) => entry.answer.elapsed_secs(now),
            Self::Wire(entry) => entry.elapsed_secs(now),
            Self::LocalWire(_) | Self::LocalWireMarker(_) | Self::Failure { .. } => 0,
        }
    }

    pub(super) fn is_expired_at(&self, elapsed_secs: u32) -> bool {
        match self {
            Self::Structured(entry) => entry.is_expired_at(elapsed_secs),
            Self::NsRule(entry) => entry.answer.is_expired_at(elapsed_secs),
            Self::Wire(entry) => entry.is_expired_at(elapsed_secs),
            Self::LocalWire(_) | Self::LocalWireMarker(_) | Self::Failure { .. } => false,
        }
    }

    pub(super) fn remaining_lifetime(&self, now: Uptime) -> Option<u32> {
        match self {
            Self::Structured(entry) => entry.remaining_lifetime(now),
            Self::NsRule(entry) => entry.answer.remaining_lifetime(now),
            Self::Wire(entry) => entry.remaining_lifetime(now),
            Self::LocalWire(_) | Self::LocalWireMarker(_) => Some(u32::MAX),
            Self::Failure { .. } => None,
        }
    }

    pub(super) fn footprint(&self) -> usize {
        match self {
            Self::Structured(entry) => entry.footprint(),
            Self::NsRule(entry) => {
                std::mem::size_of::<FilterVerdict>()
                    + entry.rule.heap_bytes()
                    + entry.answer.footprint()
            }
            Self::Wire(wire) | Self::LocalWire(wire) => wire.footprint(),
            Self::LocalWireMarker(_) => std::mem::size_of::<LocalWireMarker>(),
            Self::Failure { .. } => 0,
        }
    }

    /// Checked right before promotion, so a newer entry is not overwritten.
    pub(super) fn same_allocation(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Structured(left), Self::Structured(right)) => Arc::ptr_eq(left, right),
            (Self::NsRule(left), Self::NsRule(right)) => Arc::ptr_eq(left, right),
            (Self::Wire(left), Self::Wire(right)) => super::wire::WireEntry::ptr_eq(left, right),
            (Self::LocalWire(left), Self::LocalWire(right)) => {
                super::wire::WireEntry::ptr_eq(left, right)
            }
            (Self::LocalWireMarker(left), Self::LocalWireMarker(right)) => Arc::ptr_eq(left, right),
            _ => false,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/entry.rs"]
mod tests;
