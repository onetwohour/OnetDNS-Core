//! What a cache slot holds: a parsed answer, or the answer already encoded.

use std::sync::Arc;

use onetdns_core::{FilterVerdict, Uptime};
use onetdns_proto::Record;

/// Sections are sized exactly; spare capacity would cost memory in every entry.
pub(super) struct StructuredEntry {
    pub(super) answers: Box<[Record]>,
    pub(super) authorities: Box<[Record]>,
    pub(super) additionals: Box<[Record]>,
    pub(super) inserted: Uptime,

    pub(super) lifetime_secs: u32,
    pub(super) rcode: u16,
    pub(super) authentic: bool,
}

/// An answer whose resolution met a name server an RPZ rule names, kept with the rule so the
/// response policy applies it to each client it applies to. The fast paths skip the response
/// policy, so they never take it.
pub(super) struct NsRuleEntry {
    pub(super) answer: StructuredEntry,
    pub(super) rule: FilterVerdict,
}

/// Marks a slot answered by a configured fixed address. Without it, promotion could not tell
/// another layer's answer apart and would turn it into a fixed-TTL entry.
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

    /// Bytes whose TTLs never age.
    LocalWire(super::wire::WireEntry),

    /// A fixed address answered; not promoted yet.
    LocalWireMarker(Arc<LocalWireMarker>),
}

impl Entry {
    pub(super) fn elapsed_secs(&self, now: Uptime) -> u32 {
        match self {
            Self::Structured(entry) => entry.elapsed_secs(now),
            Self::NsRule(entry) => entry.answer.elapsed_secs(now),
            Self::Wire(entry) => entry.elapsed_secs(now),
            Self::LocalWire(_) => 0,
            Self::LocalWireMarker(_) => 0,
        }
    }

    pub(super) fn is_expired_at(&self, elapsed_secs: u32) -> bool {
        match self {
            Self::Structured(entry) => entry.is_expired_at(elapsed_secs),
            Self::NsRule(entry) => entry.answer.is_expired_at(elapsed_secs),
            Self::Wire(entry) => entry.is_expired_at(elapsed_secs),
            Self::LocalWire(_) => false,
            Self::LocalWireMarker(_) => false,
        }
    }

    pub(super) fn remaining_lifetime(&self, now: Uptime) -> Option<u32> {
        match self {
            Self::Structured(entry) => entry.remaining_lifetime(now),
            Self::NsRule(entry) => entry.answer.remaining_lifetime(now),
            Self::Wire(entry) => entry.remaining_lifetime(now),
            Self::LocalWire(_) => Some(u32::MAX),
            Self::LocalWireMarker(_) => Some(u32::MAX),
        }
    }

    /// Bytes the slot holds besides its key.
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
        }
    }

    /// Checked right before promotion, so an entry replaced meanwhile is not overwritten.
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
