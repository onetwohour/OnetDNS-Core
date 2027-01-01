use std::sync::Arc;

use onetdns_core::memory::{caches, unsized_caches, Holder, Leftover};

/// The largest answer one datagram brings, so most caches still count answers.
pub(crate) const ENTRY_ALLOWANCE: usize = onetdns_forward::UPSTREAM_UDP_PAYLOAD as usize;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Capacity {
    ByMemory,
    Entries(usize),
}

impl From<usize> for Capacity {
    fn from(entries: usize) -> Self {
        match entries {
            0 => Capacity::ByMemory,
            entries => Capacity::Entries(entries),
        }
    }
}

impl Capacity {
    pub(crate) fn bytes(self) -> usize {
        match self {
            Capacity::ByMemory => Holder::ResponseCaches.bytes(),
            Capacity::Entries(entries) => entries.saturating_mul(ENTRY_ALLOWANCE),
        }
    }

    pub(crate) fn entries(self) -> usize {
        match self {
            Capacity::ByMemory => self.bytes() / ENTRY_ALLOWANCE,
            Capacity::Entries(entries) => entries,
        }
    }

    pub(crate) fn leftover(self) -> &'static Arc<Leftover> {
        match self {
            Capacity::ByMemory => unsized_caches(),
            Capacity::Entries(_) => caches(),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/capacity.rs"]
mod tests;
