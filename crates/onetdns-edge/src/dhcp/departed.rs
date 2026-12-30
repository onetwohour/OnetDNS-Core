//! Made-up hardware addresses whose leases ended, with the name the lease had. A device that makes
//! up a new address comes back as a new client, and only the name it asks for again hints that it
//! is the same device; anyone can ask for that name, so it stays a hint an operator confirms.

use std::collections::{BTreeSet, HashMap};

use onetdns_core::mac::locally_administered;
use onetdns_core::shrink_if_sparse;

use super::Lease;

/// In memory only, and no more records than the range holds leases at once: the oldest goes first.
/// They share the budget of remote input with live state, which takes their room first.
pub(super) struct Departed {
    /// The name and the uptime second the lease ended.
    by_mac: HashMap<[u8; 6], (Box<str>, u64)>,
    /// (uptime second the lease ended, address), oldest first.
    order: BTreeSet<(u64, [u8; 6])>,
    limit: usize,
}

impl Departed {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            by_mac: HashMap::new(),
            order: BTreeSet::new(),
            limit,
        }
    }

    pub(super) fn set_limit(&mut self, limit: usize) {
        self.limit = limit;
        self.fit(limit);
    }

    /// Gives up the oldest records until at most `room` are left.
    pub(super) fn fit(&mut self, room: usize) {
        while self.by_mac.len() > room {
            let Some((_, oldest)) = self.order.pop_first() else {
                return;
            };
            self.by_mac.remove(&oldest);
        }
    }

    /// Notes that `lease` ended by `now`, when its address is made up and it had a name.
    pub(super) fn note(&mut self, lease: &Lease, now: u64) {
        let Some(name) = lease.hostname.as_deref() else {
            return;
        };
        if !locally_administered(lease.mac) {
            return;
        }
        let at = lease.expiry.min(now);
        if let Some((_, was)) = self.by_mac.insert(lease.mac, (name.into(), at)) {
            self.order.remove(&(was, lease.mac));
        }
        self.order.insert((at, lease.mac));
        self.fit(self.limit);
    }

    /// Forgets `mac`, which holds a lease again.
    pub(super) fn returned(&mut self, mac: [u8; 6]) {
        if let Some((_, at)) = self.by_mac.remove(&mac) {
            self.order.remove(&(at, mac));
        }
    }

    /// The name the last lease of `mac` had and the uptime second it ended.
    pub(super) fn get(&self, mac: [u8; 6]) -> Option<(&str, u64)> {
        self.by_mac.get(&mac).map(|(name, at)| (&**name, *at))
    }

    pub(super) fn shrink_if_sparse(&mut self) {
        shrink_if_sparse(&mut self.by_mac);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/dhcp/departed.rs"]
mod tests;
