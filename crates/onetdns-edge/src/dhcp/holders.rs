//! The device holding each leased address, so DNS can name a source by the lease it was given.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use onetdns_core::mac::{names_device, MacText};
use onetdns_core::memory::map_entry_bytes;

use super::Lease;

/// Built whole from the leases and replaced when an address changes hands.
#[derive(Default)]
pub struct LeaseHolders {
    /// None marks an address two leases give different devices, which names neither.
    by_ip: HashMap<u32, Option<MacText>>,
}

impl LeaseHolders {
    /// What one lease adds: the slots of the device on its address.
    pub(super) const LEASE_BYTES: usize = map_entry_bytes::<(u32, Option<MacText>)>();

    pub(super) fn of<'a>(leases: impl Iterator<Item = &'a Lease>) -> Self {
        leases
            .map(|lease| (Ipv4Addr::from(lease.ip), lease.mac))
            .collect()
    }

    pub fn holder(&self, ip: IpAddr) -> Option<MacText> {
        let IpAddr::V4(ip) = ip else {
            return None;
        };
        self.by_ip.get(&u32::from(ip)).copied().flatten()
    }
}

impl FromIterator<(Ipv4Addr, [u8; 6])> for LeaseHolders {
    fn from_iter<I: IntoIterator<Item = (Ipv4Addr, [u8; 6])>>(leases: I) -> Self {
        let mut by_ip = HashMap::new();
        for (ip, mac) in leases.into_iter().filter(|(_, mac)| names_device(*mac)) {
            let mac = MacText::new(mac);
            match by_ip.entry(u32::from(ip)) {
                Entry::Occupied(mut held) => {
                    if *held.get() != Some(mac) {
                        held.insert(None);
                    }
                }
                Entry::Vacant(slot) => {
                    slot.insert(Some(mac));
                }
            }
        }
        Self { by_ip }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/dhcp/holders.rs"]
mod tests;
