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
mod tests {
    use super::*;

    #[test]
    fn an_address_names_the_device_of_its_lease_only_when_one_device_holds_it() {
        let tv = [0x02, 0, 0, 0, 0, 1];
        let phone = [0x02, 0, 0, 0, 0, 2];
        let holders: LeaseHolders = [
            ([10, 0, 0, 5], tv),
            ([10, 0, 0, 6], phone),
            ([10, 0, 0, 6], tv),
            ([10, 0, 0, 7], [0xff; 6]),
        ]
        .into_iter()
        .map(|(ip, mac)| (Ipv4Addr::from(ip), mac))
        .collect();
        let at = |ip: &str| holders.holder(ip.parse().unwrap());
        assert_eq!(at("10.0.0.5"), Some(MacText::new(tv)));
        assert_eq!(
            at("10.0.0.6"),
            None,
            "두 기기가 임대한 주소는 어느 쪽으로도 보지 않아야 합니다"
        );
        assert_eq!(
            at("10.0.0.7"),
            None,
            "브로드캐스트 주소는 기기를 가리키지 않습니다"
        );
        assert_eq!(at("10.0.0.8"), None);
    }
}
