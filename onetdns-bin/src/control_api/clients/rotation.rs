use std::collections::{HashMap, HashSet};
use std::fmt;

use onetdns_config::ClientConfig;
use onetdns_core::json::escape;
use onetdns_core::mac::{parse_mac, MacText};
use onetdns_edge::dhcp::{hostname_key, LeasePool, MAX_HOSTNAME};
use onetdns_edge::mac::VendorDb;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Rotation {
    pub(super) from: [u8; 6],
    pub(super) to: [u8; 6],
    pub(super) hostname: String,
    /// Unix seconds.
    pub(super) left_at: u64,
}

impl fmt::Display for Rotation {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "{{\"mac\":\"{}\",\"new_mac\":\"{}\",\"hostname\":{},\"left_at\":{}}}",
            MacText::new(self.from),
            MacText::new(self.to),
            escape(&self.hostname),
            self.left_at
        )
    }
}

enum NameHolder {
    Nobody,
    Stranger([u8; 6], String),
    /// A name on two leases points at no one device.
    Taken,
}

/// Any device can ask for the name, so an operator confirms each.
pub(super) fn rotations(
    clients: &[ClientConfig],
    pool: &LeasePool,
    vendors: &VendorDb,
) -> Vec<Vec<Rotation>> {
    let listed_by: Vec<Vec<[u8; 6]>> = clients.iter().map(listed_macs).collect();
    let departed: Vec<Vec<([u8; 6], String, u64)>> = listed_by
        .iter()
        .map(|macs| {
            macs.iter()
                .filter(|&&mac| vendors.is_random(mac))
                .filter_map(|&mac| pool.departed(mac).map(|(name, left)| (mac, name, left)))
                .collect()
        })
        .collect();
    let mut buf = [0u8; MAX_HOSTNAME];
    let mut away: HashSet<[u8; 6]> = HashSet::new();
    let mut holders: HashMap<Box<[u8]>, NameHolder> = HashMap::new();
    for (mac, name, _) in departed.iter().flatten() {
        away.insert(*mac);
        if let Some(key) = hostname_key(name.as_bytes(), &mut buf) {
            holders.insert(key.into(), NameHolder::Nobody);
        }
    }
    if !away.is_empty() {
        let listed: HashSet<[u8; 6]> = listed_by.iter().flatten().copied().collect();
        for lease in pool.leased() {
            // Another client identity may still lease the address one of them gave up.
            away.remove(&lease.mac);
            let Some(name) = lease.hostname else {
                continue;
            };
            let Some(holder) =
                hostname_key(name.as_bytes(), &mut buf).and_then(|key| holders.get_mut(key))
            else {
                continue;
            };
            let stranger = vendors.is_random(lease.mac) && !listed.contains(&lease.mac);
            *holder = match holder {
                NameHolder::Nobody if stranger => NameHolder::Stranger(lease.mac, name.into()),
                _ => NameHolder::Taken,
            };
        }
    }
    departed
        .into_iter()
        .map(|entry| {
            entry
                .into_iter()
                .filter(|(from, ..)| away.contains(from))
                .filter_map(|(from, name, left_at)| {
                    let key = hostname_key(name.as_bytes(), &mut buf)?;
                    let NameHolder::Stranger(to, hostname) = holders.get(key)? else {
                        return None;
                    };
                    Some(Rotation {
                        from,
                        to: *to,
                        hostname: hostname.clone(),
                        left_at,
                    })
                })
                .collect()
        })
        .collect()
}

fn listed_macs(client: &ClientConfig) -> Vec<[u8; 6]> {
    let mut macs: Vec<[u8; 6]> = Vec::new();
    for mac in client.matched_ids().filter_map(parse_mac) {
        if !macs.contains(&mac) {
            macs.push(mac);
        }
    }
    macs
}

#[cfg(test)]
#[path = "../../../tests/unit/control_api/clients/rotation.rs"]
mod tests;
