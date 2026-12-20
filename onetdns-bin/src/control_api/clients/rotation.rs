//! Client entries whose device seems to have come back under a new random hardware address.

use std::collections::{HashMap, HashSet};

use onetdns_config::ClientConfig;
use onetdns_core::json::escape;
use onetdns_core::mac::{parse_mac, MacText};
use onetdns_edge::dhcp::{hostname_key, LeasePool, MAX_HOSTNAME};

use crate::os::mac::VendorDb;

/// A random hardware address a client entry lists that holds no lease, and the random address no
/// client entry lists that holds the name its last lease had.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Rotation {
    pub(super) from: [u8; 6],
    pub(super) to: [u8; 6],
    pub(super) hostname: String,
    /// The Unix second the lease of `from` ended.
    pub(super) left_at: u64,
}

impl Rotation {
    pub(super) fn json(&self) -> String {
        format!(
            "{{\"mac\":\"{}\",\"new_mac\":\"{}\",\"hostname\":{},\"left_at\":{}}}",
            MacText::new(self.from),
            MacText::new(self.to),
            escape(&self.hostname),
            self.left_at
        )
    }
}

/// For each client entry, in order. A device that makes up a new address asks for its name again,
/// but any device can ask for that name, so an operator confirms each before a policy follows it.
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
    // Live leases hold distinct names, so a name leads to one address at most.
    let mut holders: HashMap<Box<[u8]>, Option<([u8; 6], String)>> = HashMap::new();
    for (mac, name, _) in departed.iter().flatten() {
        away.insert(*mac);
        if let Some(key) = hostname_key(name.as_bytes(), &mut buf) {
            holders.insert(key.into(), None);
        }
    }
    if !away.is_empty() {
        let listed: HashSet<[u8; 6]> = listed_by.iter().flatten().copied().collect();
        for lease in pool.snapshot() {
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
            if vendors.is_random(lease.mac) && !listed.contains(&lease.mac) {
                *holder = Some((lease.mac, name));
            }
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
                    let (to, hostname) = holders.get(key)?.clone()?;
                    Some(Rotation {
                        from,
                        to,
                        hostname,
                        left_at,
                    })
                })
                .collect()
        })
        .collect()
}

/// The hardware addresses `client` lists, each once.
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
mod tests;
