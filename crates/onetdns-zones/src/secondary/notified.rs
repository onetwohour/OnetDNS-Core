use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use onetdns_core::poll::Waker;
use onetdns_core::MutexExt;
use onetdns_proto::Name;

#[derive(Default)]
pub struct NotifyKick(Mutex<Kicks>);

#[derive(Default)]
struct Kicks {
    /// Lowercase, as the refresh schedule keys zones.
    pending: HashSet<Name>,
    waker: Option<Arc<Waker>>,
}

impl NotifyKick {
    pub fn push(&self, origin: &Name) {
        let waker = {
            let mut kicks = self.0.lock_recover();
            if !kicks
                .pending
                .insert(origin.to_ascii_lower_name().into_owned())
            {
                return;
            }
            kicks.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub fn take(&self, waker: &Arc<Waker>) -> HashSet<Name> {
        let mut kicks = self.0.lock_recover();
        kicks.waker = Some(waker.clone());
        std::mem::take(&mut kicks.pending)
    }
}

/// Anyone can forge the source, so a check must not walk the configured zones.
#[derive(Clone, Default)]
pub struct NotifySources {
    zones: HashMap<Vec<u8>, (IpAddr, Option<Name>)>,
    /// Any zone, as only the refresh task knows a catalog's members.
    catalog_primaries: HashMap<IpAddr, Box<[Name]>>,
}

impl NotifySources {
    pub fn new(
        zones: impl IntoIterator<Item = (Name, IpAddr, Option<Name>)>,
        catalog_primaries: impl IntoIterator<Item = (IpAddr, Option<Name>)>,
    ) -> Self {
        // None once a catalog of that primary takes NOTIFY unsigned.
        let mut primaries: HashMap<IpAddr, Option<Vec<Name>>> = HashMap::new();
        for (primary, key) in catalog_primaries {
            let keys = primaries.entry(primary).or_insert_with(|| Some(Vec::new()));
            match key {
                Some(key) => {
                    if let Some(keys) = keys {
                        keys.push(key);
                    }
                }
                None => *keys = None,
            }
        }
        Self {
            zones: zones
                .into_iter()
                .map(|(zone, primary, key)| (zone.canonical_key(), (primary, key)))
                .collect(),
            catalog_primaries: primaries
                .into_iter()
                .map(|(primary, keys)| (primary, keys.unwrap_or_default().into()))
                .collect(),
        }
    }

    /// Empty when it needs no key; None when `source` may not send it.
    pub fn keys(&self, zone: &Name, source: IpAddr) -> Option<&[Name]> {
        let mut key = [0u8; 255];
        zone.canonical_key_into(&mut key)
            .and_then(|key| self.zones.get(key))
            .filter(|(primary, _)| *primary == source)
            .map(|(_, key)| key.as_slice())
            .or_else(|| self.catalog_primaries.get(&source).map(|keys| &keys[..]))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/secondary/notified.rs"]
mod tests;
