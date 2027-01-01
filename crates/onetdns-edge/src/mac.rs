use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use onetdns_core::client::ClientId;
use onetdns_core::mac::MacText;
use onetdns_core::signal::Signal;
use onetdns_core::{IpNet, MutexExt, NetIndex, SnapshotCell};

use crate::dhcp::LeaseHolders;

mod neighbors;
mod vendors;

use neighbors::Neighbors;
pub use vendors::VendorDb;

const REFRESH_SECS: u64 = 30;

/// One a process (`ServeShared`), so a restarted generation keeps the table.
pub struct MacCache {
    map: Arc<SnapshotCell<Neighbors>>,
    leases: SnapshotCell<Option<Arc<SnapshotCell<LeaseHolders>>>>,
    relays: SnapshotCell<NetIndex>,
    wanted: AtomicBool,
    refresh: Mutex<Refresh>,
    stop: Arc<Signal>,
}

impl Default for MacCache {
    fn default() -> Self {
        Self {
            map: Arc::new(SnapshotCell::from_pointee(HashMap::new())),
            leases: SnapshotCell::from_pointee(None),
            relays: SnapshotCell::from_pointee(NetIndex::default()),
            wanted: AtomicBool::new(false),
            refresh: Mutex::default(),
            stop: Arc::default(),
        }
    }
}

#[derive(Default)]
enum Refresh {
    #[default]
    Idle,
    /// Until the cache is dropped, as a later config may name a MAC address again.
    Running(JoinHandle<()>),
    #[cfg(any(test, feature = "test-neighbors"))]
    Fixed,
}

impl MacCache {
    /// The neighbor table wins over a lease: it saw the device that sent.
    pub fn lookup(&self, ip: IpAddr, relayed: Option<MacText>) -> Option<ClientId<'static>> {
        if let Some(mac) = relayed.filter(|_| self.relays.load().contains(&ip)) {
            return Some(ClientId::Relay(mac));
        }
        if !self.wanted.load(Ordering::Relaxed) {
            return None;
        }
        if let Some(neighbor) = self.map.load().get(&ip) {
            return neighbor.map(ClientId::Neighbor);
        }
        let leases = self.leases.load();
        let mac = leases.as_ref()?.load().holder(ip)?;
        Some(ClientId::Lease(mac))
    }

    #[cfg(any(test, feature = "test-neighbors"))]
    pub fn fixed(neighbors: HashMap<IpAddr, MacText>) -> Arc<Self> {
        let cache = Self::default();
        let neighbors = neighbors.into_iter().map(|(ip, mac)| (ip, Some(mac)));
        cache.map.store(Arc::new(neighbors.collect()));
        *cache.refresh.lock_recover() = Refresh::Fixed;
        Arc::new(cache)
    }

    pub fn follow_leases(&self, holders: Option<Arc<SnapshotCell<LeaseHolders>>>) {
        self.leases.store(Arc::new(holders));
    }

    pub fn follow(&self, wanted: bool, trusted_relays: &[IpNet]) -> std::io::Result<()> {
        if wanted {
            let mut refresh = self.refresh.lock_recover();
            if matches!(*refresh, Refresh::Idle) {
                *refresh = Refresh::Running(self.spawn_refresh()?);
                onetdns_core::info!(
                    event = "mac.neighbor_scan_started",
                    "Started identifying devices by MAC address from the neighbor table"
                );
            }
        }
        self.relays.store(Arc::new(NetIndex::new(trusted_relays)));
        self.wanted.store(wanted, Ordering::Relaxed);
        Ok(())
    }

    /// The thread does not hold the cache, so dropping the cache can stop and join it.
    fn spawn_refresh(&self) -> std::io::Result<JoinHandle<()>> {
        let (map, stop) = (Arc::clone(&self.map), Arc::clone(&self.stop));
        std::thread::Builder::new()
            .name("neighbor-cache-refresh".into())
            .spawn(move || refresh(&map, &stop))
    }
}

fn refresh(map: &SnapshotCell<Neighbors>, stop: &Signal) {
    // Subscribed before the first read, so no change falls between the two.
    let mut changes = neighbors::Changes::subscribe().inspect_err(unfollowed).ok();
    let mut healthy = true;
    loop {
        store(map, &mut healthy, neighbors::read());
        let waited = match &changes {
            Some(changes) if healthy => changes.wait(&map.load_full(), stop),
            _ => Ok(stop.sleep(Duration::from_secs(REFRESH_SECS))),
        };
        match waited {
            Ok(true) => break,
            Ok(false) => {}
            Err(error) => {
                unfollowed(&error);
                changes = None;
            }
        }
    }
}

fn unfollowed(error: &std::io::Error) {
    if error.kind() != std::io::ErrorKind::Unsupported {
        onetdns_core::warn!(event = "mac.neighbor_changes_unfollowed", %error, interval_secs = REFRESH_SECS, "Could not follow changes to the neighbor table; reading it on a timer instead");
    }
}

/// Emptied on failure, as an address may have passed to another device.
fn store(map: &SnapshotCell<Neighbors>, healthy: &mut bool, read: std::io::Result<Neighbors>) {
    match read {
        Ok(neighbors) => {
            if !*healthy {
                *healthy = true;
                onetdns_core::info!(
                    event = "mac.neighbors_recovered",
                    entries = neighbors.len(),
                    "Reading the neighbor table again; devices are named by MAC address again"
                );
            }
            map.store(Arc::new(neighbors));
        }
        Err(error) => {
            if *healthy {
                *healthy = false;
                map.store(Arc::new(HashMap::new()));
                onetdns_core::warn!(event = "mac.neighbors_read_failed", %error, "Could not read the neighbor table; until it can be read, only devices with a DHCP lease from this server are named by MAC address");
            }
        }
    }
}

impl Drop for MacCache {
    fn drop(&mut self) {
        let refresh = self
            .refresh
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Refresh::Running(thread) = std::mem::take(refresh) {
            self.stop.raise();
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/mac.rs"]
mod tests;
