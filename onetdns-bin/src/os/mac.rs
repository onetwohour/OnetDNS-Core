//! Client hardware addresses and vendors. A source on the server's own network is named by the MAC
//! address the system neighbor table gives, else by the DHCPv4 lease the server gave it, and a
//! relay in `edns_mac_trusted` names the device it relays for by the MAC address it puts in the
//! query; client profiles, views and `acl_deny_ids` can name it.
//!
//! A failed read of the table leaves devices without a lease unnamed, so rules that name them match
//! nothing until a read works.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::client::ClientId;
use onetdns_core::mac::MacText;
use onetdns_core::signal::Signal;
use onetdns_core::{MutexExt, NetIndex, SnapshotCell};
use onetdns_edge::dhcp::LeaseHolders;

mod neighbors;
mod vendors;

use neighbors::Neighbors;
pub use vendors::VendorDb;

/// Between reads where the system does not report changes to the table.
const REFRESH_SECS: u64 = 30;

/// The process keeps one (`ServeShared`), so a generation that restarts keeps the table and its
/// thread.
pub struct MacCache {
    /// Swapped as a whole on refresh.
    map: Arc<SnapshotCell<Neighbors>>,
    /// The DHCPv4 pool's, while the server runs one.
    leases: SnapshotCell<Option<Arc<SnapshotCell<LeaseHolders>>>>,
    /// Sources trusted to name the device they relay for (`edns_mac_trusted`).
    relays: SnapshotCell<NetIndex>,
    /// Lookups answer only while the config names a MAC address.
    wanted: AtomicBool,
    refresh: Mutex<Refresh>,
    /// Ends the refresh thread when the cache is dropped.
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
    /// The first config that names a MAC address starts the thread.
    #[default]
    Idle,
    /// Reads until the cache is dropped, since a later config may name a MAC address again.
    Running(JoinHandle<()>),
    /// The table was given and nothing reads the system's.
    #[cfg(test)]
    Fixed,
}

impl MacCache {
    /// `relayed`, the MAC address in the query, if `ip` is a trusted relay; else the device the
    /// neighbor table or a lease names for `ip`. The neighbor table decides an address it lists,
    /// even one it names no device for: the device that sent is the one it saw.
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

    /// Names devices by the leases these holders track, or by none once DHCPv4 stops.
    pub(crate) fn follow_leases(&self, holders: Option<Arc<SnapshotCell<LeaseHolders>>>) {
        self.leases.store(Arc::new(holders));
    }

    /// Looks clients up while `cfg` names a MAC address (`Config::matches_by_mac`), the first time
    /// starting the refresh thread, and trusts the relays it lists in `edns_mac_trusted`.
    pub(crate) fn follow(&self, cfg: &Config) -> std::io::Result<()> {
        let wanted = cfg.matches_by_mac();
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
        self.relays
            .store(Arc::new(NetIndex::new(&cfg.edns_mac_trusted)));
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

/// Reads the table again on each reported change that may matter, or every `REFRESH_SECS` where
/// the system reports none and after a read that failed.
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

/// A failed read empties the table: an address may have passed to another device since the last
/// read that worked.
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
#[path = "../../tests/unit/os/mac.rs"]
mod tests;
