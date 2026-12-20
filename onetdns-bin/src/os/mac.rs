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

use onetdns_config::Config;
use onetdns_core::client::ClientId;
use onetdns_core::mac::MacText;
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
    stop: Arc<AtomicBool>,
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

    /// Names these neighbors and reads no table. Lookups answer once `follow` wants them.
    #[cfg(test)]
    pub(crate) fn fixed(neighbors: HashMap<IpAddr, onetdns_core::mac::MacText>) -> Arc<Self> {
        let cache = Self::default();
        let neighbors = neighbors.into_iter().map(|(ip, mac)| (ip, Some(mac)));
        cache.map.store(Arc::new(neighbors.collect()));
        *cache.refresh.lock_recover() = Refresh::Fixed;
        Arc::new(cache)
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
fn refresh(map: &SnapshotCell<Neighbors>, stop: &AtomicBool) {
    // Subscribed before the first read, so no change falls between the two.
    let mut changes = neighbors::Changes::subscribe().inspect_err(unfollowed).ok();
    let mut healthy = true;
    loop {
        store(map, &mut healthy, neighbors::read());
        let waited = match &changes {
            Some(changes) if healthy => changes.wait(&map.load_full(), stop),
            _ => Ok(crate::threads::sleep_or_shutdown(REFRESH_SECS, stop)),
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
            crate::threads::raise(&self.stop);
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::client::ClientSource;

    /// Names a MAC address, so lookups answer, and trusts `relays`.
    fn naming_mac(relays: &[&str]) -> Config {
        let mut cfg = Config::default();
        cfg.acl_deny_ids.push("02:00:00:00:00:00".into());
        cfg.edns_mac_trusted = relays.iter().map(|net| net.parse().unwrap()).collect();
        cfg
    }

    #[test]
    /// A config that names a MAC address turns lookups on whenever it arrives, and off when it
    /// leaves.
    fn lookups_follow_the_config() {
        let c = MacCache::fixed(HashMap::from([(
            "192.168.1.5".parse().unwrap(),
            MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
        )]));
        let device = || {
            c.lookup("192.168.1.5".parse().unwrap(), None)
                .map(|id| (*id).to_owned())
        };
        assert_eq!(
            device(),
            None,
            "MAC 주소를 적지 않은 설정에서는 조회하지 않아야 합니다"
        );
        c.follow(&naming_mac(&[])).unwrap();
        assert_eq!(device().as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert!(c.lookup("10.0.0.1".parse().unwrap(), None).is_none());
        c.follow(&Config::default()).unwrap();
        assert_eq!(
            device(),
            None,
            "MAC 주소가 설정에서 빠지면 조회를 멈춰야 합니다"
        );
        c.follow(&naming_mac(&[])).unwrap();
        assert_eq!(device().as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    /// A relay the config trusts names the device it relays for whether or not the config names a
    /// MAC address; any other source is named by its own.
    fn only_a_trusted_relay_names_the_device_it_relays_for() {
        let [relay, other]: [IpAddr; 2] =
            ["192.168.1.1", "192.168.1.5"].map(|ip| ip.parse().unwrap());
        let own = MacText::new([0x02, 0, 0, 0, 0, 1]);
        let behind = MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]);
        let c = MacCache::fixed(HashMap::from([(relay, own), (other, own)]));
        let named = |ip, relayed| {
            c.lookup(ip, relayed)
                .map(|id| (id.source(), (*id).to_owned()))
        };
        let relaying = Config {
            edns_mac_trusted: vec!["192.168.1.1/32".parse().unwrap()],
            ..Config::default()
        };
        c.follow(&relaying).unwrap();
        assert_eq!(
            named(relay, Some(behind)),
            Some((ClientSource::Relay, behind.to_string())),
            "MAC 주소를 적지 않은 설정에서도 중계기가 알린 MAC 으로 기기를 찾아야 합니다"
        );
        assert_eq!(named(other, Some(behind)), None);

        c.follow(&naming_mac(&["192.168.1.1/32"])).unwrap();
        assert_eq!(
            named(other, Some(behind)),
            Some((ClientSource::Neighbor, own.to_string())),
            "믿지 않는 주소는 질의가 알린 MAC 대신 자기 MAC 으로 찾아야 합니다"
        );
        assert_eq!(
            named(relay, None),
            Some((ClientSource::Neighbor, own.to_string())),
            "MAC 을 알리지 않은 중계기의 질의는 중계기 자신의 것이어야 합니다"
        );
        c.follow(&naming_mac(&[])).unwrap();
        assert_eq!(
            named(relay, Some(behind)),
            Some((ClientSource::Neighbor, own.to_string())),
            "설정에서 빠진 중계기는 더 믿지 않아야 합니다"
        );
    }

    #[test]
    fn a_lease_names_only_an_address_the_neighbor_table_does_not_list() {
        use std::net::Ipv4Addr;

        let seen = MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        let [listed, disputed, quiet] = [5, 6, 7].map(|host| Ipv4Addr::new(192, 168, 1, host));
        let c = MacCache::fixed(HashMap::new());
        c.map.store(Arc::new(HashMap::from([
            (listed.into(), Some(seen)),
            (disputed.into(), None),
        ])));
        let holders: LeaseHolders = [listed, disputed, quiet]
            .map(|ip| (ip, [0x02, 0, 0, 0, 0, 1]))
            .into_iter()
            .collect();
        c.follow_leases(Some(Arc::new(SnapshotCell::from_pointee(holders))));
        c.follow(&naming_mac(&[])).unwrap();
        let named = |ip: Ipv4Addr| {
            c.lookup(ip.into(), None)
                .map(|id| (id.source(), (*id).to_owned()))
        };
        assert_eq!(
            named(listed),
            Some((ClientSource::Neighbor, seen.to_string())),
            "이웃 표에 있는 주소는 이웃 표를 따라야 합니다"
        );
        assert_eq!(
            named(disputed),
            None,
            "이웃 표가 기기를 정하지 못한 주소는 임대로도 정하지 않아야 합니다"
        );
        assert_eq!(
            named(quiet),
            Some((ClientSource::Lease, "02:00:00:00:00:01".to_owned()))
        );
        c.follow_leases(None);
        assert_eq!(
            named(quiet),
            None,
            "DHCP 를 끄면 임대로 기기를 정하지 않아야 합니다"
        );
    }

    #[test]
    /// The first config that names a MAC address starts the refresh thread, no later one starts a
    /// second, and dropping the cache ends it.
    fn the_refresh_thread_runs_once_until_the_cache_is_dropped() {
        let c = MacCache::default();
        let running = |c: &MacCache| match &*c.refresh.lock_recover() {
            Refresh::Running(thread) => Some(thread.thread().id()),
            _ => None,
        };
        c.follow(&Config::default()).unwrap();
        assert_eq!(
            running(&c),
            None,
            "MAC 주소를 적지 않은 설정은 갱신 스레드를 시작하지 않아야 합니다"
        );
        c.follow(&naming_mac(&[])).unwrap();
        let first = running(&c);
        assert!(
            first.is_some(),
            "처음 MAC 주소를 적은 설정이 갱신 스레드를 시작해야 합니다"
        );
        c.follow(&Config::default()).unwrap();
        c.follow(&naming_mac(&[])).unwrap();
        assert_eq!(running(&c), first, "갱신 스레드는 한 번만 시작해야 합니다");
        let map = Arc::clone(&c.map);
        drop(c);
        assert_eq!(
            Arc::strong_count(&map),
            1,
            "캐시를 버리면 갱신 스레드도 끝나야 합니다"
        );
    }

    #[test]
    fn a_failed_read_names_no_device_until_a_read_works() {
        let map = SnapshotCell::from_pointee(HashMap::new());
        let mut healthy = true;
        let device: IpAddr = "192.168.1.5".parse().unwrap();
        let mac = MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        store(&map, &mut healthy, Ok(HashMap::from([(device, Some(mac))])));
        assert_eq!(map.load().get(&device), Some(&Some(mac)));
        store(&map, &mut healthy, Err(std::io::Error::other("읽기 실패")));
        assert!(
            map.load().is_empty(),
            "읽기에 실패하면 지난 표로 기기를 식별하지 않아야 합니다"
        );
        store(&map, &mut healthy, Ok(HashMap::from([(device, Some(mac))])));
        assert_eq!(
            map.load().get(&device),
            Some(&Some(mac)),
            "다시 읽은 표를 써야 합니다"
        );
    }

    #[test]
    fn the_system_table_reads() {
        neighbors::read().expect("이 시스템의 이웃 표를 읽을 수 있어야 합니다");
    }
}
