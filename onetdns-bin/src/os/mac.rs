//! Client hardware addresses and vendors. The system neighbor table gives the MAC address of a
//! source on the server's own network, which client profiles, views and `acl_deny_ids` can name.
//!
//! A failed read leaves devices unnamed, so rules that name them match nothing until a read works.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use onetdns_core::mac::MacText;
use onetdns_core::{MutexExt, SnapshotCell};

mod neighbors;
mod vendors;

use neighbors::Neighbors;
pub use vendors::VendorDb;

/// Between reads where the system does not report changes to the table.
const REFRESH_SECS: u64 = 30;

/// The process keeps one (`ServeShared`), so a generation that restarts keeps the table and its
/// thread.
pub struct NeighborCache {
    /// Swapped as a whole on refresh.
    map: Arc<SnapshotCell<Neighbors>>,
    /// Lookups answer only while the config names a MAC address.
    wanted: AtomicBool,
    refresh: Mutex<Refresh>,
    /// Ends the refresh thread when the cache is dropped.
    stop: Arc<AtomicBool>,
}

impl Default for NeighborCache {
    fn default() -> Self {
        Self {
            map: Arc::new(SnapshotCell::from_pointee(HashMap::new())),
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

impl NeighborCache {
    pub fn lookup(&self, ip: IpAddr) -> Option<MacText> {
        if !self.wanted.load(Ordering::Relaxed) {
            return None;
        }
        self.map.load().get(&ip).copied().flatten()
    }

    /// Names these neighbors and reads no table. Lookups answer once `follow` wants them.
    #[cfg(test)]
    pub(crate) fn fixed(neighbors: HashMap<IpAddr, MacText>) -> Arc<Self> {
        let cache = Self::default();
        let neighbors = neighbors.into_iter().map(|(ip, mac)| (ip, Some(mac)));
        cache.map.store(Arc::new(neighbors.collect()));
        *cache.refresh.lock_recover() = Refresh::Fixed;
        Arc::new(cache)
    }

    /// Looks clients up while `wanted`, which is whether the config names a MAC address
    /// (`Config::matches_by_mac`). The first time, starts the refresh thread.
    pub(crate) fn follow(&self, wanted: bool) -> std::io::Result<()> {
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
                onetdns_core::warn!(event = "mac.neighbors_read_failed", %error, "Could not read the neighbor table; rules that name devices by MAC address match nothing until it can be read");
            }
        }
    }
}

impl Drop for NeighborCache {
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

    #[test]
    /// A config that names a MAC address turns lookups on whenever it arrives, and off when it
    /// leaves.
    fn lookups_follow_the_config() {
        let c = NeighborCache::fixed(HashMap::from([(
            "192.168.1.5".parse().unwrap(),
            MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
        )]));
        let device = || {
            c.lookup("192.168.1.5".parse().unwrap())
                .map(|mac| mac.as_str().to_owned())
        };
        assert_eq!(
            device(),
            None,
            "MAC 주소를 적지 않은 설정에서는 조회하지 않아야 합니다"
        );
        c.follow(true).unwrap();
        assert_eq!(device().as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert!(c.lookup("10.0.0.1".parse().unwrap()).is_none());
        c.follow(false).unwrap();
        assert_eq!(
            device(),
            None,
            "MAC 주소가 설정에서 빠지면 조회를 멈춰야 합니다"
        );
        c.follow(true).unwrap();
        assert_eq!(device().as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    /// The first config that names a MAC address starts the refresh thread, no later one starts a
    /// second, and dropping the cache ends it.
    fn the_refresh_thread_runs_once_until_the_cache_is_dropped() {
        let c = NeighborCache::default();
        let running = |c: &NeighborCache| match &*c.refresh.lock_recover() {
            Refresh::Running(thread) => Some(thread.thread().id()),
            _ => None,
        };
        c.follow(false).unwrap();
        assert_eq!(
            running(&c),
            None,
            "MAC 주소를 적지 않은 설정은 갱신 스레드를 시작하지 않아야 합니다"
        );
        c.follow(true).unwrap();
        let first = running(&c);
        assert!(
            first.is_some(),
            "처음 MAC 주소를 적은 설정이 갱신 스레드를 시작해야 합니다"
        );
        c.follow(false).unwrap();
        c.follow(true).unwrap();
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
