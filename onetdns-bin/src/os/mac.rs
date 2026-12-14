//! Client hardware addresses and vendors. The system neighbor table, read periodically, gives the
//! MAC address of a source on the server's own network, which client profiles, views and
//! `acl_deny_ids` can name.
//!
//! A failed read leaves devices unnamed, so rules that name them match nothing until a read works.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use onetdns_core::fs::read_text_limited;
use onetdns_core::mac::{parse_mac, MacText};
use onetdns_core::{MutexExt, SnapshotCell};

const MAX_VENDOR_DB_FILE: u64 = 16 * 1024 * 1024;
const MAX_VENDOR_ENTRIES: usize = 200_000;
/// Bounds memory on large networks.
const MAX_NEIGHBORS: usize = 65_536;

/// The process keeps one (`ServeShared`), so a generation that restarts keeps the table and its
/// thread.
pub struct NeighborCache {
    /// Swapped as a whole on refresh.
    map: Arc<SnapshotCell<HashMap<IpAddr, MacText>>>,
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
        self.map.load().get(&ip).copied()
    }

    /// Names these neighbors and reads no table. Lookups answer once `follow` wants them.
    #[cfg(test)]
    pub(crate) fn fixed(neighbors: HashMap<IpAddr, MacText>) -> Arc<Self> {
        let cache = Self::default();
        cache.map.store(Arc::new(neighbors));
        *cache.refresh.lock_recover() = Refresh::Fixed;
        Arc::new(cache)
    }

    /// Looks clients up while `wanted`, which is whether the config names a MAC address
    /// (`Config::matches_by_mac`). The first time, starts the refresh thread.
    pub(crate) fn follow(&self, wanted: bool) -> std::io::Result<()> {
        if wanted {
            let mut refresh = self.refresh.lock_recover();
            if matches!(*refresh, Refresh::Idle) {
                *refresh = Refresh::Running(self.spawn_refresh(30)?);
                onetdns_core::info!(
                    event = "mac.neighbor_scan_started",
                    "Started identifying devices by MAC address from the neighbor table (every 30 seconds)"
                );
            }
        }
        self.wanted.store(wanted, Ordering::Relaxed);
        Ok(())
    }

    /// The thread does not hold the cache, so dropping the cache can stop and join it.
    fn spawn_refresh(&self, interval_secs: u64) -> std::io::Result<JoinHandle<()>> {
        let (map, stop) = (Arc::clone(&self.map), Arc::clone(&self.stop));
        let mut healthy = true;
        std::thread::Builder::new()
            .name("neighbor-cache-refresh".into())
            .spawn(move || loop {
                match read_neighbors() {
                    Ok(m) => {
                        if !healthy {
                            healthy = true;
                            onetdns_core::info!(event = "mac.neighbors_recovered", entries = m.len(), "Reading the neighbor table again; devices are named by MAC address again");
                        }
                        map.store(Arc::new(m));
                    }
                    Err(e) => {
                        if healthy {
                            healthy = false;
                            onetdns_core::warn!(event = "mac.neighbors_read_failed", error = %e, "Could not read the neighbor table; rules that name devices by MAC address match nothing until it can be read");
                        }
                    }
                }
                if crate::threads::sleep_or_shutdown(interval_secs, &stop) {
                    break;
                }
            })
    }
}

impl Drop for NeighborCache {
    fn drop(&mut self) {
        let refresh = self
            .refresh
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Refresh::Running(thread) = std::mem::take(refresh) {
            self.stop.store(true, Ordering::Release);
            crate::threads::wake(&self.stop);
            let _ = thread.join();
        }
    }
}

pub struct VendorDb {
    /// Keyed by OUI.
    map: HashMap<u32, String>,
}

/// Common vendors are known without a file.
const BUILTIN_OUI: &[(u32, &str)] = &[
    (0x00_0C_29, "VMware"),
    (0x00_50_56, "VMware"),
    (0x00_1C_14, "VMware"),
    (0x08_00_27, "VirtualBox"),
    (0x52_54_00, "QEMU/KVM"),
    (0x00_15_5D, "Microsoft (Hyper-V)"),
    (0x00_50_F2, "Microsoft"),
    (0xB8_27_EB, "Raspberry Pi"),
    (0xDC_A632, "Raspberry Pi"),
    (0xE4_5F_01, "Raspberry Pi"),
    (0x00_00_0C, "Cisco"),
    (0x00_14_51, "Apple"),
    (0x00_17_F2, "Apple"),
    (0x3C_07_54, "Apple"),
    (0x00_A0_C9, "Intel"),
    (0x00_1B_21, "Intel"),
    (0x00_23_D7, "Samsung"),
    (0x24_0A_C4, "Espressif"),
    (0xA4_CF_12, "Espressif"),
    (0xFC_A1_83, "Amazon"),
    (0x00_E0_FC, "Huawei"),
    (0x28_6C_07, "Xiaomi"),
    (0x00_18_8B, "Dell"),
    (0x00_30_6E, "HP"),
    (0x04_18_D6, "Ubiquiti"),
    (0x2C_30_33, "Netgear"),
    (0x00_E0_4C, "Realtek"),
    (0x3C_5A_B4, "Google"),
    (0x50_C7_BF, "TP-Link"),
];

impl VendorDb {
    pub fn builtin() -> Self {
        let map = BUILTIN_OUI
            .iter()
            .map(|(o, n)| (*o, (*n).to_string()))
            .collect();
        VendorDb { map }
    }

    /// Built-in entries plus the file's; built-in only when the file cannot be read.
    pub fn load(path: Option<&str>) -> Self {
        let mut db = Self::builtin();
        let Some(p) = path else { return db };
        match read_text_limited(Path::new(p), MAX_VENDOR_DB_FILE) {
            Ok(text) => {
                let mut n = 0usize;
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Some((oui, name)) = parse_oui_line(line) {
                        db.map.insert(oui, name);
                        n += 1;
                        if n >= MAX_VENDOR_ENTRIES {
                            break;
                        }
                    }
                }
                onetdns_core::info!(event = "mac.vendor_db_loaded", path = %p, entries = n, "Loaded the MAC vendor database");
            }
            Err(e) => {
                onetdns_core::warn!(event = "mac.vendor_db_fallback", path = %p, error = %e, "Could not read the MAC vendor database; using the built-in list")
            }
        }
        db
    }

    pub fn lookup(&self, mac: [u8; 6]) -> Option<&str> {
        let oui = ((mac[0] as u32) << 16) | ((mac[1] as u32) << 8) | mac[2] as u32;
        self.map.get(&oui).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}

/// Six hex digits with any separators, then the vendor name; with tabs, the last field.
fn parse_oui_line(line: &str) -> Option<(u32, String)> {
    let (prefix, rest) = match line.find('\t') {
        Some(i) => (&line[..i], line[i + 1..].trim()),
        None => {
            let i = line.find(char::is_whitespace)?;
            (&line[..i], line[i..].trim())
        }
    };

    let name = rest.rsplit('\t').next().unwrap_or(rest).trim();
    if name.is_empty() {
        return None;
    }
    let hex: String = prefix
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(6)
        .collect();
    if hex.len() != 6 {
        return None;
    }
    let oui = u32::from_str_radix(&hex, 16).ok()?;
    Some((oui, name.to_string()))
}

fn read_neighbors() -> std::io::Result<HashMap<IpAddr, MacText>> {
    #[cfg(windows)]
    {
        read_arp_a()
    }
    #[cfg(not(windows))]
    {
        read_proc_arp()
    }
}

#[cfg(windows)]
fn read_arp_a() -> std::io::Result<HashMap<IpAddr, MacText>> {
    use std::os::windows::process::CommandExt;

    /// No console window when running as a service.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Some(exe) = super::net::resolve_tool("arp") else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Could not find the arp command",
        ));
    };
    let mut command = std::process::Command::new(exe);
    command.arg("-a").creation_flags(CREATE_NO_WINDOW);
    super::net::harden_child_env(&mut command);
    let output = command.output()?;
    Ok(arp_a_neighbors(&String::from_utf8_lossy(&output.stdout)))
}

/// Interface headers and column titles do not parse as an address pair and are skipped.
#[cfg(any(windows, test))]
fn arp_a_neighbors(text: &str) -> HashMap<IpAddr, MacText> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut toks = line.split_whitespace();
        let (Some(ip), Some(mac)) = (toks.next(), toks.next()) else {
            continue;
        };
        if let (Ok(ip), Some(mac)) = (ip.parse::<IpAddr>(), parse_mac(mac)) {
            out.insert(ip, MacText::new(mac));
            if out.len() >= MAX_NEIGHBORS {
                break;
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn read_proc_arp() -> std::io::Result<HashMap<IpAddr, MacText>> {
    let text = read_text_limited(Path::new("/proc/net/arp"), 8 * 1024 * 1024)?;
    Ok(proc_arp_neighbors(&text))
}

/// An incomplete entry shows an all-zero address.
#[cfg(any(not(windows), test))]
fn proc_arp_neighbors(text: &str) -> HashMap<IpAddr, MacText> {
    let mut out = HashMap::new();
    for line in text.lines().skip(1) {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 4 {
            continue;
        }
        if let (Ok(ip), Some(mac)) = (toks[0].parse::<IpAddr>(), parse_mac(toks[3])) {
            if mac != [0; 6] {
                out.insert(ip, MacText::new(mac));
                if out.len() >= MAX_NEIGHBORS {
                    break;
                }
            }
        }
    }
    out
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

    fn texts(neighbors: HashMap<IpAddr, MacText>) -> Vec<String> {
        let mut texts: Vec<_> = neighbors
            .into_iter()
            .map(|(ip, mac)| format!("{ip} {mac}"))
            .collect();
        texts.sort();
        texts
    }

    #[test]
    fn neighbor_tables_give_six_byte_addresses_in_one_spelling() {
        let windows = "\r\n\
                       Interface: 192.168.1.10 --- 0x5\r\n\
                       Internet Address      Physical Address      Type\r\n\
                       192.168.1.1           AA-BB-CC-DD-EE-0F     dynamic\r\n\
                       192.168.1.255         ff-ff-ff-ff-ff-ff     static\r\n";
        assert_eq!(
            texts(arp_a_neighbors(windows)),
            [
                "192.168.1.1 aa:bb:cc:dd:ee:0f",
                "192.168.1.255 ff:ff:ff:ff:ff:ff"
            ],
            "arp -a 의 주소는 소문자와 콜론으로 읽고, 헤더 줄은 건너뛰어야 합니다"
        );

        let linux = "IP address   HW type   Flags   HW address          Mask   Device\n\
                     192.168.1.1  0x1       0x2     aa:bb:cc:dd:ee:0f   *      eth0\n\
                     192.168.1.2  0x1       0x0     00:00:00:00:00:00   *      eth0\n\
                     10.0.0.3     0x20      0x2     80:00:02:08:fe:80:00:00:00:00:00:00:00:02:c9:03:00:0e:7a:41   *   ib0\n";
        assert_eq!(
            texts(proc_arp_neighbors(linux)),
            ["192.168.1.1 aa:bb:cc:dd:ee:0f"],
            "불완전한 항목과 6바이트가 아닌 하드웨어 주소는 건너뛰어야 합니다"
        );
    }

    #[test]
    fn vendor_builtin_lookup() {
        let db = VendorDb::builtin();

        assert_eq!(
            db.lookup([0xb8, 0x27, 0xeb, 0x12, 0x34, 0x56]),
            Some("Raspberry Pi")
        );
        assert_eq!(db.lookup([0x00, 0x0c, 0x29, 0, 0, 1]), Some("VMware"));
        assert!(db.lookup([0xde, 0xad, 0xbe, 0xef, 0, 0]).is_none());
    }

    #[test]
    fn vendor_parse_line_formats() {
        assert_eq!(
            parse_oui_line("00:11:22  Acme Corp"),
            Some((0x001122, "Acme Corp".to_string()))
        );

        assert_eq!(
            parse_oui_line("AA-BB-CC\tFoo Inc"),
            Some((0xaabbcc, "Foo Inc".to_string()))
        );

        assert_eq!(
            parse_oui_line("00:00:0c\tCisco\tCisco Systems, Inc"),
            Some((0x00000c, "Cisco Systems, Inc".to_string()))
        );

        assert_eq!(
            parse_oui_line("b827eb RaspberryPi"),
            Some((0xb827eb, "RaspberryPi".to_string()))
        );

        assert!(parse_oui_line("0011 Short").is_none());
        assert!(parse_oui_line("001122").is_none());
    }
}
