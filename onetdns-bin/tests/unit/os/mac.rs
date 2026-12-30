use super::*;
use onetdns_core::client::ClientSource;

impl MacCache {
    /// Names these neighbors and reads no table. Lookups answer once `follow` wants them.
    pub(crate) fn fixed(neighbors: HashMap<IpAddr, onetdns_core::mac::MacText>) -> Arc<Self> {
        let cache = Self::default();
        let neighbors = neighbors.into_iter().map(|(ip, mac)| (ip, Some(mac)));
        cache.map.store(Arc::new(neighbors.collect()));
        *cache.refresh.lock_recover() = Refresh::Fixed;
        Arc::new(cache)
    }
}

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
    let [relay, other]: [IpAddr; 2] = ["192.168.1.1", "192.168.1.5"].map(|ip| ip.parse().unwrap());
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
