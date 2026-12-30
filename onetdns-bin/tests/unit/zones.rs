use super::*;
use crate::config::config_write_lock;
use crate::zones::testing::{serving, started, tiny_zone, tiny_zone_text};
use onetdns_core::test_scratch::ScratchDir;

#[test]
/// A config apply makes both restarts ready before the steps that may still fail.
fn a_restart_stops_the_running_jobs_only_when_it_starts() {
    use std::sync::atomic::Ordering;

    let zones = serving(Default::default(), CatalogSerials::beside(None));
    let reload: StoreReload = Arc::new(|_: &ConfigWriteGuard<'_>| Ok(()));
    let (transfers, rollover) = (Arc::<JobGroup>::default(), Arc::<JobGroup>::default());
    let restarts = [
        zones.transfer_restart(transfers.clone(), Arc::default()),
        signing::rollover_restart(rollover.clone(), zones.store.clone(), reload),
    ];
    for (jobs, restart) in [transfers, rollover].into_iter().zip(restarts) {
        let running = jobs.restart();
        let start = restart(&Config::default()).unwrap();
        assert!(
            !running.load(Ordering::SeqCst),
            "아직 실패할 수 있는 적용이 돌던 작업을 멈췄습니다"
        );
        start();
        assert!(running.load(Ordering::SeqCst));
        jobs.retire_all();
    }
}

#[test]
fn serial_gt_rfc1982() {
    assert!(serial_gt(2, 1));
    assert!(!serial_gt(1, 2));
    assert!(!serial_gt(5, 5));
    assert!(serial_gt(0, u32::MAX), "랩어라운드: 0 > MAX");
}

#[test]
/// A secondary behind the served serial asks for the journal, and must end at what is served: a
/// file edited without a serial change leaves a journal that ends at the old content.
fn replacing_the_store_keeps_journals_only_for_unchanged_zones() {
    let read = |origin: &str, text: &str| {
        onetdns_authority::parse_zone(text, origin)
            .unwrap()
            .with_source_digest(onetdns_authority::source::SourceDigest::of(text.as_bytes()))
    };
    let reread = tiny_zone_text("reread.test", 1);
    let edited = tiny_zone_text("edited.test", 1);
    let zones = ["same.test", "bumped.test", "gone.test"]
        .into_iter()
        .map(|origin| tiny_zone(origin, 1))
        .chain([read("reread.test", &reread), read("edited.test", &edited)])
        .collect();
    let store = onetdns_core::SnapshotCell::new(Arc::new(zones));
    let key = |origin: &str| {
        onetdns_proto::Name::from_str(origin)
            .unwrap()
            .canonical_key()
    };
    let origins = [
        "same.test",
        "reread.test",
        "edited.test",
        "bumped.test",
        "gone.test",
    ];
    let mut journals = ZoneJournalMap::new();
    for origin in origins {
        journals.insert(key(origin), native::ZoneJournal::default());
    }

    let next = onetdns_authority::ZoneStore::from_iter([
        tiny_zone("same.test", 1),
        read("reread.test", &reread),
        read("edited.test", &format!("{edited}www IN A 192.0.2.2\n")),
        tiny_zone("bumped.test", 2),
    ]);
    replace_zone_store(&store, &mut journals, Arc::new(next));

    let kept: Vec<&str> = origins
        .into_iter()
        .filter(|origin| journals.contains_key(&key(origin)))
        .collect();
    assert_eq!(
        kept,
        ["same.test", "reread.test"],
        "serial 과 읽은 내용이 그대로인 영역만 저널을 남겨야 합니다"
    );
    assert_eq!(store.load().len(), 4);
}

#[test]
/// Secondaries hear of a rebuilt zone only through NOTIFY or their refresh timer, and an
/// unchanged serial gives them nothing to transfer.
fn replacing_the_store_announces_new_zones_and_new_serials() {
    let zones = ["same.test", "bumped.test", "gone.test"]
        .into_iter()
        .map(|origin| tiny_zone(origin, 1))
        .collect();
    let store = onetdns_core::SnapshotCell::new(Arc::new(zones));
    let next = onetdns_authority::ZoneStore::from_iter([
        tiny_zone("same.test", 1),
        tiny_zone("bumped.test", 2),
        tiny_zone("new.test", 7),
    ]);
    let mut announced: Vec<(String, u32)> =
        replace_zone_store(&store, &mut ZoneJournalMap::new(), Arc::new(next))
            .into_iter()
            .map(|(origin, serial)| (origin.to_ascii_lower(), serial))
            .collect();
    announced.sort();
    assert_eq!(
        announced,
        [("bumped.test".to_string(), 2), ("new.test".to_string(), 7)],
        "새 영역과 serial 이 바뀐 영역만 알려야 합니다"
    );
}

#[test]
/// A zone file edit or a key roll rebuilds the whole store, and only the zones whose serial
/// changed are worth a transfer.
fn a_store_reload_notifies_the_zones_whose_serial_changed() {
    let dir = ScratchDir::new();
    let file = |origin: &str| dir.join(format!("{origin}.zone"));
    for origin in ["edited.test", "kept.test"] {
        std::fs::write(file(origin), tiny_zone_text(origin, 1)).unwrap();
    }
    let cfg = Config {
        zones: ["edited.test", "kept.test"]
            .map(|origin| onetdns_config::ZoneConfig {
                origin: origin.to_string(),
                file: Some(file(origin)),
                ..Default::default()
            })
            .into(),
        ..Config::default()
    };
    let zones = started(&cfg);
    assert_eq!(
        zones.notify.queued(),
        [("edited.test".to_string(), 1), ("kept.test".to_string(), 1)],
        "시작할 때는 멈춘 사이의 변경을 놓치지 않게 모든 영역을 알려야 합니다"
    );
    // What a catalog transfer gave: kept, and not announced again.
    let member = tiny_zone("member.test", 1).with_source_name(Arc::from("member of catalog.test"));
    assert!(secondary::is_transferred(&member));
    swap_zone(
        &zones.store,
        &mut zones.ledger.lock_recover().journals,
        member,
    );
    let zones = ZoneState {
        notify: NotifySender::queue_only(),
        ..zones
    };
    let reload = zones.reload_from_config(
        &Arc::new(onetdns_core::SnapshotCell::new(Arc::new(cfg))),
        &Arc::new(Mutex::new(None)),
    );

    std::fs::write(file("edited.test"), tiny_zone_text("edited.test", 2)).unwrap();
    reload(&config_write_lock().lock()).unwrap();
    assert_eq!(
        zones.notify.queued(),
        [("edited.test".to_string(), 2)],
        "serial 이 바뀐 영역만 알려야 합니다"
    );
    assert!(
        zones
            .store
            .load()
            .zone_exact(&onetdns_proto::Name::from_str("member.test").unwrap())
            .is_some(),
        "재적재가 전송받은 영역을 버렸습니다"
    );
}

#[test]
/// A ZSK rollover step reaches the zones through this reload, which must sign them under a new
/// serial that the file keeps; a reload with nothing changed leaves them alone.
fn a_store_reload_signs_a_zone_again_under_a_new_serial_only_when_its_keys_changed() {
    let dir = ScratchDir::new();
    let file = dir.join("signed.test.zone");
    std::fs::write(&file, tiny_zone_text("signed.test", 1)).unwrap();
    let cfg = Config {
        zones: vec![onetdns_config::ZoneConfig {
            origin: "signed.test".to_string(),
            file: Some(file.clone()),
            dnssec_sign: true,
            ..Default::default()
        }],
        ..Config::default()
    };
    let zones = serving(
        onetdns_authority::ZoneStore::default(),
        CatalogSerials::beside(None),
    );
    let reload = zones.reload_from_config(
        &Arc::new(onetdns_core::SnapshotCell::new(Arc::new(cfg))),
        &Arc::new(Mutex::new(None)),
    );
    let origin = onetdns_proto::Name::from_str("signed.test").unwrap();
    let served = || {
        zones
            .store
            .load()
            .zone_exact(&origin)
            .map(|zone| zone.soa().serial)
    };
    let saved = || {
        let text = std::fs::read_to_string(&file).unwrap();
        onetdns_authority::parse_zone(&text, "signed.test")
            .unwrap()
            .soa()
            .serial
    };

    reload(&config_write_lock().lock()).unwrap();
    assert_eq!(
        (served(), saved()),
        (Some(2), 2),
        "이 서버가 저장한 적 없는 파일의 serial 을 넘어 저장하지 않았습니다"
    );
    reload(&config_write_lock().lock()).unwrap();
    assert_eq!(served(), Some(2), "키가 그대로인데 serial 을 올렸습니다");

    // What a rollover step does to the key file.
    let key = onetdns_dnssec::sign::ZoneSigner::generate(origin.clone(), [7; 32])
        .to_pkcs8_pem()
        .unwrap();
    std::fs::write(dir.join("signed.test.zone.key"), key.as_bytes()).unwrap();
    reload(&config_write_lock().lock()).unwrap();
    assert_eq!(
        served(),
        Some(3),
        "키를 바꾸고도 serial 을 올리지 않았습니다"
    );
    assert_eq!(saved(), 3, "올린 serial 을 파일에 적지 않았습니다");
    assert_eq!(zones.notify.queued(), [("signed.test".to_string(), 3)]);
    reload(&config_write_lock().lock()).unwrap();
    assert_eq!(served(), Some(3), "저장한 영역을 다시 서명했습니다");
}

#[test]
/// The refresh restarts even on a config that transfers nothing, so what an old one transferred
/// is not served on.
fn a_transfer_restart_drops_what_the_new_config_does_not_transfer() {
    let member = tiny_zone("member.test", 1).with_source_name(Arc::from("member of catalog.test"));
    assert!(secondary::is_transferred(&member));
    let zones = serving(
        onetdns_authority::ZoneStore::from_iter([tiny_zone("configured.test", 1), member]),
        CatalogSerials::beside(None),
    );
    let jobs = Arc::new(JobGroup::default());
    let restart = zones.transfer_restart(jobs.clone(), Arc::new(native::NotifyKick::default()));
    let name = |origin: &str| onetdns_proto::Name::from_str(origin).unwrap();
    let start = restart(&Config::default()).unwrap();
    assert!(
        zones
            .store
            .load()
            .zone_exact(&name("member.test"))
            .is_some(),
        "아직 실패할 수 있는 적용이 전송받은 영역을 버렸습니다"
    );
    start();
    jobs.retire_all();
    let store = zones.store.load();
    assert!(
        store.zone_exact(&name("member.test")).is_none(),
        "설정에 없는 카탈로그의 구성원을 계속 내놓았습니다"
    );
    assert!(store.zone_exact(&name("configured.test")).is_some());
}

#[test]
/// The restart hook is what starts catalog upkeep; without it a zone that arrives while serving
/// stays out of the catalog until the next config change.
fn the_transfer_restart_keeps_the_published_catalog_current() {
    let origin = onetdns_proto::Name::from_str("catalog.test").unwrap();
    let serials = CatalogSerials::beside(None);
    let only_a = onetdns_authority::ZoneStore::from_iter([tiny_zone("a.test", 1)]);
    let stale = testing::catalog_zone(&only_a, &origin, &serials, 1_700_000_000).unwrap();
    let stale_serial = stale.soa().serial;
    let zones = serving(
        only_a.with_changes(&[], vec![tiny_zone("b.test", 1), stale]),
        serials,
    );
    let jobs = Arc::new(JobGroup::default());
    let restart = zones.transfer_restart(jobs.clone(), Arc::new(native::NotifyKick::default()));
    restart(&Config {
        catalog_serve: Some("catalog.test".to_string()),
        ..Config::default()
    })
    .unwrap()();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while zones.store.load().zone_exact(&origin).unwrap().soa().serial == stale_serial {
        assert!(
            std::time::Instant::now() < deadline,
            "재시작 훅이 카탈로그 게시 작업을 띄우지 않았습니다"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    jobs.retire_all();
}
