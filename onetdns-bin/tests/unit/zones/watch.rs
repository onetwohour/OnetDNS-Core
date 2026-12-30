use super::*;
use crate::zones::testing::{started, tiny_zone_text};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_proto::Name;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Serves `origins` from one file each in a directory of their own.
fn served_files(origins: &[&str]) -> (ScratchDir, Config, ZoneState) {
    let dir = ScratchDir::new();
    let zones = origins
        .iter()
        .map(|origin| {
            let file = dir.join(format!("{origin}.zone"));
            std::fs::write(&file, tiny_zone_text(origin, 1)).unwrap();
            onetdns_config::ZoneConfig {
                origin: (*origin).into(),
                file: Some(file),
                ..Default::default()
            }
        })
        .collect();
    let cfg = Config {
        zones,
        ..Config::default()
    };
    let zones = started(&cfg);
    (dir, cfg, zones)
}

fn serial(zones: &ZoneState, origin: &str) -> u32 {
    let store = zones.store.load();
    let zone = store.zone_exact(&Name::from_str(origin).unwrap()).unwrap();
    zone.soa().serial
}

/// The next look of the watch, which calls the reload only for an edited file.
fn look_again(files: &mut FileWatch, zones: &ZoneState, cfg: &Config) -> bool {
    let reload = {
        let running = Arc::new(SnapshotCell::from_pointee(cfg.clone()));
        zones.reload_from_config(&running, &Arc::new(Mutex::new(None)))
    };
    let called = Arc::new(AtomicBool::new(false));
    let reload: StoreReload = {
        let called = called.clone();
        Arc::new(move |held| {
            called.store(true, Ordering::SeqCst);
            reload(held)
        })
    };
    files.refresh(zones, cfg, &reload, &Signal::default());
    called.load(Ordering::SeqCst)
}

#[test]
/// The store was built before the watch first looks, so it starts from the zones served and not
/// from the files it finds.
fn only_the_edited_zone_file_is_reloaded() {
    let (dir, cfg, zones) = served_files(&["one.test", "two.test"]);
    let two = dir.join("two.test.zone");
    std::fs::write(&two, tiny_zone_text("two.test", 2)).unwrap();
    let mut files = FileWatch::default();
    assert_eq!(
        files.edited(&cfg, &zones.store.load()),
        1,
        "구성한 뒤 감시를 시작하기 전에 편집한 영역 하나만 세야 합니다"
    );
    assert!(look_again(&mut files, &zones, &cfg));
    assert_eq!(
        (serial(&zones, "one.test"), serial(&zones, "two.test")),
        (1, 2)
    );
    assert!(
        !look_again(&mut files, &zones, &cfg),
        "손대지 않은 파일을 다시 적재했습니다"
    );

    // A restore or a copy can put the modification time back.
    let modified = std::fs::metadata(&two).unwrap().modified().unwrap();
    std::fs::write(&two, tiny_zone_text("two.test", 3)).unwrap();
    let handle = std::fs::OpenOptions::new().write(true).open(&two).unwrap();
    handle
        .set_times(std::fs::FileTimes::new().set_modified(modified))
        .unwrap();
    drop(handle);
    assert!(
        look_again(&mut files, &zones, &cfg),
        "수정 시각이 그대로인 편집을 놓쳤습니다"
    );
    assert_eq!(serial(&zones, "two.test"), 3);
}

#[test]
fn a_half_written_zone_file_is_read_again_until_it_loads() {
    let (dir, cfg, zones) = served_files(&["torn.test"]);
    let file = dir.join("torn.test.zone");
    let edited = tiny_zone_text("torn.test", 2);
    let mut files = FileWatch::default();

    std::fs::write(&file, &edited[..edited.len() / 2]).unwrap();
    for tries in 1..=2 {
        assert!(look_again(&mut files, &zones, &cfg));
        assert_eq!(files.failures, tries);
    }
    assert_eq!(serial(&zones, "torn.test"), 1);
    std::fs::remove_file(&file).unwrap();
    assert!(
        !look_again(&mut files, &zones, &cfg),
        "편집기가 바꿔 끼우는 중이라 없는 파일로 영역을 다시 구성했습니다"
    );
    std::fs::write(&file, &edited).unwrap();
    assert!(look_again(&mut files, &zones, &cfg));
    assert_eq!((serial(&zones, "torn.test"), files.failures), (2, 0));
}

#[test]
fn repeated_failures_are_logged_now_and_then() {
    let logged: Vec<u64> = (1..=130)
        .filter(|&failures| worth_logging(failures))
        .collect();
    assert_eq!(logged, [1, 61, 121]);
}
