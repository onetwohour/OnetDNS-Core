use super::*;

use std::sync::atomic::{AtomicBool, Ordering};

use onetdns_authority::{DirZoneSource, ZoneSource};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_proto::Name;

use crate::sources::testing::{
    directory, quiet, read_before, refresh, served, spec, started_with, zone_name, Script,
};
use crate::sources::{dir_source_name, read_specs};
use crate::swap_zone;
use crate::testing::{applied, built_from, started, tiny_zone, tiny_zone_text, unresolved};
use crate::zonemd::ZonemdPolicy;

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

fn look_again(files: &mut FileWatch, zones: &ZoneState, cfg: &Config) -> bool {
    let reload = {
        let running = Arc::new(SnapshotCell::from_pointee(cfg.clone()));
        zones.reload_from_config(&running)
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

#[test]
fn a_read_the_stop_ended_is_no_failure_of_the_source() {
    let script = Script::giving([tiny_zone("kept.test", 1)]);
    let zones = started_with(&Config::default(), [("script", &script)]);
    *script.given.lock_recover() = Err("gone".into());
    let failures = || {
        refresh(&zones, "script");
        let running = zones.ledger.lock_recover().running();
        let watch = running[0].watch.lock_recover();
        watch.failures
    };
    assert_eq!(failures(), 1);
    zones.shutdown.raise();
    assert_eq!(failures(), 1);
}

#[test]
fn source_reload_waits_for_an_in_flight_zone_mutation() {
    let script = Script::giving([tiny_zone("race.test", 1)]);
    let zones = started_with(&Config::default(), [("script", &script)]);
    script.now_gives([tiny_zone("race.test", 20)]);
    let serial = || served(&zones, "race.test").map(|(serial, _)| serial);

    let mut held = zones.ledger.lock_recover();
    let source = held.running().remove(0);
    let reloader = {
        let zones = zones.clone();
        std::thread::spawn(move || source.refresh(&zones))
    };
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(
        serial(),
        Some(1),
        "감시가 진행 중인 변경 사이에 영역을 바꿨다"
    );
    let updated = tiny_zone("race.test", 2).with_source_name(Arc::from("script"));
    swap_zone(&zones.store, &mut held.journals, updated);
    drop(held);
    reloader.join().unwrap();
    assert_eq!(serial(), Some(20));
}

#[test]
fn a_source_reload_replaces_only_what_the_source_changed() {
    let unchanged = tiny_zone("kept.test", 1);
    let other = Script::giving([tiny_zone("other.test", 1)]);
    let ours = Script::giving([
        unchanged.clone(),
        tiny_zone("bumped.test", 1),
        tiny_zone("edited.test", 1),
        tiny_zone("gone.test", 1),
    ]);
    let sources = [("other", &other), ("ours", &ours)];
    let zones = quiet(started_with(&Config::default(), sources));
    let journaled = ["kept.test", "bumped.test", "edited.test", "gone.test"];
    for origin in journaled {
        let key = zone_name(origin).canonical_key();
        let mut ledger = zones.ledger.lock_recover();
        ledger.journals.insert(key, Default::default());
    }
    let edited = format!("{}www IN A 192.0.2.2\n", tiny_zone_text("edited.test", 1));
    let read = ZoneStore::from_iter([
        unchanged.clone(),
        tiny_zone("bumped.test", 2),
        onetdns_authority::parse_zone(&edited, "edited.test").unwrap(),
    ]);
    let source = zones.ledger.lock_recover().running().remove(1);

    let (removed, changed) = zones.take_read(&source, &read);
    assert_eq!(removed, [zone_name("gone.test")]);
    assert_eq!(changed, 3);
    let kept: Vec<&str> = journaled
        .into_iter()
        .filter(|origin| {
            let key = zone_name(origin).canonical_key();
            zones.ledger.lock_recover().journals.contains_key(&key)
        })
        .collect();
    assert_eq!(kept, ["kept.test"], "원본이 바꾼 영역의 저널을 남겼습니다");
    assert_eq!(
        zones.notify.queued(),
        [("bumped.test".to_string(), 2)],
        "serial 이 그대로인 영역은 세컨더리가 받아 갈 것이 없습니다"
    );
    let now = zones.store.load_full();
    assert!(
        now.zone_exact(&zone_name("kept.test"))
            .unwrap()
            .same_content(&unchanged),
        "원본이 그대로 준 영역을 갈아 끼웠다"
    );
    assert_eq!(
        served(&zones, "bumped.test"),
        Some((2, Some("ours".to_string())))
    );
    assert!(
        served(&zones, "other.test").is_some(),
        "다른 원본의 영역을 지웠다"
    );

    assert_eq!(zones.take_read(&source, &read), (Vec::new(), 0));
    assert!(
        Arc::ptr_eq(&zones.store.load_full(), &now),
        "같은 원본을 다시 읽었는데 저장소를 바꿨다"
    );
}

#[test]
fn a_zone_dir_watcher_continues_from_the_store_build() {
    let (dir, _, zones) = directory(&["kept.test", "gone.test"]);
    let name = dir_source_name(&dir);

    let built = zones.store.load_full();
    refresh(&zones, &name);
    assert!(
        Arc::ptr_eq(&zones.store.load_full(), &built),
        "바뀌지 않은 파일의 영역을 바꿨다"
    );

    std::fs::remove_file(dir.join("gone.test.zone")).unwrap();
    refresh(&zones, &name);
    assert_eq!(
        served(&zones, "gone.test"),
        None,
        "지운 영역 파일의 영역이 남았다"
    );
    assert!(served(&zones, "kept.test").is_some());
}

#[test]
fn a_source_the_config_dropped_changes_nothing_when_it_answers_late() {
    let script = Script::giving([tiny_zone("retired.test", 1)]);
    let cfg = Config::default();
    let zones = started_with(&cfg, [("script", &script)]);
    let retired = zones.ledger.lock_recover().running().remove(0);
    applied(&zones, &cfg).unwrap();
    assert_eq!(served(&zones, "retired.test"), None);

    script.now_gives([tiny_zone("retired.test", 2)]);
    retired.refresh(&zones);
    assert_eq!(
        served(&zones, "retired.test"),
        None,
        "설정에서 빠진 원본의 늦은 응답이 영역을 되살렸습니다"
    );

    let read = read_specs(
        vec![spec("script", "reopened", &script)],
        ZonemdPolicy::of(&cfg),
        &[retired.clone()],
        &zones.shutdown,
        unresolved,
    );
    built_from(&zones, &cfg, &read.unwrap()).unwrap();
    script.now_gives([]);
    retired.refresh(&zones);
    assert_eq!(
        served(&zones, "retired.test").map(|(serial, _)| serial),
        Some(2)
    );
}

#[test]
fn a_directory_read_before_an_edit_does_not_undo_the_edit() {
    let (dir, config, zones) = directory(&["edited.test"]);
    let before = DirZoneSource::new(dir.to_path_buf())
        .poll()
        .unwrap()
        .unwrap();
    let cfg = SnapshotCell::from_pointee(config.clone());
    zones
        .put(&cfg, "new.test", &tiny_zone_text("new.test", 1), true)
        .unwrap();
    zones
        .add_records(&cfg, "edited.test", "www IN A 192.0.2.9")
        .unwrap();
    let now = zones.store.load_full();

    let source = zones.ledger.lock_recover().running().remove(0);
    assert_eq!(zones.take_read(&source, &before), (Vec::new(), 0));
    assert!(Arc::ptr_eq(&zones.store.load_full(), &now));

    built_from(&zones, &config, &[read_before(source, &before)]).unwrap();
    for origin in ["edited.test", "new.test"] {
        assert!(
            zones
                .store
                .load()
                .zone_exact(&zone_name(origin))
                .is_some_and(|zone| zone.same_content(now.zone_exact(&zone_name(origin)).unwrap())),
            "저장하기 전에 읽은 내용으로 {origin} 을 되돌렸습니다"
        );
    }
}
