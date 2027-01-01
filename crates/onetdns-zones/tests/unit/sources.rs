use super::*;

use std::sync::atomic::Ordering;

use onetdns_config::effects;
use onetdns_config::write_lock::config_write_lock;
use onetdns_core::{MutexExt, SnapshotCell};

use crate::sources::testing::{directory, refresh, served, spec, started_with, Script};
use crate::testing::{applied, built_from, started, tiny_zone, tiny_zone_text, unresolved};

#[test]
fn an_etcd_source_named_by_host_is_made_without_resolving_the_name() {
    let mut cfg = Config {
        zones_etcd: Some("https://etcd.test:2379".into()),
        bootstrap: vec!["192.0.2.1".parse().unwrap()],
        ..Config::default()
    };
    assert!(
        source_specs(&cfg)[0]
            .open(&Arc::default(), unresolved)
            .is_ok(),
        "이름으로 적은 etcd 원본을 이름을 풀어야 만들었습니다"
    );
    assert_eq!(check_sources(&cfg, unresolved), Ok(()));
    cfg.bootstrap.clear();
    assert!(check_sources(&cfg, unresolved)
        .unwrap_err()
        .starts_with("zones_etcd: "));
}

#[test]
fn a_stop_ends_a_read_from_a_server_that_does_not_answer() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = silent.local_addr().unwrap();
    let cfg = Config {
        zones_etcd: Some(format!("http://{at}")),
        zones_postgres: Some(format!("postgres://dns@{at}/zones").into()),
        zones_mysql: Some(format!("mysql://dns@{at}/zones").into()),
        ..Config::default()
    };
    let stop = Arc::<Signal>::default();
    let mut sources: Vec<_> = source_specs(&cfg)
        .iter()
        .map(|spec| spec.open(&stop, unresolved).unwrap())
        .collect();
    assert_eq!(sources.len(), 3);
    stop.raise();
    for source in &mut sources {
        let started = std::time::Instant::now();
        assert!(source.poll().is_err());
        let took = started.elapsed();
        assert!(
            took < onetdns_core::tcp::SUSPECT_AFTER,
            "{}: {took:?}",
            source.describe()
        );
    }
}

#[test]
fn sql_source_credentials_are_redacted_and_change_source_identity() {
    let with = |password: &str| Config {
        zones_postgres: Some(format!("postgres://dns:{password}@127.0.0.1/zones").into()),
        zones_mysql: Some(format!("mysql://dns:{password}@127.0.0.1/zones").into()),
        ..Config::default()
    };
    let identity = |cfg: &Config| -> (Vec<String>, Vec<String>) {
        source_specs(cfg)
            .into_iter()
            .map(|spec| (spec.name.to_string(), spec.key))
            .unzip()
    };
    let (applied, desired) = (with("old-secret"), with("new-secret"));
    let ((names, keys), (new_names, new_keys)) = (identity(&applied), identity(&desired));
    for text in names.iter().chain(&keys) {
        assert!(!text.contains("old-secret"), "{text}");
    }
    assert_eq!(names, new_names);
    assert_eq!((keys.len(), new_keys.len()), (2, 2));
    for (old, new) in keys.iter().zip(&new_keys) {
        assert_ne!(old, new, "자격증명을 바꿔도 예전 연결로 계속 읽습니다");
    }
    let mut changed: Vec<&str> = effects::changed_keys(&applied, &desired).collect();
    changed.sort_unstable();
    assert_eq!(changed, ["zones_mysql", "zones_postgres"]);
    assert_eq!(
        effects::changed_keys(&desired, &with("new-secret")).count(),
        0
    );
}

#[test]
fn a_store_build_keeps_the_zones_of_a_source_it_cannot_read() {
    let (dir, mut config, zones) = directory(&["kept.test"]);
    std::fs::remove_dir_all(&*dir).unwrap();
    config.zonemd_check = true;
    applied(&zones, &config).unwrap();
    assert!(
        served(&zones, "kept.test").is_some(),
        "읽지 못한 원본의 영역을 버렸다"
    );
    config.zones_dir = None;
    applied(&zones, &config).unwrap();
    assert_eq!(
        served(&zones, "kept.test"),
        None,
        "설정에서 빠진 원본의 영역을 남겼다"
    );
}

#[test]
fn a_rebuild_reads_no_running_source() {
    let script = Script::giving([tiny_zone("kept.test", 1), tiny_zone("gone.test", 1)]);
    let cfg = Config::default();
    let zones = started_with(&cfg, [("script", &script)]);
    let running = zones.ledger.lock_recover().running();
    let reload = zones.reload_from_config(&Arc::new(SnapshotCell::from_pointee(cfg)));
    reload(&config_write_lock().lock()).unwrap();
    let cfg = Config::default();
    let named = vec![spec("script", "script", &script)];
    let read = read_specs(
        named,
        ZonemdPolicy::of(&cfg),
        &running,
        &zones.shutdown,
        unresolved,
    )
    .unwrap();
    built_from(&zones, &cfg, &read).unwrap();
    assert_eq!(script.reads.load(Ordering::SeqCst), 1);
    let after = zones.ledger.lock_recover().running();
    assert!(after.len() == 1 && Arc::ptr_eq(&after[0], &running[0]));
    assert!(served(&zones, "gone.test").is_some());

    script.now_gives([tiny_zone("kept.test", 1)]);
    refresh(&zones, "script");
    assert!(served(&zones, "kept.test").is_some());
    assert_eq!(served(&zones, "gone.test"), None);
}

fn digested(origin: &str, serial: u32, broken: bool) -> Zone {
    let text = format!(
        "{}@ IN ZONEMD {serial} 1 1 {}\n",
        tiny_zone_text(origin, serial),
        "00".repeat(48)
    );
    let mut records = onetdns_authority::parse_records(&text, origin)
        .unwrap()
        .into_records();
    if !broken {
        onetdns_dnssec::refresh_zonemd(&mut records);
    }
    Zone::from_records(records).unwrap()
}

#[test]
fn a_zonemd_policy_change_checks_the_zones_of_every_source_again() {
    let (dir, mut config, _) = directory(&["plain.test"]);
    let broken = format!(
        "{}@ IN ZONEMD 1 1 1 {}\n",
        tiny_zone_text("sealed.test", 1),
        "00".repeat(48)
    );
    std::fs::write(dir.join("sealed.test.zone"), broken).unwrap();
    let zones = started(&config);
    assert!(served(&zones, "sealed.test").is_some());
    config.zonemd_check = true;
    applied(&zones, &config).unwrap();
    assert_eq!(
        (
            served(&zones, "plain.test").is_some(),
            served(&zones, "sealed.test")
        ),
        (true, None)
    );
}

#[test]
fn a_zone_that_fails_zonemd_leaves_the_copy_held_served() {
    let checked = Config {
        zonemd_check: true,
        ..Config::default()
    };
    let script = Script::giving([
        digested("sealed.test", 1, false),
        tiny_zone("plain.test", 1),
    ]);
    let zones = started_with(&checked, [("script", &script)]);
    let serial = |origin: &str| served(&zones, origin).map(|(serial, _)| serial);
    assert_eq!(
        (serial("sealed.test"), serial("plain.test")),
        (Some(1), Some(1))
    );

    script.now_gives([digested("sealed.test", 2, true), tiny_zone("plain.test", 2)]);
    refresh(&zones, "script");
    assert_eq!(
        (serial("sealed.test"), serial("plain.test")),
        (Some(1), Some(2)),
        "ZONEMD가 맞지 않는 영역이 들고 있던 영역을 밀어냈습니다"
    );

    let reopened = |cfg: &Config, key: &str| {
        let read = read_specs(
            vec![spec("script", key, &script)],
            ZonemdPolicy::of(cfg),
            &[],
            &zones.shutdown,
            unresolved,
        );
        built_from(&zones, cfg, &read.unwrap()).unwrap();
    };
    reopened(&checked, "reopened");
    assert_eq!(
        (serial("sealed.test"), serial("plain.test")),
        (Some(1), Some(2)),
        "원본을 다시 연 재구성이 ZONEMD가 맞지 않는 영역의 이전 사본을 버렸습니다"
    );
    reopened(
        &Config {
            zonemd_reject_absence: true,
            ..checked
        },
        "strict",
    );
    assert_eq!(
        (serial("sealed.test"), serial("plain.test")),
        (Some(1), None),
        "정책이 받지 않는 사본을 계속 내놓았습니다"
    );
}
