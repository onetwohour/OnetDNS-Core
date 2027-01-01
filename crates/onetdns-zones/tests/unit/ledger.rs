use super::*;

use onetdns_config::Config;
use onetdns_core::MutexExt;

use crate::sources::testing::{quiet, refresh, served, spec, started_with, zone_name, Script};
use crate::sources::{read_specs, SourceRead};
use crate::testing::{built_from, serving, signed_with, tiny_zone, unresolved};
use crate::zonemd::ZonemdPolicy;
use crate::CatalogSerials;

#[test]
fn a_name_several_sources_give_falls_back_to_the_last_that_still_has_it() {
    let first = Script::giving([tiny_zone("both.test", 1)]);
    let middle = Script::giving([tiny_zone("both.test", 3)]);
    let last = Script::giving([tiny_zone("both.test", 5), tiny_zone("late.test", 5)]);
    let cfg = Config::default();
    let sources = [("first", &first), ("middle", &middle), ("last", &last)];
    let zones = started_with(&cfg, sources);
    let from = |source: &str, serial| Some((serial, Some(source.to_string())));
    assert_eq!(served(&zones, "both.test"), from("last", 5));

    first.now_gives([tiny_zone("both.test", 2), tiny_zone("late.test", 2)]);
    let zones = quiet(zones);
    refresh(&zones, "first");
    assert_eq!(served(&zones, "both.test"), from("last", 5));
    assert!(zones.notify.queued().is_empty());

    last.now_gives([]);
    refresh(&zones, "last");
    assert_eq!(
        (served(&zones, "both.test"), served(&zones, "late.test")),
        (from("middle", 3), from("first", 2)),
        "한쪽 원본이 지운 영역을 다른 원본의 것으로 잇지 않았습니다"
    );
    assert_eq!(
        zones.notify.queued(),
        [("both.test".to_string(), 3), ("late.test".to_string(), 2)]
    );
    middle.now_gives([]);
    refresh(&zones, "middle");
    assert_eq!(served(&zones, "both.test"), from("first", 2));

    for serial in [6, 7] {
        last.now_gives([tiny_zone("both.test", serial)]);
        refresh(&zones, "last");
        assert_eq!(served(&zones, "both.test"), from("last", serial));
        last.now_gives([]);
        refresh(&zones, "last");
        assert_eq!(served(&zones, "both.test"), from("first", 2));
    }
    last.now_gives([tiny_zone("both.test", 8)]);
    refresh(&zones, "last");
    first.now_gives([]);
    refresh(&zones, "first");
    assert_eq!(
        (served(&zones, "both.test"), served(&zones, "late.test")),
        (from("last", 8), None)
    );
    last.now_gives([]);
    refresh(&zones, "last");
    assert_eq!(served(&zones, "both.test"), None);
}

#[test]
fn a_build_is_out_of_date_once_a_zone_served_or_waiting_changed() {
    let first = Script::giving([tiny_zone("both.test", 1)]);
    let last = Script::giving([tiny_zone("both.test", 5)]);
    let zones = started_with(&Config::default(), [("first", &first), ("last", &last)]);
    let basis = || zones.basis(&zones.ledger.lock_recover());
    let built = basis();
    refresh(&zones, "first");
    refresh(&zones, "last");
    assert!(basis() == built, "바뀐 것이 없는데 다시 만들게 합니다");
    first.now_gives([tiny_zone("both.test", 2)]);
    refresh(&zones, "first");
    let waiting = basis();
    assert!(waiting != built, "기다리는 영역의 변경을 놓쳤습니다");
    last.now_gives([tiny_zone("both.test", 6)]);
    refresh(&zones, "last");
    let served = basis();
    assert!(served != waiting, "답하는 영역의 변경을 놓쳤습니다");
    signed_with(&zones, Arc::default());
    assert!(basis() != served, "서명하는 키의 변경을 놓쳤습니다");
}

#[test]
fn a_rebuild_keeps_the_zones_that_wait_for_a_name() {
    let first = Script::giving([tiny_zone("both.test", 1)]);
    let last = Script::giving([tiny_zone("both.test", 5)]);
    let cfg = Config::default();
    let zones = started_with(&cfg, [("first", &first), ("last", &last)]);
    let running = zones.ledger.lock_recover().running();
    let first_only = |running: &Arc<RunningSource>| SourceRead::same(running.clone());
    built_from(
        &zones,
        &cfg,
        &running.iter().map(first_only).collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(
        served(&zones, "both.test").map(|(serial, _)| serial),
        Some(5)
    );
    built_from(&zones, &cfg, &[first_only(&running[0])]).unwrap();
    assert_eq!(
        served(&zones, "both.test"),
        Some((1, Some("first".to_string()))),
        "재구성이 이름을 기다리던 영역을 잃었습니다"
    );
}

#[test]
fn a_removed_zone_gives_its_name_to_the_source_that_has_it() {
    let script = Script::giving([tiny_zone("both.test", 1)]);
    let zones = serving(
        [tiny_zone("both.test", 9).with_source_name(Arc::from("secondary"))]
            .into_iter()
            .collect(),
        CatalogSerials::beside(None),
    );
    let cfg = Config {
        secondary: vec![onetdns_config::SecondaryZone {
            origin: "both.test".into(),
            file: None,
            primary: Some("192.0.2.53".parse().unwrap()),
            primary_port: None,
            tsig_key: None,
        }],
        ..Config::default()
    };
    let specs = vec![spec("script", "script", &script)];
    let read = read_specs(
        specs,
        ZonemdPolicy::of(&cfg),
        &[],
        &zones.shutdown,
        unresolved,
    )
    .unwrap();
    built_from(&zones, &cfg, &read).unwrap();
    assert_eq!(
        served(&zones, "both.test"),
        Some((9, Some("secondary".to_string())))
    );
    let zones = quiet(zones);
    remove_zones(
        &zones.store,
        &mut zones.ledger.lock_recover(),
        &zones.notify,
        &[zone_name("both.test")],
    );
    assert_eq!(
        served(&zones, "both.test"),
        Some((1, Some("script".to_string()))),
        "만료된 이름을 그 이름을 가진 원본의 영역으로 잇지 않았습니다"
    );
    assert_eq!(zones.notify.queued(), [("both.test".to_string(), 1)]);
}
