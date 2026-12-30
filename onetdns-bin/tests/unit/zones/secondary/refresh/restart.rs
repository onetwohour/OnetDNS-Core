//! What a refresh task takes over when it starts: the transferred zones it owns, and the times the
//! task that stopped before it kept for them.

use super::*;
use onetdns_core::test_scratch::ScratchDir;

const TIMERS: [u32; 3] = [3_600, 600, 86_400];

/// `origin` as the task installs it for `entry`; a catalog's entry gives its members.
fn transferred(entry: &XferEntry, origin: &str) -> Zone {
    soa_zone(origin, 1, TIMERS).with_source_name(entry.source.clone())
}

/// A refresh task for `entries` on `zones`, taking over from the one that last stopped there.
fn start(entries: Vec<XferEntry>, zones: &ZoneState, zonemd: ZonemdPolicy) -> Refresh {
    StagedRefresh::for_entries(entries, zonemd, Default::default(), Duration::from_secs(1))
        .unwrap()
        .take_over(zones)
        .0
}

fn served(zones: &ZoneStore) -> Vec<String> {
    let mut origins: Vec<String> = zones
        .zones()
        .map(|zone| zone.origin().to_ascii_lower())
        .collect();
    origins.sort();
    origins
}

fn is_member_of(refresh: &Refresh, origin: &str, catalog: &str) -> bool {
    refresh
        .schedule
        .zones
        .get(&zone_name(origin))
        .is_some_and(|zone| zone.entry.role == XferRole::Member(zone_name(catalog)))
}

#[test]
fn a_new_task_keeps_the_transferred_zones_it_owns_and_drops_the_rest() {
    let primary = PRIMARY.parse().unwrap();
    let kept = zone_entry("kept.test", primary);
    let catalog = catalog_entry("catalog.test", primary);
    let zones = ZoneStore::from_iter([
        transferred(&kept, "kept.test"),
        transferred(&catalog, "member.test"),
        transferred(&catalog_entry("gone.test", primary), "orphan.test"),
        transferred(&zone_entry("stale.test", primary), "stale.test"),
        // A catalog is followed, not served.
        transferred(&zone_entry("catalog.test", primary), "catalog.test"),
        soa_zone("configured.test", 1, TIMERS),
    ]);
    let mut refresh = refresh_for(vec![kept, catalog], zones, Duration::from_secs(1));
    assert_eq!(
        served(&refresh.store.load()),
        ["configured.test", "kept.test", "member.test"],
        "설정이 더는 받지 않는 전송 영역만 내려야 합니다"
    );
    assert!(
        is_member_of(&refresh, "member.test", "catalog.test"),
        "카탈로그가 받아 둔 영역은 그 카탈로그의 구성원으로 이어 받아야 합니다"
    );

    catalog_refreshed(
        &mut refresh,
        "catalog.test",
        1,
        &["member.test", "new.test"],
    );
    assert!(is_member_of(&refresh, "new.test", "catalog.test"));
    catalog_refreshed(&mut refresh, "catalog.test", 2, &["new.test"]);
    assert_eq!(
        served(&refresh.store.load()),
        ["configured.test", "kept.test"],
        "이어 받은 구성원도 카탈로그에서 빠지면 함께 내려야 합니다"
    );
}

#[test]
fn a_new_task_adopts_what_the_stopped_one_installed_by_the_entry_that_transferred_it() {
    let primary = PRIMARY.parse().unwrap();
    let zones = serving(ZoneStore::default());
    let policy = ZonemdPolicy::of(&Config::default());
    let mut stopped = start(
        vec![
            zone_entry("zone.test", primary),
            catalog_entry("catalog.test", primary),
        ],
        &zones,
        policy,
    );
    catalog_refreshed(&mut stopped, "catalog.test", 1, &["member.test"]);
    for origin in ["zone.test", "member.test"] {
        let zone = Box::new(soa_zone(origin, 1, TIMERS));
        refreshed(
            &mut stopped,
            origin,
            Ok(SecondaryXferOutcome::Zone(zone, SecondaryXferKind::Axfr)),
        );
    }
    let paid = |refresh: &Refresh| {
        let catalog = &refresh.schedule.zones[&zone_name("catalog.test")];
        let listed = catalog.listed.as_ref().unwrap();
        (listed.members.held(), listed.soa.is_some())
    };
    let (members, _) = paid(&stopped);
    stopped.park();

    // The secondary left the config; the catalog stayed.
    let next = start(vec![catalog_entry("catalog.test", primary)], &zones, policy);
    assert!(
        members > 0 && paid(&next) == (members, false),
        "이어 받은 구성원의 몫은 넘어오고, 목록은 다시 받도록 SOA 를 비워야 합니다"
    );
    assert_eq!(
        served(&zones.store.load()),
        ["member.test"],
        "설정에서 빠진 세컨더리 영역을 계속 내놓았습니다"
    );
    assert!(
        is_member_of(&next, "member.test", "catalog.test"),
        "받아 둔 구성원을 그 카탈로그의 구성원으로 이어 받지 못했습니다"
    );
}

#[test]
fn a_new_task_keeps_the_times_of_the_zones_it_tracks_in_the_same_role() {
    let primary = PRIMARY.parse().unwrap();
    let catalog = catalog_entry("catalog.test", primary);
    let zones = serving(ZoneStore::from_iter([
        transferred(&zone_entry("kept.test", primary), "kept.test"),
        transferred(&catalog, "member.test"),
    ]));
    let policy = ZonemdPolicy::of(&Config::default());
    let entries = || {
        vec![
            zone_entry("kept.test", primary),
            catalog_entry("catalog.test", primary),
        ]
    };
    let mut stopped = start(entries(), &zones, policy);
    // Checked just now, so each is due again long after the next task starts.
    let checked = uptime().as_secs();
    for origin in ["kept.test", "member.test"] {
        let job = take(&mut stopped, origin);
        stopped
            .schedule
            .finish(&job, checked, Checked::Unchanged, 3_600, Some(7_200));
    }
    let job = take(&mut stopped, "catalog.test");
    stopped
        .schedule
        .finish(&job, checked, Checked::Unchanged, 3_600, None);
    stopped.park();

    let next = start(entries(), &zones, policy);
    let now = uptime().as_secs();
    for entry in [
        zone_entry("kept.test", primary),
        catalog.member(zone_name("member.test")),
    ] {
        assert_eq!(
            next.schedule.timers(&entry, now),
            Some((checked + 3_600, Some(checked + 7_200), Some(checked as i64))),
            "멈춘 작업이 잡아 둔 확인 시각과 만료 시각, 마지막으로 확인한 시각을 이어 써야 합니다"
        );
    }
    let (due, ..) = next.schedule.timers(&catalog, now).unwrap();
    assert!(
        due <= now,
        "구성원 목록은 넘겨받지 않으므로 카탈로그는 바로 다시 받아야 합니다"
    );
    next.park();

    // The member is a secondary of its own now.
    let before = uptime().as_secs();
    let moved = start(vec![zone_entry("member.test", primary)], &zones, policy);
    let now = uptime().as_secs();
    let (due, expires, _) = moved
        .schedule
        .timers(&zone_entry("member.test", primary), now)
        .unwrap();
    let source = zones
        .store
        .load()
        .zone_exact(&zone_name("member.test"))
        .and_then(|zone| zone.source_name().map(str::to_string));
    assert_eq!(
        source.as_deref(),
        Some(crate::zones::secondary::SECONDARY_SOURCE),
        "구성원이던 영역을 이제 그 이름을 설정한 secondary 의 것으로 두어야 합니다"
    );
    assert!(
        due <= now && expires.is_some_and(|at| at >= before + 86_400),
        "역할이 바뀐 영역은 받아 둔 영역의 SOA 로 시각을 새로 잡아야 합니다"
    );
}

#[test]
fn a_new_task_writes_the_state_files_again_if_the_wall_clock_moved_since_the_last_wrote_them() {
    let dir = ScratchDir::new();
    let primary = PRIMARY.parse().unwrap();
    let path = dir.join("handed.zone");
    let mut state = path.clone().into_os_string();
    state.push(".state");
    let kept = || XferEntry {
        file: Some(path.clone()),
        ..zone_entry("kept.test", primary)
    };
    let zones = serving(ZoneStore::from_iter([transferred(&kept(), "kept.test")]));
    let policy = ZonemdPolicy::of(&Config::default());
    mark_secondary_refresh(&path, unix_now() - 100, 1).unwrap();
    let mut stopped = start(vec![kept()], &zones, policy);
    // A failed check keeps the last good one and puts the next an hour off, so the round below
    // sends nothing.
    let job = take(&mut stopped, "kept.test");
    stopped.schedule.finish(
        &job,
        uptime().as_secs(),
        Checked::Failed,
        3_600,
        Some(86_400),
    );
    // It wrote the file before the wall clock went an hour ahead.
    let clocks = Clocks::now();
    stopped.state_clocks = Clocks {
        wall: clocks.wall - 3_600,
        ..clocks
    };
    mark_secondary_refresh(&path, 7, 1).unwrap();
    stopped.park();

    let mut next = start(vec![kept()], &zones, policy);
    next.round(&native::NotifyKick::default());
    let written = std::fs::read_to_string(&state);
    let written = written.unwrap();
    let age = unix_now() as i64 - written.split(' ').next().unwrap().parse::<i64>().unwrap();
    assert!(
        (100..=110).contains(&age),
        "새 작업은 멈춘 작업이 파일을 쓸 때 본 시계를 이어 받아, 그사이 움직인 벽시계에 맞춰 파일을 다시 써야 합니다: {age}"
    );
}

#[test]
/// Its new file gets the copy held, so a restart serves that copy and not one the file held before.
fn a_zone_whose_file_changed_saves_the_copy_held_there() {
    let dir = ScratchDir::new();
    let primary: std::net::SocketAddr = PRIMARY.parse().unwrap();
    let entry = |file: &str| XferEntry {
        file: Some(dir.join(file)),
        ..zone_entry("moved.test", primary)
    };
    let zones = serving(ZoneStore::from_iter([transferred(
        &entry("old.zone"),
        "moved.test",
    )]));
    let policy = ZonemdPolicy::of(&Config::default());
    let mut stopped = start(vec![entry("old.zone")], &zones, policy);
    refreshed(
        &mut stopped,
        "moved.test",
        Ok(SecondaryXferOutcome::UpToDate),
    );
    stopped.park();
    let older = soa_zone("moved.test", 0, TIMERS);
    save_secondary_cache(&dir.join("new.zone"), &older, unix_now()).unwrap();

    let mut next = start(vec![entry("new.zone")], &zones, policy);
    next.save_relocated();
    let config = onetdns_config::SecondaryZone {
        origin: "moved.test".into(),
        file: Some(dir.join("new.zone")),
        primary: Some(primary.ip()),
        primary_port: Some(primary.port()),
        tsig_key: None,
    };
    let restored = crate::zones::secondary::load_secondary_cache(
        &config,
        &Config::default(),
        &zone_name("moved.test"),
    );
    assert_eq!(
        restored.map(|zone| zone.soa().serial),
        Some(1),
        "새 파일에는 내놓던 사본이 있어야 합니다"
    );
}

#[test]
fn zones_adopted_under_another_zonemd_policy_are_checked_again() {
    let primary = PRIMARY.parse().unwrap();
    let zones = serving(ZoneStore::from_iter([transferred(
        &zone_entry("kept.test", primary),
        "kept.test",
    )]));
    let unchecked = ZonemdPolicy::of(&Config::default());
    let strict = ZonemdPolicy::of(&Config {
        zonemd_check: true,
        zonemd_reject_absence: true,
        ..Config::default()
    });
    let task = |policy| start(vec![zone_entry("kept.test", primary)], &zones, policy);
    let held = || {
        zones
            .store
            .load()
            .zone_exact(&zone_name("kept.test"))
            .is_some()
    };

    task(strict).park();
    task(strict).park();
    assert!(
        held(),
        "같은 정책으로 받아 둔 영역은 다시 검사하지 않습니다"
    );
    task(unchecked).park();
    assert!(held());
    let next = task(strict);
    assert!(!held(), "바뀐 정책이 거부하는 영역은 내려야 합니다");
    assert_eq!(
        next.schedule
            .timers(&zone_entry("kept.test", primary), uptime().as_secs())
            .map(|(_, expires, _)| expires),
        Some(None),
        "내린 영역도 항목은 남아서 다시 받아야 합니다"
    );
}

#[test]
fn a_task_that_stops_leaves_its_schedule_for_the_next() {
    let (_listener, _udp, silent) = tcp_udp_pair();
    let mut config = Config::default();
    config.secondary.push(onetdns_config::SecondaryZone {
        origin: "kept.test".to_string(),
        file: None,
        primary: Some(silent.ip()),
        primary_port: Some(silent.port()),
        tsig_key: None,
    });
    let zones = serving(ZoneStore::default());
    let stopped = Arc::<Signal>::default();
    stopped.raise();
    spawn_secondary_refresh_with_timeout(
        &config,
        Default::default(),
        &zones,
        Arc::default(),
        stopped,
        Duration::from_secs(1),
    )
    .unwrap()
    .unwrap()
    .join()
    .unwrap();
    assert!(
        zones
            .parked_refresh
            .0
            .lock_recover()
            .as_ref()
            .is_some_and(|(schedule, ..)| schedule.zones.contains_key(&zone_name("kept.test"))),
        "멈춘 작업이 다음 작업에 일정을 남기지 않았습니다"
    );
}

#[test]
fn a_config_that_transfers_nothing_starts_no_task_but_still_drops_what_transfers_gave() {
    let zones = serving(ZoneStore::from_iter([transferred(
        &zone_entry("stale.test", PRIMARY.parse().unwrap()),
        "stale.test",
    )]));
    let task = spawn_secondary_refresh_with_timeout(
        &Config::default(),
        Default::default(),
        &zones,
        Arc::default(),
        Arc::default(),
        Duration::from_secs(1),
    )
    .unwrap();
    assert!(task.is_none(), "받을 영역이 없으면 작업을 띄우지 않습니다");
    assert!(
        served(&zones.store.load()).is_empty(),
        "설정이 받지 않는 전송 영역을 계속 내놓았습니다"
    );
}
