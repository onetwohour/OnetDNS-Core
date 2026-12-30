//! Catalog members, and the catalog's own SOA timers.

use super::*;
use onetdns_core::memory::{Budget, Share};

#[test]
fn members_that_leave_take_their_queries_and_transfers_with_them() {
    let (_listener, _udp, silent) = tcp_udp_pair();
    let (serving, server) = axfr_test_server(true, false);
    let mut refresh = refresh_for(
        vec![
            catalog_entry("silent.catalog.test", silent),
            catalog_entry("serving.catalog.test", serving),
        ],
        onetdns_authority::ZoneStore::new(),
        Duration::from_secs(60),
    );
    let members = ["asked.test", "fetched.test"];
    catalog_refreshed(&mut refresh, "silent.catalog.test", 1, &members);
    catalog_refreshed(&mut refresh, "serving.catalog.test", 1, &["received.test"]);

    let asked = take(&mut refresh, "asked.test");
    refresh.prober.start(asked);
    for origin in ["fetched.test", "received.test"] {
        let job = take(&mut refresh, origin);
        refresh.schedule.wait(job, Some(1));
    }
    refresh.admit_waiting();
    receive(&mut refresh, 1);
    server.join().unwrap();
    let in_flight = |refresh: &Refresh| {
        (
            refresh.prober.len(),
            refresh.admission.len(),
            refresh.prepared.len(),
        )
    };
    assert_eq!(in_flight(&refresh), (1, 1, 1));

    catalog_refreshed(&mut refresh, "silent.catalog.test", 2, &[]);
    catalog_refreshed(&mut refresh, "serving.catalog.test", 2, &[]);
    assert_eq!(
        in_flight(&refresh),
        (0, 0, 0),
        "카탈로그에서 빠진 영역의 SOA 질의와 전송은 그 자리에서 정리합니다"
    );
}

#[test]
fn a_catalog_is_checked_on_the_timers_of_the_soa_it_was_transferred_with() {
    let (primary, server) = axfr_test_server(true, false);
    let catalog = catalog_entry("catalog.test", primary);
    let prepared = prepared_xfr_io(primary, build_axfr_query(&zone_name("catalog.test")));
    let outcome =
        run_prepared_secondary_transfer(&catalog, None, Some(5), &Default::default(), prepared)
            .unwrap();
    server.join().unwrap();
    let SecondaryXferOutcome::Catalog { soa, members } = outcome else {
        panic!("카탈로그 전송은 구성원 목록으로 끝나야 합니다");
    };
    assert_eq!(
        (soa.serial, soa.refresh, soa.retry, members.len()),
        (1, 3600, 600, 0),
        "구성원 목록에는 SOA 질의의 serial 이 아니라 함께 받은 SOA 를 붙입니다"
    );

    let mut refresh = refresh_for(
        vec![catalog],
        onetdns_authority::ZoneStore::new(),
        Duration::from_secs(1),
    );
    let before = uptime().as_secs();
    refreshed(
        &mut refresh,
        "catalog.test",
        Ok(SecondaryXferOutcome::Catalog { soa, members }),
    );
    let after = uptime().as_secs();
    assert!(
        refresh.schedule.pop_due(before + 3_599).is_none(),
        "카탈로그도 자기 SOA 의 refresh 가 지나야 다시 확인합니다"
    );
    let mut job = refresh.schedule.pop_due(after + 3_600).unwrap();
    refresh.sync(&mut job, &refresh.store.load());
    assert_eq!(
        (job.current_serial, job.refresh, job.retry),
        (Some(1), 3600, 600)
    );

    let before = uptime().as_secs();
    refresh.complete(job, Err("unreachable".to_string()));
    let after = uptime().as_secs();
    assert!(
        refresh.schedule.pop_due(before + 599).is_none(),
        "확인에 실패하면 자기 SOA 의 retry 만큼 기다립니다"
    );
    assert!(refresh.schedule.pop_due(after + 600).is_some());
}

#[test]
/// A root member would answer for every name and so take over this server's resolution.
fn a_catalog_never_configures_the_root() {
    let mut refresh = refresh_for(
        vec![catalog_entry("catalog.test", PRIMARY.parse().unwrap())],
        onetdns_authority::ZoneStore::from_iter([]),
        Duration::from_secs(1),
    );
    catalog_refreshed(&mut refresh, "catalog.test", 1, &[".", "member.test"]);
    let mut origins: Vec<String> = refresh
        .schedule
        .zones
        .keys()
        .map(Name::to_ascii_lower)
        .collect();
    origins.sort();
    assert_eq!(
        origins,
        ["catalog.test", "member.test"],
        "카탈로그가 나열한 루트를 구성원으로 받았습니다"
    );
}

#[test]
fn catalog_configures_and_removes_only_its_own_members() {
    let primary = PRIMARY.parse().unwrap();
    let zone = |origin: &str| soa_zone(origin, 1, [300, 60, 86_400]);
    // A transferred secondary and a primary zone; neither came from a catalog.
    let zones = onetdns_authority::ZoneStore::from_iter([zone("static.test"), zone("local.test")]);
    let mut refresh = refresh_for(
        vec![
            zone_entry("static.test", primary),
            catalog_entry("a.catalog.test", primary),
            catalog_entry("b.catalog.test", primary),
        ],
        zones,
        Duration::from_secs(1),
    );
    let store = refresh.store.clone();
    let origins = |refresh: &Refresh| {
        let mut origins: Vec<String> = refresh
            .schedule
            .zones
            .keys()
            .map(Name::to_ascii_lower)
            .collect();
        origins.sort();
        origins
    };
    let served = |origin: &str| {
        store
            .load()
            .zone_exact(&onetdns_proto::Name::from_str(origin).unwrap())
            .is_some()
    };

    let listed = ["local.test", "own.test", "shared.test", "static.test"];
    catalog_refreshed(&mut refresh, "a.catalog.test", 1, &listed);
    catalog_refreshed(&mut refresh, "b.catalog.test", 1, &["shared.test"]);
    assert_eq!(
        origins(&refresh),
        [
            "a.catalog.test",
            "b.catalog.test",
            "own.test",
            "shared.test",
            "static.test"
        ],
        "이미 있는 영역과 이름이 겹치는 구성원은 무시합니다(RFC 9432)"
    );
    for origin in ["own.test", "shared.test"] {
        let source = refresh.schedule.zones[&zone_name(origin)]
            .entry
            .source
            .clone();
        let transferred = zone(origin).with_source_name(source);
        swap_zone(
            &store,
            &mut refresh.ledger.lock_recover().journals,
            transferred,
        );
    }
    let before = origins(&refresh);
    let own = take(&mut refresh, "own.test");
    catalog_refreshed(&mut refresh, "a.catalog.test", 2, &listed);
    assert_eq!(
        origins(&refresh),
        before,
        "같은 구성원을 다시 받아도 항목은 그대로입니다"
    );
    assert!(
        refresh.schedule.is_current(&own),
        "목록에 남은 구성원은 하던 작업을 그대로 이어 갑니다"
    );

    catalog_refreshed(&mut refresh, "b.catalog.test", 2, &[]);
    assert!(
        served("shared.test") && origins(&refresh).contains(&"shared.test".to_string()),
        "다른 카탈로그가 설정한 영역은 이 카탈로그에서 빠져도 남아야 합니다(RFC 9432)"
    );

    catalog_refreshed(&mut refresh, "a.catalog.test", 3, &[]);
    assert_eq!(
        origins(&refresh),
        ["a.catalog.test", "b.catalog.test", "static.test"],
        "카탈로그가 설정한 영역만 카탈로그와 함께 빠집니다"
    );
    assert!(
        served("static.test") && served("local.test"),
        "다른 곳에서 설정한 영역은 카탈로그에서 빠져도 지우지 않습니다(RFC 9432)"
    );
    assert!(!served("own.test") && !served("shared.test"));
    let late = SecondaryXferOutcome::Zone(Box::new(zone("own.test")), SecondaryXferKind::Axfr);
    refresh.complete(own, Ok(late));
    assert!(
        !served("own.test"),
        "빠진 구성원의 작업이 늦게 돌아와도 그 영역을 다시 들이지 않습니다"
    );

    let mut catalog = take(&mut refresh, "a.catalog.test");
    refresh.sync(&mut catalog, &store.load());
    assert_eq!(
        catalog.current_serial,
        Some(3),
        "카탈로그의 새 serial은 마지막으로 받은 serial과 비교합니다"
    );
}

#[test]
fn a_list_too_long_to_track_leaves_the_last_one_in_place() {
    let mut refresh = refresh_for(
        vec![catalog_entry("catalog.test", PRIMARY.parse().unwrap())],
        ZoneStore::new(),
        Duration::from_secs(1),
    );
    catalog_refreshed(&mut refresh, "catalog.test", 1, &["a.test", "b.test"]);
    let paid_by = |refresh: &mut Refresh, share: Option<Share>| {
        let catalog = refresh.schedule.zones.get_mut(&zone_name("catalog.test"));
        let listed = catalog.unwrap().listed.as_mut().unwrap();
        if let Some(share) = share {
            listed.members = share;
        }
        listed.members.held()
    };
    let both = paid_by(&mut refresh, None);
    let small = Share::new(Arc::new(Budget::new(both)));
    assert!(small.resize(0, both));
    paid_by(&mut refresh, Some(small));
    let state = |refresh: &Refresh| {
        let catalog = &refresh.schedule.zones[&zone_name("catalog.test")];
        let soa = catalog.listed.as_ref().unwrap().soa.as_ref().unwrap();
        let mut members: Vec<String> = refresh
            .schedule
            .zones
            .keys()
            .map(Name::to_ascii_lower)
            .filter(|origin| origin != "catalog.test")
            .collect();
        members.sort();
        (soa.serial, members)
    };

    catalog_refreshed(
        &mut refresh,
        "catalog.test",
        2,
        &["b.test", "c.test", "d.test"],
    );
    assert_eq!(
        state(&refresh),
        (1, vec!["a.test".to_string(), "b.test".to_string()]),
        "자리가 모자란 목록은 하나도 적용하지 않고, 다음 확인에서 다시 받습니다"
    );
    assert_eq!(paid_by(&mut refresh, None), both);

    catalog_refreshed(&mut refresh, "catalog.test", 3, &["b.test", "c.test"]);
    assert_eq!(
        state(&refresh),
        (3, vec!["b.test".to_string(), "c.test".to_string()]),
        "빠진 구성원의 자리에 새 구성원이 들어갑니다"
    );
    catalog_refreshed(&mut refresh, "catalog.test", 4, &["c.test"]);
    assert_eq!(paid_by(&mut refresh, None), both / 2);
    catalog_refreshed(&mut refresh, "catalog.test", 5, &[]);
    assert_eq!(paid_by(&mut refresh, None), 0);
}

#[test]
/// A zone directory can start serving a name a member held. The member's entry stays until the
/// catalog drops it or the member expires, and neither may take the directory's zone along.
fn a_member_that_leaves_or_expires_keeps_the_zone_another_source_put_at_its_name() {
    let mut refresh = refresh_for(
        vec![catalog_entry("a.catalog.test", PRIMARY.parse().unwrap())],
        ZoneStore::new(),
        Duration::from_secs(1),
    );
    let store = refresh.store.clone();
    let zone = |origin: &str| soa_zone(origin, 1, [300, 60, 600]);
    catalog_refreshed(
        &mut refresh,
        "a.catalog.test",
        1,
        &["lapsed.test", "left.test"],
    );
    for origin in ["lapsed.test", "left.test"] {
        let transfer = SecondaryXferOutcome::Zone(Box::new(zone(origin)), SecondaryXferKind::Axfr);
        refreshed(&mut refresh, origin, Ok(transfer));
        let directory = zone(origin).with_source_name(Arc::from("zones_dir"));
        swap_zone(
            &store,
            &mut refresh.ledger.lock_recover().journals,
            directory,
        );
    }
    let from_directory = |origin: &str| {
        let zones = store.load();
        let zone = zones.zone_exact(&zone_name(origin));
        zone.and_then(Zone::source_name) == Some("zones_dir")
    };

    let lapsed = refresh.schedule.zones[&zone_name("lapsed.test")]
        .expires
        .unwrap();
    refresh.expire(lapsed + 1);
    assert!(
        from_directory("lapsed.test"),
        "만료한 구성원이 다른 원본이 그 이름에 둔 영역을 지웠습니다"
    );
    catalog_refreshed(&mut refresh, "a.catalog.test", 2, &[]);
    assert!(
        from_directory("left.test"),
        "카탈로그에서 빠진 구성원이 다른 원본이 그 이름에 둔 영역을 지웠습니다"
    );
}
