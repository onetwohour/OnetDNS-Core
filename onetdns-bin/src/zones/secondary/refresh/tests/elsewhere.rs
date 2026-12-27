//! A secondary zone whose name another source serves.

use super::*;

/// What the zones directory serves at `origin`, at a serial newer than its primary's.
fn elsewhere(origin: &str) -> Zone {
    soa_zone(origin, 9, [300, 60, 600]).with_source_name(Arc::from("zones_dir"))
}

/// The expiry and the last good check of `origin`.
fn tracked(refresh: &Refresh, origin: &str) -> (Option<u64>, Option<i64>) {
    let zone = &refresh.schedule.zones[&zone_name(origin)];
    (zone.expires, zone.refreshed)
}

#[test]
fn a_name_another_source_serves_is_not_asked_or_held() {
    let (_listener, _udp, primary) = tcp_udp_test_listeners();
    let mut refresh = refresh_for(
        vec![zone_entry("taken.test", primary)],
        ZoneStore::from_iter([elsewhere("taken.test")]),
        Duration::ZERO,
    );
    assert_eq!(
        tracked(&refresh, "taken.test"),
        (None, None),
        "다른 원본이 둔 영역으로 만료 시각을 잡았습니다"
    );
    refresh.start_due_probes(uptime().as_secs());
    assert_eq!(
        refresh.prober.len(),
        0,
        "다른 원본이 제공하는 이름을 primary에 물었습니다"
    );
    assert_eq!(
        tracked(&refresh, "taken.test"),
        (None, None),
        "묻지 않은 영역을 정상 확인으로 기록했습니다"
    );
}

#[test]
fn a_check_out_when_another_source_takes_the_name_does_not_read_its_serial() {
    let mut refresh = refresh_for(
        vec![zone_entry("raced.test", PRIMARY.parse().unwrap())],
        ZoneStore::new(),
        Duration::from_secs(1),
    );
    let mut job = take(&mut refresh, "raced.test");
    swap_zone(
        &refresh.store,
        &mut refresh.ledger.lock_recover().journals,
        elsewhere("raced.test"),
    );
    let held = refresh.sync(&mut job, &refresh.store.load()).is_some();
    assert_eq!(
        (held, job.current_serial),
        (false, None),
        "다른 원본의 시리얼을 이 영역이 받아 둔 시리얼로 썼습니다"
    );
}

#[test]
fn a_transfer_another_source_overtook_changes_neither_the_name_nor_the_cache_file() {
    let dir = ScratchDir::new();
    let path = dir.join("raced.zone");
    let mut entry = zone_entry("raced.test", PRIMARY.parse().unwrap());
    entry.file = Some(path.clone());
    let mut refresh = refresh_for(vec![entry], ZoneStore::new(), Duration::from_secs(1));
    let job = take(&mut refresh, "raced.test");
    swap_zone(
        &refresh.store,
        &mut refresh.ledger.lock_recover().journals,
        elsewhere("raced.test"),
    );
    let transfer = soa_zone("raced.test", 5, [300, 60, 600]);
    refresh.complete(
        job,
        Ok(SecondaryXferOutcome::Zone(
            Box::new(transfer),
            SecondaryXferKind::Axfr,
        )),
    );
    let source = refresh
        .store
        .load()
        .zone_exact(&zone_name("raced.test"))
        .and_then(|zone| zone.source_name().map(str::to_string));
    assert_eq!(
        source.as_deref(),
        Some("zones_dir"),
        "다른 원본이 둔 영역을 전송 결과로 바꿨습니다"
    );
    assert!(
        !path.exists(),
        "적용하지 않은 전송을 캐시 파일에 남겼습니다"
    );
    assert_eq!(
        tracked(&refresh, "raced.test"),
        (None, None),
        "적용하지 않은 전송을 정상 확인으로 기록했습니다"
    );
}
