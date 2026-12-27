//! How a check ends when its transfer does not move the zone forward.

use super::*;
use crate::zones::secondary::testing::xfr_record_server;

#[test]
/// A primary that went back between the check and the transfer, or that sends the whole zone after
/// refusing IXFR, does not take the zone back with it.
fn a_transfer_no_newer_than_the_copy_held_is_not_applied() {
    let primary = PRIMARY.parse().unwrap();
    let zones = onetdns_authority::ZoneStore::from_iter([transferred(soa_zone(
        "held.test",
        5,
        [300, 60, 86_400],
    ))]);
    let mut refresh = refresh_for(
        vec![
            zone_entry("held.test", primary),
            catalog_entry("catalog.test", primary),
        ],
        zones,
        Duration::from_secs(1),
    );
    let transfer = |serial| {
        let zone = soa_zone("held.test", serial, [300, 60, 86_400]);
        Ok(SecondaryXferOutcome::Zone(
            Box::new(zone),
            SecondaryXferKind::Axfr,
        ))
    };
    let held = |refresh: &Refresh| {
        let serial = refresh
            .store
            .load()
            .zone_exact(&zone_name("held.test"))
            .map(|zone| zone.soa().serial);
        let checked = refresh.schedule.zones[&zone_name("held.test")].refreshed;
        (serial, checked.is_some())
    };

    refreshed(&mut refresh, "held.test", transfer(4));
    assert_eq!(
        held(&refresh),
        (Some(5), false),
        "더 오래된 serial 은 실패한 확인입니다"
    );
    refreshed(&mut refresh, "held.test", transfer(5));
    assert_eq!(
        held(&refresh),
        (Some(5), true),
        "같은 serial 은 보유한 사본을 확인합니다"
    );
    refreshed(&mut refresh, "held.test", transfer(6));
    assert_eq!(held(&refresh), (Some(6), true));

    let listed =
        |refresh: &Refresh, member: &str| refresh.schedule.zones.contains_key(&zone_name(member));
    catalog_refreshed(&mut refresh, "catalog.test", 2, &["kept.test"]);
    for serial in [1, 2] {
        catalog_refreshed(&mut refresh, "catalog.test", serial, &["other.test"]);
        assert!(
            listed(&refresh, "kept.test") && !listed(&refresh, "other.test"),
            "serial {serial} 의 구성원 목록은 serial 2 를 적용한 목록을 바꾸지 않습니다"
        );
    }
}

#[test]
/// A cut-short SOA answer gives no serial; the transfer, over TCP, tells whether the zone moved.
fn a_check_without_the_primary_serial_goes_on_to_the_transfer() {
    let job = SecondaryRefreshJob {
        current_serial: Some(5),
        ..SecondaryRefreshJob::new(
            Arc::new(zone_entry("cut.test", PRIMARY.parse().unwrap())),
            false,
        )
    };
    assert!(secondary_needs_transfer(&job, None));
    assert!(!secondary_needs_transfer(&job, Some(5)));
}

#[test]
/// Changes that do not fit the copy held mean it drifted from the primary; the next transfer is a
/// full one.
fn changes_that_do_not_fit_the_copy_held_ask_for_a_full_transfer() {
    let timers = [300, 60, 86_400];
    let current = soa_zone("drift.test", 10, timers);
    let soa = |serial| {
        soa_zone("drift.test", serial, timers)
            .axfr_records()
            .remove(0)
    };
    let missing = onetdns_proto::Record::new(
        zone_name("gone.drift.test"),
        300,
        onetdns_proto::RData::A("192.0.2.99".parse().unwrap()),
    );
    let (address, server) = xfr_record_server(vec![soa(11), soa(10), missing, soa(11), soa(11)]);
    let (prepared, reservation) = prepared_xfr_io(address, build_ixfr_query(&current).unwrap());
    let outcome = run_prepared_secondary_transfer(
        &zone_entry("drift.test", address),
        Some(&current),
        Some(11),
        &Default::default(),
        prepared,
        reservation,
    )
    .unwrap();
    server.join().unwrap();
    assert!(matches!(
        outcome,
        SecondaryXferOutcome::NeedsFullTransfer {
            remote_serial: Some(11),
            diverged: true
        }
    ));

    let mut refresh = refresh_for(
        vec![zone_entry("drift.test", PRIMARY.parse().unwrap())],
        onetdns_authority::ZoneStore::from_iter([transferred(current)]),
        Duration::from_secs(1),
    );
    refreshed(&mut refresh, "drift.test", Ok(outcome));
    let (job, remote_serial) = refresh.schedule.pop_waiting(true).unwrap();
    assert!(
        job.force_axfr && remote_serial == Some(11),
        "다음 전송은 같은 serial 을 노리는 AXFR 입니다"
    );
}
