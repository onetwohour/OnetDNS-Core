use super::*;
use crate::zones::testing::catalog_zone;
use crate::zones::testing::{serving, tiny_zone};
use onetdns_core::test_scratch::ScratchDir;

fn n(text: &str) -> Name {
    Name::from_str(text).unwrap()
}

/// In the order `catalog_members` promises.
fn sorted(texts: &[&str]) -> Vec<Name> {
    let mut names: Vec<Name> = texts.iter().map(|text| n(text)).collect();
    names.sort();
    names
}

fn ptr(owner: &str, target: &str) -> Record {
    Record::new(n(owner), 0, RData::Ptr(n(target)))
}

fn txt(owner: &str, strings: &[&[u8]]) -> Record {
    let strings = strings.iter().map(|string| string.to_vec()).collect();
    Record::new(n(owner), 0, RData::Txt(strings))
}

#[test]
/// Values earlier releases published; a consumer resets every member whose ID changes.
fn catalog_member_ids_are_pinned() {
    assert_eq!(catalog_member_id(&n("example.com.")), "m48f6f9c480b4e2ac");
    assert_eq!(catalog_member_id(&n("Example.COM")), "m48f6f9c480b4e2ac");
    assert_eq!(catalog_member_id(&n("a.example.")), "m510e234a2f16be7d");
    assert_eq!(catalog_member_id(&n("b.test.")), "mf13a2f9fee1ce3c8");
    assert_eq!(
        catalog_member_id(&n("zone-1.internal.")),
        "m102f777cd2f94aad"
    );
}

#[test]
/// A label holding a dot makes a different zone; read as text, it would bring in the other one.
fn catalog_producer_consumer_roundtrip() {
    let origin = n("catalog.example");
    let members = sorted(&["a.example", "b.test", r"a\.b.test", "a.b.test"]);
    let zone =
        onetdns_authority::Zone::from_records(catalog_records(&origin, &members).unwrap()).unwrap();
    let recs = zone.axfr_records();
    assert_eq!(catalog_members(&recs, &origin), Ok(members));

    assert!(recs.iter().any(|r| {
        r.name.to_ascii_lower() == "version.catalog.example"
            && matches!(&r.rdata, RData::Txt(t) if t == &vec![b"2".to_vec()])
    }));
}

#[test]
/// A zone named like the catalog is not its own member.
fn the_published_catalog_lists_every_other_zone() {
    let store = ["b.test", "a.test", "catalog.test"]
        .into_iter()
        .map(|origin| tiny_zone(origin, 1))
        .collect();
    let serials = CatalogSerials::beside(None);
    let catalog = catalog_zone(&store, &n("Catalog.Test."), &serials, 1_700_000_000).unwrap();
    assert_eq!(
        catalog_members(&catalog.axfr_records(), &n("catalog.test")),
        Ok(sorted(&["a.test", "b.test"]))
    );
}

fn published_serial(
    store: &onetdns_authority::ZoneStore,
    serials: &CatalogSerials,
    now: u64,
) -> u32 {
    catalog_zone(store, &n("catalog.test"), serials, now)
        .unwrap()
        .soa()
        .serial
}

#[test]
fn the_catalog_serial_rises_only_when_the_members_change() {
    const T: u64 = 1_700_000_000;
    let serials = CatalogSerials::beside(None);
    let mut store =
        onetdns_authority::ZoneStore::from_iter([tiny_zone("b.test", 1), tiny_zone("a.test", 1)]);
    assert_eq!(published_serial(&store, &serials, T), T as u32);

    store = store.with_changes(&[], vec![tiny_zone("a.test", 2)]);
    assert_eq!(
        published_serial(&store, &serials, T + 500),
        T as u32,
        "구성원이 그대로인데 serial 이 바뀌었습니다"
    );
    let reordered =
        onetdns_authority::ZoneStore::from_iter([tiny_zone("a.test", 1), tiny_zone("b.test", 1)]);
    assert_eq!(
        published_serial(&reordered, &serials, T + 600),
        T as u32,
        "영역이 들어온 순서만 달라도 serial 이 바뀌었습니다"
    );

    store = store.with_changes(&[], vec![tiny_zone("c.test", 1)]);
    assert_eq!(
        published_serial(&store, &serials, T),
        T as u32 + 1,
        "같은 초에 바뀐 목록이 serial 을 올리지 않았습니다"
    );
    store = store.with_changes(&[], vec![tiny_zone("d.test", 1)]);
    assert_eq!(
        published_serial(&store, &serials, T - 3600),
        T as u32 + 2,
        "시계가 뒤로 가자 serial 이 줄었습니다"
    );
    store = store.with_changes(&[], vec![tiny_zone("e.test", 1)]);
    assert_eq!(published_serial(&store, &serials, T + 900), T as u32 + 900);
}

#[test]
/// A config apply builds the catalog of the new config and may then fail. A serial spent on it
/// would have consumers transfer the old catalog again once it is built next.
fn a_catalog_that_is_not_served_takes_no_serial() {
    const T: u64 = 1_700_000_000;
    let dir = ScratchDir::new();
    let serials = CatalogSerials::beside(Some(&dir.join("OnetDNS.toml")));
    let state = || std::fs::read_to_string(dir.join("OnetDNS.toml.catalog.state")).unwrap();
    let store = onetdns_authority::ZoneStore::from_iter([tiny_zone("a.test", 1)]);
    assert_eq!(published_serial(&store, &serials, T), T as u32);
    let saved = state();

    let next = store.with_changes(&[], vec![tiny_zone("b.test", 1)]);
    let (built, _) = build_catalog(&next, &n("catalog.test"), &serials, T + 500).unwrap();
    assert_eq!(built.soa().serial, T as u32 + 500);
    assert_eq!(
        state(),
        saved,
        "제공하지 않은 카탈로그의 serial 을 저장했습니다"
    );
    assert_eq!(
        published_serial(&store, &serials, T + 900),
        T as u32,
        "제공하지 않은 카탈로그가 serial 을 썼습니다"
    );
}

#[test]
fn a_restart_continues_from_the_saved_catalog_serial() {
    let scratch = ScratchDir::new();
    const T: u64 = 1_700_000_000;
    let dir = scratch.join("catalog-serial");
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("OnetDNS.toml");
    let state = dir.join("OnetDNS.toml.catalog.state");
    // Each run opens the saved serial afresh, as a restart does.
    let restarted = |store: &onetdns_authority::ZoneStore, now| {
        published_serial(store, &CatalogSerials::beside(Some(&config)), now)
    };
    let mut store = onetdns_authority::ZoneStore::from_iter([tiny_zone("a.test", 1)]);
    assert_eq!(restarted(&store, T), T as u32);
    assert_eq!(
        restarted(&store, T + 500),
        T as u32,
        "재시작한 뒤 같은 목록의 serial 이 바뀌었습니다"
    );
    store = store.with_changes(&[], vec![tiny_zone("b.test", 1)]);
    assert_eq!(
        restarted(&store, 0),
        T as u32 + 1,
        "시계가 1970년에서 시작하자 serial 이 줄었습니다"
    );

    std::fs::write(&state, "not a serial\n").unwrap();
    assert_eq!(
        restarted(&store, T + 900),
        T as u32 + 900,
        "읽을 수 없는 상태 파일은 시계를 따라야 합니다"
    );
}

#[test]
/// A serial whose save failed is saved once the disk takes it again, though the catalog stays
/// the same, so a restart whose clock went back still issues one above it.
fn a_catalog_serial_that_could_not_be_saved_is_saved_later() {
    const T: u64 = 1_700_000_000;
    let scratch = ScratchDir::new();
    let store = onetdns_authority::ZoneStore::from_iter([tiny_zone("a.test", 1)]);
    let check = |name: &str, retry: &dyn Fn(&CatalogSerials)| {
        let dir = scratch.join(name);
        let config = dir.join("OnetDNS.toml");
        let serials = CatalogSerials::beside(Some(&config));
        assert_eq!(published_serial(&store, &serials, T), T as u32);
        std::fs::create_dir(&dir).unwrap();
        retry(&serials);
        let next = store.with_changes(&[], vec![tiny_zone("b.test", 1)]);
        assert_eq!(
            published_serial(&next, &CatalogSerials::beside(Some(&config)), T - 3600),
            T as u32 + 1,
            "{name}: 저장하지 못했던 serial 을 나중에도 저장하지 않았습니다"
        );
    };
    check("same-list", &|serials| {
        assert_eq!(published_serial(&store, serials, T + 60), T as u32);
    });
    check("each-second", &|serials| serials.save_pending());
}

fn publisher(zones: &ZoneState) -> CatalogPublisher {
    CatalogPublisher {
        zones: zones.clone(),
        origin: n("catalog.test"),
        seen: None,
    }
}

/// The members and serial of the catalog `zones` serves.
fn served(zones: &ZoneState) -> (Vec<Name>, u32) {
    let store = zones.store.load();
    let catalog = store.zone_exact(&n("catalog.test")).unwrap();
    let members = catalog_members(&catalog.axfr_records(), catalog.origin()).unwrap();
    (members, catalog.soa().serial)
}

#[test]
/// Zones also arrive and leave while serving, through source watchers, transfers and followed
/// catalogs; a catalog built only with the store would list them after the next config change.
fn the_publisher_follows_zones_that_come_and_go() {
    let serials = CatalogSerials::beside(None);
    let only_a = onetdns_authority::ZoneStore::from_iter([tiny_zone("a.test", 1)]);
    let stale = catalog_zone(&only_a, &n("catalog.test"), &serials, 1_700_000_000).unwrap();
    let stale_serial = stale.soa().serial;
    let zones = serving(
        [tiny_zone("a.test", 1), tiny_zone("b.test", 1), stale]
            .into_iter()
            .collect(),
        serials,
    );
    let mut publisher = publisher(&zones);

    publisher.check();
    let (members, serial) = served(&zones);
    assert_eq!(members, sorted(&["a.test", "b.test"]));
    assert!(
        serial_gt(serial, stale_serial),
        "serial 이 오르지 않았습니다"
    );
    assert_eq!(
        zones.notify.queued(),
        [("catalog.test".to_string(), serial)]
    );
    let store = zones.store.load();
    let catalog = store.zone_exact(&n("catalog.test")).unwrap();
    let ixfr = zones
        .ledger
        .lock_recover()
        .journals
        .get(&n("catalog.test").canonical_key())
        .and_then(|journal| journal.ixfr_records(stale_serial, catalog.soa_record()));
    let node = format!("{}.zones.catalog.test", catalog_member_id(&n("b.test")));
    assert!(
        ixfr.is_some_and(|mut records| records.any(|record| record == ptr(&node, "b.test"))),
        "옛 serial 에서 받을 IXFR 차분이 없습니다"
    );

    crate::zones::remove_zones(
        &zones.store,
        &mut zones.ledger.lock_recover(),
        &zones.notify,
        &[n("b.test")],
    );
    publisher.check();
    let (members, after_removal) = served(&zones);
    assert_eq!(members, sorted(&["a.test"]));
    assert!(
        serial_gt(after_removal, serial),
        "serial 이 오르지 않았습니다"
    );
    assert_eq!(
        zones.notify.queued(),
        [("catalog.test".to_string(), after_removal)]
    );
}

#[test]
/// A zone a source or transfer put at the catalog's name is not this server's to replace, and a
/// catalog a config rebuild published meanwhile is newer than the store this build started from.
fn the_publisher_replaces_only_its_own_current_catalog() {
    let foreign = serving(
        [tiny_zone("a.test", 1), tiny_zone("catalog.test", 1)]
            .into_iter()
            .collect(),
        CatalogSerials::beside(None),
    );
    publisher(&foreign).check();
    let store = foreign.store.load();
    let held = store.zone_exact(&n("catalog.test")).unwrap();
    assert!(
        !is_published(held) && held.soa().serial == 1,
        "다른 곳에서 온 영역을 카탈로그로 바꿨습니다"
    );
    assert!(foreign.notify.queued().is_empty());

    let serials = CatalogSerials::beside(None);
    let only_a = onetdns_authority::ZoneStore::from_iter([tiny_zone("a.test", 1)]);
    let stale = catalog_zone(&only_a, &n("catalog.test"), &serials, 1_700_000_000).unwrap();
    let zones = serving(
        [tiny_zone("a.test", 1), tiny_zone("b.test", 1), stale]
            .into_iter()
            .collect(),
        serials,
    );
    let started_from = zones.store.load();
    let rebuilt = only_a.with_changes(&[], vec![tiny_zone("c.test", 1)]);
    let rebuilt = catalog_zone(
        &rebuilt,
        &n("catalog.test"),
        &zones.catalog_serials,
        1_700_000_100,
    )
    .unwrap();
    let swap = |zone| {
        crate::zones::swap_zone(
            &zones.store,
            &mut zones.ledger.lock_recover().journals,
            zone,
        )
    };
    swap(rebuilt);
    let after_rebuild = zones.store.load();

    publisher(&zones).republish(&started_from);
    assert!(
        std::ptr::eq(
            zones.store.load().zone_exact(&n("catalog.test")).unwrap(),
            after_rebuild.zone_exact(&n("catalog.test")).unwrap()
        ),
        "그사이 새로 게시된 카탈로그를 옛 저장소로 만든 카탈로그로 덮었습니다"
    );
    assert!(zones.notify.queued().is_empty());
}

#[test]
/// Building the catalog sorts every origin, so a check that finds the same origins must not
/// build it again.
fn the_publisher_rebuilds_only_after_origins_move() {
    let serials = CatalogSerials::beside(None);
    let only_a = onetdns_authority::ZoneStore::from_iter([tiny_zone("a.test", 1)]);
    let stale = catalog_zone(&only_a, &n("catalog.test"), &serials, 1_700_000_000).unwrap();
    let stale_serial = stale.soa().serial;
    let both = only_a.with_changes(&[], vec![tiny_zone("b.test", 1)]);
    let current = catalog_zone(&both, &n("catalog.test"), &serials, 1_700_000_000).unwrap();
    let zones = serving(
        [tiny_zone("a.test", 1), tiny_zone("b.test", 1), current]
            .into_iter()
            .collect(),
        serials,
    );
    let mut publisher = publisher(&zones);
    publisher.check();
    assert!(
        zones.notify.queued().is_empty(),
        "구성원이 그대로인데 카탈로그를 다시 게시했습니다"
    );

    crate::zones::swap_zone(
        &zones.store,
        &mut zones.ledger.lock_recover().journals,
        stale,
    );
    publisher.check();
    assert_eq!(
        served(&zones).1,
        stale_serial,
        "영역 이름 집합이 그대로인데 카탈로그를 다시 만들었습니다"
    );
}

#[test]
fn catalog_members_extracts_ptr_under_zones() {
    let recs = vec![
        txt("version.catalog.example", &[b"2"]),
        ptr("a1.zones.catalog.example", "Alpha.TEST"),
        ptr("b2.zones.catalog.example", "beta.test"),
        ptr("other.catalog.example", "nope.test"),
        ptr("evilzones.catalog.example", "suffix-bypass.test"),
        ptr("zones.catalog.example", "not-a-node.test"),
        ptr("coo.a1.zones.catalog.example", "next.catalog.test"),
    ];
    assert_eq!(
        catalog_members(&recs, &n("CATALOG.EXAMPLE.")),
        Ok(sorted(&["alpha.test", "beta.test"]))
    );
}

#[test]
/// RFC 9432 forbids using such a catalog; picking one of the PTRs would guess at the zone.
fn a_member_node_with_two_ptrs_breaks_the_catalog() {
    let recs = vec![
        txt("version.catalog.example", &[b"2"]),
        ptr("a1.zones.catalog.example", "alpha.test"),
        ptr("A1.zones.catalog.example", "other.test"),
    ];
    assert!(catalog_members(&recs, &n("catalog.example")).is_err());
}

#[test]
/// RFC 9432 forbids using a catalog whose schema the consumer does not know; read as version 2,
/// another schema could configure zones its producer never meant to list.
fn a_catalog_needs_exactly_one_version_this_server_reads() {
    let members = |versions: Vec<Record>| {
        let mut recs = versions;
        recs.push(ptr("a1.zones.catalog.example", "alpha.test"));
        catalog_members(&recs, &n("catalog.example"))
    };
    let listed = Ok(sorted(&["alpha.test"]));
    assert_eq!(
        members(vec![txt("version.catalog.example", &[b"2"])]),
        listed
    );
    assert_eq!(
        members(vec![txt("VERSION.Catalog.Example", &[b"1"])]),
        listed,
        "BIND 9.11 의 버전 1 카탈로그를 받지 않았습니다"
    );
    assert_eq!(
        members(vec![
            txt("version.catalog.example", &[b"2"]),
            txt("version.catalog.example", &[b"2"]),
        ]),
        listed,
        "전송에서 되풀이된 같은 레코드를 둘로 셌습니다"
    );

    for (versions, why) in [
        (vec![], "버전이 없는"),
        (
            vec![txt("version.catalog.example", &[b"3"])],
            "모르는 버전의",
        ),
        (
            vec![txt("version.catalog.example", &[b"2", b"1"])],
            "문자열이 둘인 버전의",
        ),
        (
            vec![
                txt("version.catalog.example", &[b"1"]),
                txt("version.catalog.example", &[b"2"]),
            ],
            "버전이 둘인",
        ),
        (
            vec![
                txt("release.catalog.example", &[b"2"]),
                txt("version.a1.zones.catalog.example", &[b"2"]),
            ],
            "다른 이름에만 버전이 있는",
        ),
    ] {
        assert!(members(versions).is_err(), "{why} 카탈로그를 썼습니다");
    }
}
