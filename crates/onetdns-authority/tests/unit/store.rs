use super::*;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use onetdns_proto::RData;

use crate::parse::parse_zone;
use crate::testing::{n, zone};

fn tiny(origin: &str, serial: u32) -> Zone {
    parse_zone(
        &format!(
            "$ORIGIN {origin}.\n@ 60 IN SOA ns hostmaster {serial} 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\n"
        ),
        origin,
    )
    .unwrap()
}

#[test]
/// A DS RRset sits on the parent side of the cut, so the parent answers it although the child
/// zone holds the name.
fn ds_at_a_child_apex_is_answered_by_the_parent() {
    let parent = parse_zone(
        "$ORIGIN example.\n@ 60 IN SOA ns hostmaster 1 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\nchild 60 IN NS ns.child\nns.child 60 IN A 192.0.2.2\nchild 60 IN TYPE43 \\# 4 000d0200\n",
        "example",
    )
    .unwrap();
    let child = tiny("child.example", 1);
    let apex = n("child.example");
    let answered = |store: &ZoneStore, qtype| {
        let response = store.query(&apex, qtype).unwrap();
        response
            .answers
            .iter()
            .map(|record| record.rtype)
            .collect::<Vec<_>>()
    };
    let both = ZoneStore::from_iter([parent, child.clone()]);
    assert_eq!(
        answered(&both, RecordType::DS),
        [RecordType::DS],
        "부모가 가진 DS 대신 자식 존이 답했습니다"
    );
    assert_eq!(answered(&both, RecordType::SOA), [RecordType::SOA]);
    let alone = ZoneStore::from_iter([child]);
    assert!(
        answered(&alone, RecordType::DS).is_empty(),
        "부모 존이 없으면 자식 존이 DS 가 없다고 답해야 합니다"
    );
}

fn listed(store: &ZoneStore) -> Vec<(String, u32)> {
    let mut listed: Vec<(String, u32)> = store
        .zones()
        .map(|zone| (zone.origin().to_ascii_lower(), zone.soa().serial))
        .collect();
    listed.sort();
    listed
}

fn assert_source_bytes_match(store: &ZoneStore, round: u32) {
    let mut tallied: HashMap<&str, usize> = HashMap::new();
    for zone in store.zones() {
        *tallied.entry(zone.source_name().unwrap()).or_default() += zone.footprint();
    }
    assert_eq!(
        store.source_bytes.0.len(),
        tallied.len(),
        "{round}회차: 영역이 남지 않은 원본이 합계에 남았습니다"
    );
    for (source, bytes) in tallied {
        assert_eq!(
            store.source_bytes(source),
            bytes,
            "{round}회차: {source} 원본의 영역 크기"
        );
    }
}

#[test]
fn store_matches_most_specific_zone() {
    let store = ZoneStore::from_iter([
        zone(),
        parse_zone(
            "$ORIGIN sub.example.com.\n@ 60 IN SOA ns hostmaster 1 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\n",
            "sub.example.com",
        )
        .unwrap(),
    ]);
    assert!(store.zone_for(&n("www.example.com")).is_some());
    assert!(store
        .zone_for(&n("host.deep.sub.example.com"))
        .unwrap()
        .origin()
        .eq_ignore_case(&n("sub.example.com")));
    assert!(store.zone_for(&n("other.test")).is_none());
    assert!(store.query(&n("www.example.com"), RecordType::A).is_some());
    assert!(store
        .zone_exact(&n("SUB.Example.COM"))
        .unwrap()
        .origin()
        .eq_ignore_case(&n("sub.example.com")));
    assert!(store.zone_exact(&n("host.sub.example.com")).is_none());
    assert_eq!(store.len(), 2);
}

#[test]
/// Lookups try only the depths some origin has. A depth that gains a zone must be tried again,
/// one that loses its last zone must stop answering, and the deepest zone must still win.
fn lookups_follow_origin_depths_as_zones_come_and_go() {
    let root = parse_zone(
        "$TTL 60\n. IN SOA ns.root. host.root. 1 60 60 3600 60\n. IN NS ns.root.\nns.root. IN A 192.0.2.1\n",
        ".",
    )
    .unwrap();
    let owner = |store: &ZoneStore, name: &str| {
        store
            .zone_for(&n(name))
            .map(|zone| zone.origin().to_string())
    };
    let store = ZoneStore::from_iter([tiny("test", 1)]);
    assert_eq!(owner(&store, "www.a.b.TEST").as_deref(), Some("test."));
    assert_eq!(owner(&store, "example"), None);

    let deeper = store.with_changes(&[], vec![tiny("a.b.test", 1)]);
    assert_eq!(owner(&deeper, "www.A.b.test").as_deref(), Some("a.b.test."));
    assert_eq!(owner(&deeper, "a.b.test").as_deref(), Some("a.b.test."));
    assert_eq!(owner(&deeper, "b.test").as_deref(), Some("test."));

    let without_parent = deeper.with_changes(&[n("test")], Vec::new());
    assert_eq!(
        owner(&without_parent, "www.a.b.test").as_deref(),
        Some("a.b.test.")
    );
    assert_eq!(owner(&without_parent, "www.b.test"), None);

    let with_root = without_parent.with_changes(&[], vec![root]);
    assert_eq!(owner(&with_root, "www.b.test").as_deref(), Some("."));
    assert_eq!(
        owner(&with_root, "www.a.b.test").as_deref(),
        Some("a.b.test.")
    );

    let emptied = with_root.with_changes(&[n("a.b.test"), n(".")], Vec::new());
    assert_eq!(owner(&emptied, "www.a.b.test"), None);
}

#[test]
fn store_replaces_duplicate_zone_origin() {
    let make = |address: &str| {
        parse_zone(
            &format!(
                "$ORIGIN duplicate.test.\n@ 60 IN SOA ns hostmaster 1 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\nwww 60 IN A {address}\n"
            ),
            "duplicate.test",
        )
        .unwrap()
    };
    let store = ZoneStore::from_iter([make("192.0.2.2"), make("192.0.2.3")]);
    assert_eq!(store.len(), 1);
    let response = store
        .query(&n("www.duplicate.test"), RecordType::A)
        .unwrap();
    assert!(matches!(
        response.answers[0].rdata,
        RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 3)
    ));
}

#[test]
fn changes_remove_replace_and_add_by_origin() {
    let store = ZoneStore::from_iter(
        ["a.test", "b.test", "c.test", "d.test"].map(|origin| tiny(origin, 1)),
    );
    let next = store.with_changes(
        &[n("B.test"), n("absent.test")],
        vec![tiny("C.TEST", 2), tiny("e.test", 1)],
    );
    assert_eq!(
        listed(&next),
        [("a.test", 1), ("c.test", 2), ("d.test", 1), ("e.test", 1)]
            .map(|(origin, serial)| (origin.to_string(), serial))
    );
    assert_eq!(next.len(), 4);
    assert!(next.zone_exact(&n("b.test")).is_none());
    assert!(
        next.zone_exact(&n("a.test"))
            .unwrap()
            .same_build(store.zone_exact(&n("a.test")).unwrap()),
        "바뀌지 않은 영역이 다시 만들어졌다"
    );
    assert_eq!(listed(&store).len(), 4, "원래 저장소가 바뀌었다");
    assert!(
        store.zone_exact(&n("b.test")).is_some(),
        "원래 저장소가 바뀌었다"
    );
}

#[test]
fn a_change_rebuilds_only_the_shard_it_lands_in() {
    let store = ZoneStore::from_iter((0..1000).map(|index| tiny(&format!("z{index}.test"), 1)));
    assert_eq!(
        store.shards.len(),
        32,
        "1000개를 덮는 제곱 중 가장 작은 2의 거듭제곱이어야 합니다"
    );
    let replaced = store.with_changes(&[], vec![tiny("z7.test", 2)]);
    let removed = store.with_changes(&[n("z8.test")], Vec::new());
    for next in [&replaced, &removed] {
        let rebuilt = store
            .shards
            .iter()
            .zip(next.shards.iter())
            .filter(|(before, after)| !Arc::ptr_eq(before, after))
            .count();
        assert_eq!(rebuilt, 1, "바꾼 영역이 든 샤드만 새로 지어야 합니다");
    }
    assert_eq!(replaced.zone_exact(&n("z7.test")).unwrap().soa().serial, 2);
    assert_eq!(replaced.len(), 1000);
    assert!(removed.zone_exact(&n("z8.test")).is_none());
    assert_eq!(removed.len(), 999);
}

#[test]
fn changes_agree_with_a_plain_map_as_the_store_grows_and_shrinks() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };
    const NAMES: u64 = 500;
    let mut store = ZoneStore::new();
    let mut expected = BTreeMap::new();
    let mut largest = 0;
    let mut origins_by_id = HashMap::from([(store.origin_set_id(), Vec::new())]);
    let mut kept_rounds = 0;
    for round in 0..300u32 {
        let mut remove = Vec::new();
        let mut add = Vec::new();
        for _ in 0..random(8) + 1 {
            let origin = format!("z{}.test", random(NAMES));
            // Removals are rare in the first half and common in the second, so the store grows
            // past a shard boundary and then shrinks back below it.
            if random(if round < 150 { 8 } else { 4 }) < if round < 150 { 1 } else { 3 } {
                remove.push(origin);
            } else {
                add.push((origin, round));
            }
        }
        let id_before = store.origin_set_id();
        let origins_before: Vec<String> = expected.keys().cloned().collect();
        for origin in &remove {
            expected.remove(origin);
        }
        for (origin, serial) in &add {
            expected.insert(origin.clone(), *serial);
        }
        store = store.with_changes(
            &remove
                .iter()
                .map(|origin| n(&origin.to_ascii_uppercase()))
                .collect::<Vec<_>>(),
            add.iter()
                .map(|(origin, serial)| {
                    tiny(origin, *serial).with_source_name(format!("s{}", serial % 3).into())
                })
                .collect(),
        );
        largest = largest.max(store.len());
        assert_source_bytes_match(&store, round);

        let listed_expected: Vec<(String, u32)> = expected
            .iter()
            .map(|(origin, serial)| (origin.clone(), *serial))
            .collect();
        assert_eq!(listed(&store), listed_expected, "{round}회차의 영역 목록");
        assert_eq!(store.len(), expected.len());
        let origins: Vec<String> = expected.keys().cloned().collect();
        let moved = store.origin_set_id() != id_before;
        assert_eq!(
            moved,
            origins != origins_before,
            "{round}회차: 식별자는 영역 이름이 들고 날 때만 바뀌어야 합니다"
        );
        kept_rounds += usize::from(!moved);
        let named = origins_by_id
            .entry(store.origin_set_id())
            .or_insert_with(|| origins.clone());
        assert_eq!(
            *named, origins,
            "{round}회차: 같은 식별자가 다른 영역 이름 집합을 가리킵니다"
        );
        for index in 0..NAMES {
            let origin = format!("z{index}.test");
            let found = store
                .zone_for(&n(&format!("www.Z{index}.TEST")))
                .map(|zone| zone.soa().serial);
            assert_eq!(
                found,
                expected.get(&origin).copied(),
                "{round}회차의 {origin}"
            );
        }
    }
    assert!(
        largest > 256 && store.len() < 256,
        "저장소가 샤드 수가 바뀌는 크기를 넘나들어야 합니다: {largest}, {}",
        store.len()
    );
    assert_eq!(
        store.shards.len(),
        shard_count(largest),
        "샤드 수는 가장 컸던 크기를 따라 늘고 줄지 않아야 합니다"
    );
    assert!(
        kept_rounds > 0,
        "영역을 바꾸기만 한 회차가 없어 식별자를 지키는 경우를 시험하지 못했습니다"
    );
}

#[test]
/// The published catalog is rebuilt when this ID moves, so an ID that stays while origins come
/// or go leaves it stale, and so does one a store built apart happens to share.
fn the_origin_set_id_moves_only_when_origins_come_or_go() {
    let store = ZoneStore::from_iter([tiny("a.test", 1), tiny("b.test", 1)]);
    let id = store.origin_set_id();
    assert_eq!(
        store
            .with_changes(&[n("absent.test")], vec![tiny("A.TEST", 2)])
            .origin_set_id(),
        id,
        "영역을 바꾸기만 했는데 식별자가 바뀌었습니다"
    );
    assert_ne!(
        store
            .with_changes(&[n("a.test")], vec![tiny("c.test", 1)])
            .origin_set_id(),
        id,
        "영역 하나를 빼고 하나를 더했는데 식별자가 그대로입니다"
    );
    let emptied = store.with_changes(&[n("a.test"), n("b.test")], Vec::new());
    assert_ne!(emptied.origin_set_id(), id);
    assert_eq!(
        emptied
            .with_changes(&[n("a.test")], Vec::new())
            .origin_set_id(),
        emptied.origin_set_id(),
        "빈 저장소에서 아무것도 빼지 않았는데 식별자가 바뀌었습니다"
    );
    assert_ne!(
        ZoneStore::from_iter([tiny("c.test", 1)]).origin_set_id(),
        id,
        "따로 만든 저장소가 다른 영역으로 같은 식별자를 가졌습니다"
    );
}

#[test]
fn placement_differs_per_store() {
    let zones: Vec<Zone> = (0..256)
        .map(|index| tiny(&format!("z{index}.test"), 1))
        .collect();
    let first = ZoneStore::from_iter(zones.clone());
    let second = ZoneStore::from_iter(zones);
    let moved = (0..256)
        .filter(|index| {
            let key = n(&format!("z{index}.test")).canonical_key();
            let shard = |store: &ZoneStore| {
                shard_index(owner_hash(&store.hasher, &key), store.shards.len())
            };
            shard(&first) != shard(&second)
        })
        .count();
    assert!(
        moved > 128,
        "샤드 배치가 저장소마다 달라야 이름을 골라 한 샤드에 몰 수 없습니다: {moved}"
    );
}
