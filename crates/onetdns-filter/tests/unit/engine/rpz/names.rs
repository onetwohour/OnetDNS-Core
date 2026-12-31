use onetdns_core::{BlockResponse, FilterVerdict, MatchStage, RewriteTarget};
use onetdns_proto::{RData, RecordType};

use super::{RpzAction, RpzNames};
use crate::engine::domain_set::DomainSet;
use crate::engine::testing::{client, count, engine_with, name, rpz_parts, rule_hits};
use crate::engine::{BlockEngine, LocalZoneAction};
use crate::names::NameMap;

fn judged(engine: &BlockEngine, asked: &str) -> String {
    let explained = engine.explain(&name(asked), RecordType::A, &client());
    format!(
        "{:?} {:?} {}",
        explained.verdict,
        explained.stage,
        explained.matched.as_deref().unwrap_or("-")
    )
}

fn records(text: &[&str]) -> FilterVerdict {
    let records = text
        .iter()
        .map(|ip| match ip.parse::<std::net::IpAddr>().unwrap() {
            std::net::IpAddr::V4(v4) => RData::A(v4),
            std::net::IpAddr::V6(v6) => RData::Aaaa(v6),
        })
        .collect();
    FilterVerdict::Rewrite(RewriteTarget::Records(records))
}

#[test]
fn a_wildcard_owner_covers_only_the_names_under_it() {
    let engine = engine_with(rpz_parts(&["*.wild.test CNAME .\n"]));
    assert_eq!(judged(&engine, "wild.test."), "Allow DefaultAllow -");
    assert_eq!(
        judged(&engine, "a.wild.test."),
        "Block(NxDomain) Block wild.test"
    );
    assert_eq!(
        judged(&engine, "b.a.wild.test."),
        "Block(NxDomain) Block wild.test"
    );
}

#[test]
fn the_root_wildcard_is_the_farthest_wildcard() {
    let engine = engine_with(rpz_parts(&["* CNAME .
*.near.test CNAME rpz-passthru.
exact.test CNAME *.
"]))
    .with_hit_tracking(true);
    for (asked, expected) in [
        ("com.", "Block(NxDomain) Block *"),
        ("a.b.test.", "Block(NxDomain) Block *"),
        ("near.test.", "Block(NxDomain) Block *"),
        ("x.near.test.", "Allow Allow near.test"),
        ("exact.test.", "Block(NoData) NoData exact.test"),
        (".", "Allow DefaultAllow -"),
    ] {
        assert_eq!(judged(&engine, asked), expected, "{asked}");
    }
    for asked in ["com.", "a.b.test.", "x.near.test."] {
        count(&engine, asked, client());
    }
    assert_eq!(
        rule_hits(&engine),
        vec![("*".to_string(), 2), ("near.test".to_string(), 1)]
    );
    let inline = engine
        .source_stats()
        .into_iter()
        .find(|stat| stat.source.is_none())
        .expect("RPZ 트리거는 목록이 없는 규칙으로 세어야 합니다");
    assert_eq!((inline.rules, inline.hits), (3, 3));
    assert_eq!((engine.block_count(), engine.allow_count()), (2, 1));
}

#[test]
fn an_owner_beats_a_wildcard_above_it() {
    let engine = engine_with(rpz_parts(&["example.test CNAME .
*.example.test CNAME rpz-passthru.
*.rw.test A 192.0.2.1
www.rw.test CNAME rpz-passthru.
*.open.test CNAME rpz-passthru.
bad.open.test CNAME .
"]));
    for (asked, expected) in [
        ("example.test.", "Block(NxDomain) Block example.test"),
        ("www.example.test.", "Allow Allow example.test"),
        ("www.rw.test.", "Allow Allow www.rw.test"),
        ("bad.open.test.", "Block(NxDomain) Block bad.open.test"),
        ("ok.open.test.", "Allow Allow open.test"),
    ] {
        assert_eq!(judged(&engine, asked), expected, "{asked}");
    }
    assert!(matches!(
        engine.verdict(&name("a.rw.test."), RecordType::A, &client()),
        FilterVerdict::Rewrite(_)
    ));
}

#[test]
fn the_nearest_wildcard_wins() {
    let engine = engine_with(rpz_parts(&["*.near.test CNAME rpz-passthru.
*.sub.near.test CNAME .
*.far.test CNAME .
*.sub.far.test CNAME rpz-passthru.
"]));
    for (asked, expected) in [
        ("x.sub.near.test.", "Block(NxDomain) Block sub.near.test"),
        ("sub.near.test.", "Allow Allow near.test"),
        ("x.other.near.test.", "Allow Allow near.test"),
        ("x.sub.far.test.", "Allow Allow sub.far.test"),
        ("x.other.far.test.", "Block(NxDomain) Block far.test"),
    ] {
        assert_eq!(judged(&engine, asked), expected, "{asked}");
    }
}

#[test]
fn local_data_on_one_owner_is_one_answer() {
    let engine = engine_with(rpz_parts(&["host.test A 192.0.2.1
HOST.test. A 192.0.2.2
host.test AAAA 2001:db8::1
moved.test A 192.0.2.3
moved.test CNAME .
opened.test CNAME .
opened.test A 192.0.2.4
"]));
    let verdict = |asked: &str| {
        format!(
            "{:?}",
            engine.verdict(&name(asked), RecordType::A, &client())
        )
    };
    assert_eq!(
        verdict("host.test."),
        format!("{:?}", records(&["192.0.2.1", "192.0.2.2", "2001:db8::1"]))
    );
    assert_eq!(verdict("moved.test."), "Block(NxDomain)");
    assert_eq!(
        verdict("opened.test."),
        format!("{:?}", records(&["192.0.2.4"])),
        "같은 소유자 이름에서는 나중 트리거가 이겨야 합니다"
    );
}

#[test]
fn a_trigger_takes_the_stage_of_a_list_rule_with_the_same_answer() {
    let actions = [
        ("listed.test", FilterVerdict::Allow),
        ("kept.test", FilterVerdict::Block(BlockResponse::NxDomain)),
        ("important.test", FilterVerdict::Allow),
        ("nd.test", FilterVerdict::Block(BlockResponse::NoData)),
        ("quiet.test", FilterVerdict::Drop),
        ("refused.test", FilterVerdict::Block(BlockResponse::Refused)),
        (
            "blocked.test",
            FilterVerdict::Block(BlockResponse::NxDomain),
        ),
    ];
    let owners = actions.iter().zip(0..).map(|((owner, _), at)| (*owner, at));
    let names = DomainSet::new(NameMap::of(owners), NameMap::default());
    let actions = actions.map(|(_, verdict)| RpzAction { zone: 0, verdict });
    let mut parts = rpz_parts(&[]);
    parts.rpz_qnames = RpzNames::new(names, None, Box::new(actions)).unwrap();
    parts.block.add_exact("listed.test");
    parts.allow.add_exact("kept.test");
    parts.block_important.add_exact("important.test");
    let engine = BlockEngine::new(parts, BlockResponse::ZeroIp);
    for (asked, expected) in [
        ("listed.test.", "Allow Allow listed.test"),
        ("kept.test.", "Allow Allow kept.test"),
        (
            "important.test.",
            "Block(ZeroIp) ImportantBlock important.test",
        ),
        ("nd.test.", "Block(NoData) NoData nd.test"),
        ("quiet.test.", "Drop NoResponse quiet.test"),
        ("refused.test.", "Block(Refused) Refuse refused.test"),
        ("blocked.test.", "Block(ZeroIp) Block blocked.test"),
    ] {
        assert_eq!(judged(&engine, asked), expected, "{asked}");
    }
    assert_eq!(
        (engine.block_count(), engine.allow_count()),
        (7, 3),
        "차단 규칙 수에는 NODATA, REFUSED, 무응답 트리거도 들어가야 합니다"
    );
}

#[test]
fn a_trigger_follows_the_plain_rules_of_its_stage() {
    let mut parts = rpz_parts(&["sub.plain.test CNAME .
sub.coded.test CNAME .
both.test A 192.0.2.1
host.zone.test A 192.0.2.7
"]);
    parts.block.add_suffix("plain.test");
    parts.rewrite_nxdomain.add_suffix("coded.test");
    parts
        .rewrites
        .add_exact("both.test", RewriteTarget::ip("192.0.2.9".parse().unwrap()));
    let zone_answer = RewriteTarget::ip("192.0.2.8".parse().unwrap());
    parts
        .local_zones
        .insert("zone.test", LocalZoneAction::Rewrite(zone_answer))
        .unwrap();
    let engine = engine_with(parts);
    for (asked, expected) in [
        ("sub.plain.test.", "Block(NxDomain) Block plain.test"),
        ("sub.coded.test.", "Block(NxDomain) Block sub.coded.test"),
    ] {
        assert_eq!(judged(&engine, asked), expected, "{asked}");
    }
    for (asked, answer, matched) in [
        ("both.test.", "192.0.2.9", "both.test"),
        ("host.zone.test.", "192.0.2.7", "host.zone.test"),
    ] {
        let found = engine.explain(&name(asked), RecordType::A, &client());
        assert_eq!(
            (found.stage, found.matched.as_deref()),
            (MatchStage::Rewrite, Some(matched)),
            "{asked}"
        );
        assert_eq!(
            format!("{:?}", found.verdict),
            format!("{:?}", records(&[answer])),
            "{asked}"
        );
    }
}

#[test]
fn triggers_count_their_hits_and_the_dashboard_counts_them() {
    let mut parts = rpz_parts(&["a.test CNAME .
*.w.test CNAME .
ok.test CNAME rpz-passthru.
rw.test A 192.0.2.1
kept.test CNAME .
"]);
    parts.allow.add_exact("kept.test");
    let engine = engine_with(parts).with_hit_tracking(true);
    assert_eq!((engine.block_count(), engine.allow_count()), (3, 2));
    for asked in [
        "x.w.test.",
        "y.w.test.",
        "a.test.",
        "rw.test.",
        "kept.test.",
    ] {
        count(&engine, asked, client());
    }
    engine.explain(&name("a.test."), RecordType::A, &client());
    assert_eq!(
        rule_hits(&engine),
        vec![
            ("w.test".to_string(), 2),
            ("a.test".to_string(), 1),
            ("kept.test".to_string(), 1),
            ("rw.test".to_string(), 1),
        ],
        "목록 허용 규칙에 진 kept.test 트리거는 세지 않아야 합니다"
    );
    let inline = engine
        .source_stats()
        .into_iter()
        .find(|stat| stat.source.is_none())
        .expect("RPZ 트리거는 목록이 없는 규칙으로 세어야 합니다");
    assert_eq!((inline.rules, inline.hits), (6, 5));
    assert!(
        engine_with(rpz_parts(&["a.test CNAME .\n"])).domain_storage_bytes() > 0,
        "트리거가 차지하는 메모리도 보여야 합니다"
    );
}

fn zones_engine(zones: &[&str]) -> BlockEngine {
    engine_with(rpz_parts(zones))
}

#[test]
fn the_first_zone_with_a_trigger_decides() {
    let wildcard = "*.example.test CNAME .\n";
    let owner = "ads.example.test CNAME rpz-passthru.\n";
    assert_eq!(
        judged(&zones_engine(&[wildcard, owner]), "ads.example.test."),
        "Block(NxDomain) Block example.test",
        "앞 영역의 `*.` 소유자가 뒤 영역의 같은 이름 소유자보다 앞서야 합니다"
    );
    let owner_first = zones_engine(&[owner, wildcard]);
    assert_eq!(
        judged(&owner_first, "ads.example.test."),
        "Allow Allow ads.example.test"
    );
    assert_eq!(
        judged(&owner_first, "www.example.test."),
        "Block(NxDomain) Block example.test"
    );

    let (far, near) = ("*.test CNAME .\n", "*.a.test CNAME rpz-passthru.\n");
    assert_eq!(
        judged(&zones_engine(&[far, near]), "x.a.test."),
        "Block(NxDomain) Block test",
        "뒤 영역의 더 가까운 `*.` 소유자는 앞 영역에 가려야 합니다"
    );
    let near_first = zones_engine(&[near, far]);
    assert_eq!(judged(&near_first, "x.a.test."), "Allow Allow a.test");
    assert_eq!(
        judged(&near_first, "x.b.test."),
        "Block(NxDomain) Block test"
    );

    assert_eq!(
        judged(
            &zones_engine(&["* CNAME *.\n", "free.test CNAME rpz-passthru.\n"]),
            "free.test."
        ),
        "Block(NoData) NoData *"
    );
}

#[test]
fn local_data_of_a_later_zone_does_not_join() {
    let engine = zones_engine(&["host.test A 192.0.2.1\n", "host.test A 192.0.2.2\n"]);
    assert_eq!(
        format!(
            "{:?}",
            engine.verdict(&name("host.test."), RecordType::A, &client())
        ),
        format!("{:?}", records(&["192.0.2.1"]))
    );
}

#[test]
fn triggers_must_point_at_an_action() {
    let names = |at| DomainSet::new(NameMap::of([("a.test", at)]), NameMap::of([("b.test", 0)]));
    let allows = |names, root| {
        let verdict = FilterVerdict::Allow;
        let actions = Box::new([RpzAction { zone: 0, verdict }]);
        let triggers = RpzNames::new(names, root, actions);
        triggers.map(|triggers| triggers.allow_count()).ok()
    };
    assert_eq!(allows(names(1), None), None);
    assert_eq!(
        allows(DomainSet::default(), Some(1)),
        None,
        "루트 와일드카드도 처분을 가리켜야 합니다"
    );
    assert_eq!(allows(names(0), Some(0)), Some(3));
}
