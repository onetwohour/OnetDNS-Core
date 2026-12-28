use onetdns_core::{BlockResponse, FilterEngine, FilterVerdict, MatchStage, RewriteTarget};
use onetdns_proto::{RData, RecordType};

use super::RpzQnames;
use crate::engine::domain_set::DomainSet;
use crate::engine::testing::{client, engine_with, name, rule_hits};
use crate::engine::{BlockEngine, EngineParts, LocalZoneAction};
use crate::parse_rpz_text;

fn rpz_parts(zone: &str) -> EngineParts {
    let mut parts = EngineParts::default();
    parse_rpz_text(zone, &mut parts);
    parts
}

/// The verdict, its stage, and the rule behind it, as `explain` gives them.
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
/// A `*.` owner that matched the name itself would let `*.example passthru` open `example` that an
/// `example` trigger blocks.
fn a_wildcard_owner_covers_only_the_names_under_it() {
    let engine = engine_with(rpz_parts("*.wild.test CNAME .\n"));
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
/// The `*` owner right below the apex is the farthest `*.` owner: it covers one-label names, any
/// nearer trigger wins over it, and the root itself is not under it.
fn the_root_wildcard_is_the_farthest_wildcard() {
    let engine = engine_with(rpz_parts(
        "* CNAME .
*.near.test CNAME rpz-passthru.
exact.test CNAME *.
",
    ))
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
        engine.verdict(&name(asked), RecordType::A, &client());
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
/// RPZ looks at the owner equal to the name first, whatever the actions; ordering by action would
/// let a wildcard passthru open a blocked owner or a wildcard rewrite cover an exempted one.
fn an_owner_beats_a_wildcard_above_it() {
    let engine = engine_with(rpz_parts(
        "example.test CNAME .
*.example.test CNAME rpz-passthru.
*.rw.test A 192.0.2.1
www.rw.test CNAME rpz-passthru.
*.open.test CNAME rpz-passthru.
bad.open.test CNAME .
",
    ));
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
    let engine = engine_with(rpz_parts(
        "*.near.test CNAME rpz-passthru.
*.sub.near.test CNAME .
*.far.test CNAME .
*.sub.far.test CNAME rpz-passthru.
",
    ));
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
/// An RPZ owner's local data is one RRset; keeping only the last record would drop the rest.
fn local_data_on_one_owner_is_one_answer() {
    let engine = engine_with(rpz_parts(
        "host.test A 192.0.2.1
HOST.test. A 192.0.2.2
host.test AAAA 2001:db8::1
moved.test A 192.0.2.3
moved.test CNAME .
opened.test CNAME .
opened.test A 192.0.2.4
",
    ));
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
fn local_data_stops_at_what_one_message_can_carry() {
    let zone: String = (0..=super::MAX_OWNER_RECORDS as u32)
        .map(|i| {
            format!(
                "many.test A {}\n",
                std::net::Ipv4Addr::from(0x0a00_0000 + i)
            )
        })
        .collect();
    let engine = engine_with(rpz_parts(&zone));
    let FilterVerdict::Rewrite(RewriteTarget::Records(kept)) =
        engine.verdict(&name("many.test."), RecordType::A, &client())
    else {
        panic!("로컬 데이터 답이 아닙니다");
    };
    assert_eq!(kept.len(), super::MAX_OWNER_RECORDS);
}

#[test]
/// A trigger answers where a list rule with the same answer would: list rules of earlier stages
/// still win, and it beats those of later stages.
fn a_trigger_takes_the_stage_of_a_list_rule_with_the_same_answer() {
    let mut parts = rpz_parts(
        "listed.test CNAME rpz-passthru.
kept.test CNAME .
important.test CNAME rpz-passthru.
nd.test CNAME *.
blocked.test CNAME .
",
    );
    parts.block.add_exact("listed.test");
    parts.allow.add_exact("kept.test");
    parts.block_important.add_exact("important.test");
    parts
        .rpz_qnames
        .insert("quiet.test", false, FilterVerdict::Drop, 0);
    parts.rpz_qnames.insert(
        "refused.test",
        false,
        FilterVerdict::Block(BlockResponse::Refused),
        0,
    );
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
/// In its stage a trigger comes after the rules without `$dnsrewrite` and before the `$dnsrewrite`
/// rules and local zones. Config rewrites and `$dnsrewrite` answers share one lookup, so both come
/// before RPZ local data.
fn a_trigger_follows_the_plain_rules_of_its_stage() {
    let mut parts = rpz_parts(
        "sub.plain.test CNAME .
sub.coded.test CNAME .
both.test A 192.0.2.1
host.zone.test A 192.0.2.7
",
    );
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
    let mut parts = rpz_parts(
        "a.test CNAME .
*.w.test CNAME .
ok.test CNAME rpz-passthru.
rw.test A 192.0.2.1
kept.test CNAME .
",
    );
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
        engine.verdict(&name(asked), RecordType::A, &client());
    }
    engine
        .client(client())
        .verdict_uncounted(&name("a.test."), RecordType::A);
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
        engine_with(rpz_parts("a.test CNAME .\n")).domain_storage_bytes() > 0,
        "트리거가 차지하는 메모리도 보여야 합니다"
    );
}

#[test]
/// A zone read after freezing ranks after the frozen triggers: it neither replaces nor joins one on
/// their owners, and their `*.` owners still cover its owners.
fn a_zone_read_after_freezing_ranks_after_the_frozen_triggers() {
    let mut parts =
        rpz_parts("host.test A 192.0.2.1\nold.test CNAME .\n*.w.test CNAME .\n* CNAME *.\n");
    parts.finalize_domain_sets();
    parse_rpz_text(
        "host.test A 192.0.2.2\nold.test CNAME rpz-passthru.\nb.w.test CNAME rpz-passthru.\n\
         new.test CNAME .\n",
        &mut parts,
    );
    let engine = engine_with(parts);
    assert_eq!(
        format!(
            "{:?}",
            engine.verdict(&name("host.test."), RecordType::A, &client())
        ),
        format!("{:?}", records(&["192.0.2.1"]))
    );
    assert_eq!(
        judged(&engine, "old.test."),
        "Block(NxDomain) Block old.test"
    );
    assert_eq!(judged(&engine, "b.w.test."), "Block(NxDomain) Block w.test");
    assert_eq!(
        judged(&engine, "w.test."),
        "Block(NoData) NoData *",
        "트리거를 조회용 집합으로 만든 뒤에 영역을 더 읽어도 `*.` 소유자는 그 이름 자체에 맞지 않고, `*` 소유자는 남아 있어야 합니다"
    );
    assert_eq!(judged(&engine, "new.test."), "Block(NoData) NoData *");

    let mut parts = rpz_parts("old.test CNAME .\n");
    parts.finalize_domain_sets();
    parse_rpz_text("new.test CNAME *.\n", &mut parts);
    let engine = engine_with(parts);
    assert_eq!(
        judged(&engine, "old.test."),
        "Block(NxDomain) Block old.test"
    );
    assert_eq!(
        judged(&engine, "new.test."),
        "Block(NoData) NoData new.test"
    );
}

/// An engine built from these zones, read in order.
fn zones_engine(zones: &[&str]) -> BlockEngine {
    let mut parts = EngineParts::default();
    for zone in zones {
        parse_rpz_text(zone, &mut parts);
    }
    engine_with(parts)
}

#[test]
/// RPZ takes the trigger of the first zone that has one for the name, before an owner equal to
/// it and before a nearer `*.` owner in a later zone.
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
/// Local data on one owner adds up within a zone; a later zone's records do not join it.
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
/// Each trigger's source is a position in the actions; one past them is a corrupt cache.
fn frozen_triggers_must_point_at_an_action() {
    let mut exact = DomainSet::default();
    exact.add_exact_src("a.test", 1);
    exact.finalize();
    let allow = || vec![FilterVerdict::Allow];
    assert!(RpzQnames::frozen(exact, DomainSet::default(), None, allow()).is_err());
    assert!(
        RpzQnames::frozen(DomainSet::default(), DomainSet::default(), Some(1), allow()).is_err(),
        "루트 와일드카드도 처분을 가리켜야 합니다"
    );

    let mut exact = DomainSet::default();
    exact.add_exact_src("a.test", 0);
    exact.finalize();
    let frozen = RpzQnames::frozen(exact, DomainSet::default(), Some(0), allow());
    assert_eq!(frozen.map(|triggers| triggers.allow_count()), Ok(2));
}
