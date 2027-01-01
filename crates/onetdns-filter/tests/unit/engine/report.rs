use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Share};
use onetdns_core::test_alloc::{kept, kept_blocks};
use onetdns_core::{BlockResponse, ClientInfo, RewriteTarget};
use onetdns_proto::{RData, RecordType};

use super::{RuleHits, RuleKind};
use crate::engine::testing::{
    branching_names, client, count, engine_with, least_room, name, rpz_parts, rule_hits,
};
use crate::engine::{
    BlockEngine, ClientPolicy, DomainSet, EngineParts, LocalZoneAction, RegexAction, RegexRule,
    StaticZone,
};

#[test]
fn counts_include_rules_limited_to_record_types() {
    let eng = crate::build_from_str(
        "||a.example^\n||b.example^$dnstype=A\n||c.example^$dnstype=~A\n",
        "||d.example^\n||e.example^$dnstype=A\n||f.example^$dnstype=~A\n",
        BlockResponse::NxDomain,
    );
    assert_eq!((eng.block_count(), eng.allow_count()), (3, 3));
}

#[test]
fn rules_limited_to_record_types_count_their_hits() {
    let lists = [
        (
            "ads.txt",
            "||a.example^$dnstype=A\n||b.example^$dnstype=~MX\n",
        ),
        ("more.txt", "||b.example^$dnstype=MX\n"),
    ];
    let lists = lists.map(|(name, rules)| (name.to_string(), rules.to_string()));
    let allow = "||ok.a.example^$dnstype=A\n";
    let eng = crate::build_from_named(&lists, allow, BlockResponse::NxDomain);
    let eng = eng.with_hit_tracking(true);
    for asked in ["a.example.", "x.a.example.", "b.example.", "ok.a.example."] {
        count(&eng, asked, client());
    }
    let hits = |rule: &str, kind, hits| RuleHits {
        rule: rule.to_string(),
        kind,
        client: None,
        hits,
    };
    assert_eq!(
        eng.top_rule_hits(10),
        [
            hits("a.example", RuleKind::Block, 2),
            hits("b.example", RuleKind::Block, 1),
            hits("ok.a.example", RuleKind::Allow, 1),
        ]
    );
    let stats = eng.source_stats().into_iter();
    let stats: Vec<_> = stats
        .map(|stat| (stat.source, stat.rules, stat.hits))
        .collect();
    assert_eq!(stats, [(Some("ads.txt".to_string()), 2, 3), (None, 1, 1)]);
}

type Build = fn(&[String]) -> BlockEngine;

fn assert_counts_the_most_it_holds(cases: &[(Build, &str, f64)]) {
    for (build, rule, most) in cases {
        let empty = [kept(|| build(&[])), kept_blocks(|| build(&[]))];
        for count in [1, 1 << 10] {
            let names = branching_names(count).zip(0..);
            let rules = names.map(|(name, n)| {
                let rule = rule.replace("HOST", &format!("{name}.test"));
                rule.replace("BYTES", &format!("{}.{}", n % 256, n / 256))
            });
            let rules: Vec<_> = rules.collect();
            let counted = build(&rules).held();
            let kept = kept(|| build(&rules)) - empty[0];
            let blocks = kept_blocks(|| build(&rules)) - empty[1];
            assert!(
                kept <= counted && (count == 1 || counted as f64 <= most * blocks as f64),
                "{rule:?} {count}: {counted} 바이트로 셌지만 {kept} 바이트를 {blocks} 바이트에 쥡니다"
            );
        }
    }
}

#[test]
fn an_engine_counts_the_most_that_its_rules_hold() {
    let list: Build = |rules| crate::build_from_str(&rules.join("\n"), "", BlockResponse::NxDomain);
    let rpz: Build = |rules| engine_with(rpz_parts(&[&rules.join("\n")]));
    let sources: Build = |names| {
        let mut parts = EngineParts::default();
        for name in names {
            parts.sources.push(name.clone());
        }
        engine_with(parts)
    };
    let modifiers: Build = |names| {
        let mut parts = EngineParts::default();
        parts.report.skip_unsupported("first");
        for name in names {
            parts.report.skip_unsupported(name);
        }
        engine_with(parts)
    };
    assert_counts_the_most_it_holds(&[
        (list, "||HOST^", 1.1),
        (list, "@@||HOST^$important", 1.1),
        (list, "||HOST^$dnstype=A", 1.1),
        (list, "||HOST^$client=192.0.2.1", 3.4),
        (list, "/^x?HOST$/$client=~kids", 2.5),
        (list, "||HOST^$dnsrewrite=192.0.2.1", 1.3),
        (list, "@@||HOST^$dnsrewrite=192.0.2.1", 1.6),
        (list, "/^x?HOST$/", 1.8),
        (rpz, "HOST CNAME .", 1.1),
        (rpz, "HOST CNAME walled.HOST.", 1.1),
        (rpz, "HOST.rpz-nsdname CNAME .", 1.1),
        (rpz, "32.BYTES.0.10.rpz-ip CNAME .", 1.4),
        (rpz, "32.BYTES.0.10.rpz-nsip CNAME .", 1.4),
        (rpz, "32.BYTES.0.10.rpz-client-ip CNAME .", 1.4),
        (sources, "HOST", 1.1),
        (modifiers, "HOST", 1.2),
    ]);
}

#[test]
fn an_engine_counts_the_most_that_its_clients_hold() {
    fn one(nets: &[String], ids: &[String], tags: &[String], block: &[String]) -> BlockEngine {
        let nets = nets.iter().map(|net| net.parse().unwrap()).collect();
        let (ids, tags) = (ids.to_vec(), tags.to_vec());
        let policy = ClientPolicy::with_options(nets, ids, tags, block, &[], false, None);
        BlockEngine::empty(BlockResponse::NxDomain).with_clients(vec![policy])
    }
    let many: Build = |names| {
        let policies = names.iter().map(|id| {
            let ids = vec![id.clone(), format!("more.{id}")];
            let block = [format!("block.{id}")];
            ClientPolicy::with_options(vec![], ids, vec![], &block, &[], false, None).named(id)
        });
        BlockEngine::empty(BlockResponse::NxDomain).with_clients(policies.collect())
    };
    assert_counts_the_most_it_holds(&[
        (|nets| one(nets, &[], &[], &[]), "10.0.BYTES/32", 2.7),
        (|ids| one(&[], ids, &[], &[]), "HOST", 1.7),
        (|tags| one(&[], &[], tags, &[]), "HOST", 1.1),
        (|names| one(&[], &[], &[], names), "HOST", 1.1),
        (many, "HOST", 1.8),
    ]);
}

#[test]
fn an_engine_counts_the_most_that_its_local_zones_hold() {
    fn acting(names: &[String], action: &LocalZoneAction) -> BlockEngine {
        let mut parts = EngineParts::default();
        for name in names {
            parts.local_zones.insert(name, action.clone()).unwrap();
        }
        engine_with(parts)
    }
    fn listing(names: &[String], target: &RewriteTarget) -> BlockEngine {
        let mut zone = StaticZone::new("test");
        for name in names {
            zone.insert(name, target.clone()).unwrap();
        }
        acting(&["test".to_string()], &LocalZoneAction::Static(zone))
    }
    fn address() -> RewriteTarget {
        RewriteTarget::ip("192.0.2.1".parse().unwrap())
    }
    fn long_text() -> RewriteTarget {
        RewriteTarget::Records(vec![RData::Txt(vec![vec![b'x'; 255]; 4])])
    }
    assert_counts_the_most_it_holds(&[
        (|names| acting(names, &LocalZoneAction::Refuse), "HOST", 2.2),
        (
            |names| acting(names, &LocalZoneAction::Rewrite(long_text())),
            "HOST",
            1.3,
        ),
        (|names| listing(names, &address()), "www.HOST", 1.7),
        (|names| listing(names, &long_text()), "www.HOST", 1.2),
        (
            |names| listing(names, &address()),
            "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.HOST",
            1.6,
        ),
    ]);
}

#[test]
fn an_engine_keeps_of_its_room_only_what_it_takes() {
    let parts = || {
        let mut parts = rpz_parts(&["rpz.example CNAME ."]);
        parts.block = DomainSet::of_domains(branching_names(1 << 10).collect::<Vec<_>>());
        parts.allow.add_suffix("allowed.example");
        parts.regexes = vec![RegexRule::new("^ads[0-9]", RegexAction::Block)];
        parts
    };
    let policies = || {
        let rules = ["kids.example", "ok.kids.example"].map(String::from);
        let (block, allow) = rules.split_at(1);
        vec![ClientPolicy::new(vec![], block, allow, false)]
    };
    let built = |bytes: usize, track_hits| {
        let budget = Arc::new(Budget::firm(bytes));
        let room = Share::new(budget.clone());
        assert!(room.resize(0, bytes));
        let answer = BlockResponse::NxDomain;
        let engine = BlockEngine::within(room, parts(), policies(), track_hits, answer);
        assert_eq!(
            (budget.used(), engine.paid()),
            (engine.held(), engine.held())
        );
        let (held, tracked) = (engine.held(), engine.hits_enabled());
        drop(engine);
        assert_eq!(budget.used(), 0);
        (held, tracked)
    };
    let (untracked, tracked) = (built(1 << 26, false), built(1 << 26, true));
    let counters = ((1 << 10) + 4) * size_of::<AtomicU64>();
    assert_eq!(tracked, (untracked.0 + counters, true));
    let least = least_room(|room| built(room, true).1);
    assert_eq!(least, tracked.0);
    assert_eq!(built(least - 1, true), (untracked.0, false));
}

#[test]
fn regexes_take_only_the_room_that_the_rules_leave() {
    let parts = || EngineParts {
        regexes: vec![RegexRule::new("a.{9}b", RegexAction::Block)],
        ..EngineParts::default()
    };
    let rules = parts().held();
    let built = [0, 1 << 10, 1 << 14, 1 << 18, 1 << 26].map(|left| {
        let budget = Arc::new(Budget::firm(rules + left));
        let room = Share::new(budget);
        assert!(room.resize(0, rules + left));
        let answer = BlockResponse::NxDomain;
        let engine = BlockEngine::within(room, parts(), vec![], false, answer);
        assert_eq!(engine.paid(), engine.held(), "{left}");
        !engine.regexes.is_empty()
    });
    assert_eq!(built, [false, false, false, false, true]);
}

#[test]
fn per_rule_hit_counting() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix("ads.example.com");
    parts.block.add_suffix("tracker.net");
    let eng = engine_with(parts).with_hit_tracking(true);
    assert!(eng.hits_enabled());

    for _ in 0..3 {
        count(&eng, "x.ads.example.com.", client());
    }
    count(&eng, "tracker.net.", client());

    count(&eng, "clean.test.", client());
    assert_eq!(
        rule_hits(&eng),
        vec![
            ("ads.example.com".to_string(), 3),
            ("tracker.net".to_string(), 1)
        ]
    );

    eng.explain(&name("x.ads.example.com."), RecordType::A, &client());
    assert_eq!(rule_hits(&eng)[0], ("ads.example.com".to_string(), 3));
}

#[test]
fn client_policy_rules_count_their_hits() {
    let net = "10.0.0.0/8".parse().unwrap();
    let policy = ClientPolicy::with_options(
        vec![net],
        vec![],
        vec![],
        &["ads.test".to_string()],
        &["ok.ads.test".to_string()],
        false,
        None,
    );
    let eng = crate::build_from_str("", "", BlockResponse::NxDomain)
        .with_clients(vec![policy])
        .with_hit_tracking(true);
    let member = ClientInfo {
        source_ip: "10.0.0.5".parse().unwrap(),
        ..client()
    };
    for asked in ["x.ads.test.", "ads.test.", "ok.ads.test."] {
        count(&eng, asked, member);
    }
    count(&eng, "x.ads.test.", client());
    assert_eq!(
        rule_hits(&eng),
        vec![("ads.test".to_string(), 2), ("ok.ads.test".to_string(), 1)],
        "정책의 차단과 허용 규칙이 그 정책의 클라이언트에게 쓰인 만큼 보여야 합니다"
    );
}

#[test]
fn rules_with_the_same_text_are_told_apart() {
    let policy = |name: &str, net: &str, block: &[&str], allow: &[&str]| {
        let owned = |rules: &[&str]| rules.iter().map(|rule| rule.to_string()).collect();
        let (block, allow): (Vec<_>, Vec<_>) = (owned(block), owned(allow));
        ClientPolicy::new(vec![net.parse().unwrap()], &block, &allow, false).named(name)
    };
    let eng = crate::build_from_str("||a.test^\n", "", BlockResponse::NxDomain)
        .with_clients(vec![
            policy("kids", "10.0.1.0/24", &["a.test"], &[]),
            policy("guests", "10.0.2.0/24", &[], &["a.test"]),
        ])
        .with_hit_tracking(true);
    for (source_ip, asked) in [("10.0.1.1", 3), ("10.0.2.1", 2), ("10.0.3.1", 1)] {
        let client = ClientInfo {
            source_ip: source_ip.parse().unwrap(),
            ..client()
        };
        for _ in 0..asked {
            count(&eng, "a.test.", client);
        }
    }
    let hits = |kind, client: Option<&str>, hits| RuleHits {
        rule: "a.test".to_string(),
        kind,
        client: client.map(str::to_string),
        hits,
    };
    assert_eq!(
        eng.top_rule_hits(10),
        [
            hits(RuleKind::Block, Some("kids"), 3),
            hits(RuleKind::Allow, Some("guests"), 2),
            hits(RuleKind::Block, None, 1),
        ]
    );
}

#[test]
fn a_lifted_dnsrewrite_rule_is_not_counted() {
    let eng = crate::build_from_str(
        "||code.example^$dnsrewrite=REFUSED\n",
        "@@||kept.code.example^$dnsrewrite=REFUSED\n",
        BlockResponse::NxDomain,
    )
    .with_hit_tracking(true);
    count(&eng, "a.code.example.", client());
    count(&eng, "kept.code.example.", client());
    assert_eq!(
        rule_hits(&eng),
        vec![("code.example".to_string(), 1)],
        "예외로 풀린 질의까지 세었습니다"
    );
}

#[test]
fn regex_and_rewrite_rules_count_for_themselves_and_their_list() {
    let list = "/^ads[0-9]+\\./\n\
                ||router.lan^$dnsrewrite=192.0.2.1\n\
                /^alias\\./$dnsrewrite=192.0.2.2\n";
    let eng = crate::build_from_named(
        &[("rules.txt".to_string(), list.to_string())],
        "/^ads0\\./\n",
        BlockResponse::NxDomain,
    )
    .with_hit_tracking(true);
    let asked = ["ads1.x.", "ads2.x.", "ads0.x.", "router.lan.", "alias.x."];
    for asked in asked {
        count(&eng, asked, client());
    }
    let hits = |rule: &str, kind, hits| RuleHits {
        rule: rule.to_string(),
        kind,
        client: None,
        hits,
    };
    assert_eq!(
        eng.top_rule_hits(10),
        [
            hits("/^ads[0-9]+\\./", RuleKind::Block, 2),
            hits("/^ads0\\./", RuleKind::Allow, 1),
            hits("/^alias\\./", RuleKind::Rewrite, 1),
            hits("router.lan", RuleKind::Rewrite, 1),
        ],
        "정규식이나 rewrite 규칙의 적중이 규칙별 통계에 빠졌습니다"
    );
    let stats: Vec<_> = eng
        .source_stats()
        .into_iter()
        .map(|stat| (stat.source, stat.rules, stat.hits))
        .collect();
    assert_eq!(
        stats,
        [(Some("rules.txt".to_string()), 3, 4), (None, 1, 1)],
        "정규식이나 rewrite 규칙이 목록별 통계에 빠졌습니다"
    );
    for asked in ["ads1.x.", "router.lan."] {
        let explained = eng.explain(&name(asked), RecordType::A, &client());
        assert_eq!(explained.source, Some("rules.txt"), "{asked}");
    }
}

#[test]
fn hit_tracking_off_by_default() {
    let list = "||ads.example.com^\n/^ads[0-9]+\\./\n||router.lan^$dnsrewrite=192.0.2.1\n";
    let eng = crate::build_from_str(list, "", BlockResponse::NxDomain);
    assert!(!eng.hits_enabled());
    for asked in ["ads.example.com.", "ads1.x.", "router.lan."] {
        count(&eng, asked, client());
    }
    assert!(eng.top_rule_hits(10).is_empty(), "추적 꺼지면 카운트 0");
}
