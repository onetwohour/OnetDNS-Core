use onetdns_core::test_alloc::kept;
use onetdns_core::{BlockResponse, ClientInfo};
use onetdns_proto::RecordType;

use super::{RuleHits, RuleKind};
use crate::engine::testing::{branching_names, client, count, engine_with, name, rule_hits};
use crate::engine::{BlockEngine, ClientPolicy, EngineParts};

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

#[test]
fn the_names_of_every_rule_count_what_they_hold() {
    let named = |rule: &str| {
        let names = branching_names(1 << 10);
        names
            .map(|name| rule.replace("NAME", &format!("{name}.test")))
            .collect::<Vec<_>>()
    };
    let with_rules = |block: &str, allow: &str| {
        let [block, allow] = [block, allow].map(|rule| named(rule).join("\n"));
        crate::build_from_str(&block, &allow, BlockResponse::NxDomain)
    };
    let with_client = |block: &str, allow: &str| {
        let net = vec!["10.0.0.0/8".parse().unwrap()];
        let policy = ClientPolicy::new(net, &named(block), &named(allow), false);
        BlockEngine::empty(BlockResponse::NxDomain).with_clients(vec![policy])
    };
    type Build<'a> = &'a dyn Fn(&str, &str) -> BlockEngine;
    let cases: [(Build, &str); 3] = [
        (&with_rules, "||NAME^"),
        (&with_rules, "||NAME^$dnstype=A"),
        (&with_client, "NAME"),
    ];
    for (build, rule) in cases {
        let empty = kept(|| build("", ""));
        for (block, allow) in [(rule, ""), ("", rule), (rule, rule)] {
            let counted = build(block, allow).domain_storage_bytes();
            let kept = kept(|| build(block, allow)) - empty;
            assert!(
                kept.abs_diff(counted) < kept / 8,
                "{block:?} {allow:?}: {counted} 바이트로 셌지만 {kept} 바이트를 쥡니다"
            );
        }
    }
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
