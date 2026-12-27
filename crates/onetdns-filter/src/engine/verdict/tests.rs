use super::*;
use onetdns_core::Transport;

use crate::engine::testing::{client, engine_with, name, rule_hits};
use crate::engine::{ClientCond, EngineParts, RpzIpRule, RuleHits, RuleKind, StaticZone};

#[test]
/// If transparent also opened blocklists, the operator's subscribed lists would be silently
/// disabled.
fn most_specific_local_zone_wins_and_transparent_only_lifts_local_zones() {
    let a = |ip: &str| RewriteTarget::Records(vec![onetdns_proto::RData::A(ip.parse().unwrap())]);
    let mut parts = EngineParts::default();
    parts.block.add_suffix("listed.corp.example");
    parts.allow.add_suffix("allowed.corp.example");
    for (zone, action) in [
        ("corp.example", LocalZoneAction::Deny),
        ("api.corp.example", LocalZoneAction::Transparent),
        ("listed.corp.example", LocalZoneAction::Transparent),
        (
            "static.corp.example",
            LocalZoneAction::Rewrite(a("192.0.2.1")),
        ),
        ("deny.static.corp.example", LocalZoneAction::Deny),
        ("lan", LocalZoneAction::Refuse),
        ("open.lan", LocalZoneAction::Transparent),
        (".", LocalZoneAction::Transparent),
    ] {
        parts.local_zones.insert(zone, action).unwrap();
    }
    assert!(parts
        .local_zones
        .insert("CORP.example.", LocalZoneAction::Refuse)
        .is_err());
    let engine = BlockEngine::new(parts, BlockResponse::NxDomain).with_hit_tracking(true);
    let verdict = |q: &str| engine.verdict(&name(q), RecordType::A, &client());

    assert!(matches!(
        verdict("www.corp.example"),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(verdict("corp.example"), FilterVerdict::Block(_)));
    assert!(matches!(verdict("api.corp.example"), FilterVerdict::Allow));
    assert!(matches!(
        verdict("v1.api.corp.example"),
        FilterVerdict::Allow
    ));
    assert!(
        matches!(verdict("x.listed.corp.example"), FilterVerdict::Block(_)),
        "transparent가 차단 목록 규칙을 풀면 안 된다"
    );
    assert!(
        matches!(verdict("allowed.corp.example"), FilterVerdict::Allow),
        "일반 허용 규칙은 로컬 deny 영역을 이긴다"
    );
    assert!(matches!(
        verdict("host.static.corp.example"),
        FilterVerdict::Rewrite(_)
    ));
    assert!(matches!(
        verdict("x.deny.static.corp.example"),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(
        verdict("printer.lan"),
        FilterVerdict::Block(BlockResponse::Refused)
    ));
    assert!(matches!(verdict("nas.open.lan"), FilterVerdict::Allow));
    assert!(matches!(verdict("elsewhere.example"), FilterVerdict::Allow));

    let zone = RuleHits {
        rule: "corp.example".to_string(),
        kind: RuleKind::LocalZone,
        client: None,
        hits: 2,
    };
    assert!(engine.top_rule_hits(20).contains(&zone));
}

#[test]
/// With NXDOMAIN for an intermediate name, some resolvers would cache everything below as
/// nonexistent and the listed names would vanish. Taking a name outside the zone would hijack
/// another zone's answers.
fn static_local_zone_answers_only_listed_names() {
    let a = |ip: &str| RewriteTarget::Records(vec![onetdns_proto::RData::A(ip.parse().unwrap())]);
    let mut data = StaticZone::new("corp.example.");
    data.insert("www.corp.example", a("192.0.2.2")).unwrap();
    data.insert("host.dept.corp.example", a("192.0.2.3"))
        .unwrap();
    assert!(data.insert("www.corp.example", a("192.0.2.9")).is_err());
    assert!(data.insert("xcorp.example", a("192.0.2.9")).is_err());
    let mut parts = EngineParts::default();
    parts
        .local_zones
        .insert("corp.example", LocalZoneAction::Static(data))
        .unwrap();
    parts
        .local_zones
        .insert("deny.corp.example", LocalZoneAction::Deny)
        .unwrap();
    let engine = BlockEngine::new(parts, BlockResponse::ZeroIp);
    let verdict = |q: &str| engine.verdict(&name(q), RecordType::A, &client());

    assert!(matches!(
        verdict("www.corp.example"),
        FilterVerdict::Rewrite(RewriteTarget::Records(_))
    ));
    assert!(matches!(
        verdict("host.dept.corp.example"),
        FilterVerdict::Rewrite(_)
    ));
    for existing in ["corp.example", "dept.corp.example"] {
        assert!(
            matches!(
                verdict(existing),
                FilterVerdict::Block(BlockResponse::NoData)
            ),
            "{existing}"
        );
    }
    for missing in ["other.corp.example", "a.www.corp.example"] {
        assert!(
            matches!(
                verdict(missing),
                FilterVerdict::Block(BlockResponse::NxDomain)
            ),
            "{missing}"
        );
    }
    assert!(
        matches!(
            verdict("x.deny.corp.example"),
            FilterVerdict::Block(BlockResponse::ZeroIp)
        ),
        "더 구체적인 영역이 static 영역을 이긴다"
    );
    assert!(matches!(verdict("corp.example.net"), FilterVerdict::Allow));
}

#[test]
/// Accepting one would match every name, and the two paths would disagree.
fn empty_suffix_rule_is_rejected_so_both_paths_agree() {
    for rule in [".", "", ".."] {
        let mut set = DomainSet::default();
        set.add_suffix(rule);
        set.add_suffix("blocked.example");
        assert_eq!(set.len(), 1, "rule={rule:?}");
        for finalized in [false, true] {
            if finalized {
                set.finalize();
            }
            assert!(!set.matches(""), "rule={rule:?} finalized={finalized}");
            assert!(
                !set.matches("example.com"),
                "rule={rule:?} finalized={finalized}"
            );
            assert!(
                set.matches("sub.blocked.example"),
                "rule={rule:?} finalized={finalized}"
            );
        }
    }

    let mut set = DomainSet::default();
    set.add_suffix("*.");
    set.add_suffix("blocked.example");
    assert_eq!(set.len(), 2);
    for finalized in [false, true] {
        if finalized {
            set.finalize();
        }
        assert!(!set.matches(""), "finalized={finalized}");
        assert!(!set.matches("example.com"), "finalized={finalized}");
        assert!(set.matches("sub.blocked.example"), "finalized={finalized}");
    }

    let mut parts = EngineParts::default();
    parts.block.add_suffix(".");
    parts.block.add_suffix("blocked.example");
    let eng = BlockEngine::new(parts, BlockResponse::NxDomain);
    assert!(matches!(
        eng.verdict(&Name::root(), RecordType::A, &client()),
        FilterVerdict::Allow
    ));
    assert!(matches!(
        eng.verdict(&name("example.com"), RecordType::A, &client()),
        FilterVerdict::Allow
    ));
    assert!(matches!(
        eng.verdict(&name("sub.blocked.example"), RecordType::A, &client()),
        FilterVerdict::Block(_)
    ));
}

fn client_ip(ip: &str) -> ClientInfo {
    ClientInfo {
        source_ip: ip.parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    }
}

#[test]
fn rpz_client_ip_triggers_verdict() {
    let mut parts = EngineParts::default();
    parts.rpz_client_ip.push(RpzIpRule::new(
        "10.0.0.0/8".parse().unwrap(),
        FilterVerdict::Block(BlockResponse::NxDomain),
        0,
    ));
    let eng = engine_with(parts);

    let e = eng.explain(
        &name("anything.test."),
        RecordType::A,
        &client_ip("10.1.2.3"),
    );
    assert_eq!(e.stage, MatchStage::RpzClientIp);
    assert!(matches!(e.verdict, FilterVerdict::Block(_)));
    assert_eq!(e.matched.as_deref(), Some("10.0.0.0/8"));

    let e2 = eng.explain(
        &name("anything.test."),
        RecordType::A,
        &client_ip("192.168.1.1"),
    );
    assert_eq!(e2.stage, MatchStage::DefaultAllow);
}

#[test]
fn client_rules_keep_list_order_across_domains() {
    let rule = |domain: &str, allow: bool, net: &str| ClientRule {
        domain: domain.into(),
        allow,
        clients: vec![ClientCond::Net {
            negated: false,
            net: net.parse().unwrap(),
        }],
        ..ClientRule::default()
    };
    let mut parts = EngineParts::default();
    parts.client_rules = vec![
        rule("ads.example", false, "10.0.0.0/8"),
        rule("example", false, "10.0.0.0/8"),
        rule("example", true, "10.9.0.0/16"),
        rule("", false, "10.7.0.0/16"),
        rule("cdn.ads.example", true, "10.0.0.0/8"),
    ];
    let eng = engine_with(parts);
    let explain = |qname: &str, ip: &str| {
        let e = eng.explain(&name(qname), RecordType::A, &client_ip(ip));
        (e.stage, e.matched)
    };
    assert_eq!(
        explain("x.ads.example.", "10.1.1.1"),
        (MatchStage::ClientRuleBlock, Some("ads.example".into()))
    );
    assert_eq!(
        explain("www.example.", "10.1.1.1"),
        (MatchStage::ClientRuleBlock, Some("example".into()))
    );
    assert_eq!(
        explain("x.ads.example.", "10.9.1.1"),
        (MatchStage::ClientRuleAllow, Some("example".into()))
    );
    assert_eq!(
        explain("cdn.ads.example.", "10.1.1.1"),
        (MatchStage::ClientRuleAllow, Some("cdn.ads.example".into()))
    );
    assert_eq!(
        explain("other.test.", "10.7.1.1").0,
        MatchStage::ClientRuleBlock
    );
    assert_eq!(
        explain("other.test.", "10.1.1.1").0,
        MatchStage::DefaultAllow
    );
    assert_eq!(
        explain("notexample.", "10.1.1.1").0,
        MatchStage::DefaultAllow
    );
}

#[test]
fn exact_block() {
    let mut parts = EngineParts::default();
    parts.block.add_exact("ads.example.com");
    let eng = engine_with(parts);
    assert!(matches!(
        eng.verdict(&name("ads.example.com."), RecordType::A, &client()),
        FilterVerdict::Block(_)
    ));

    assert!(matches!(
        eng.verdict(&name("x.ads.example.com."), RecordType::A, &client()),
        FilterVerdict::Allow
    ));
}

#[test]
fn suffix_blocks_subdomains() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix("tracker.net");
    let eng = engine_with(parts);
    for q in ["tracker.net.", "a.tracker.net.", "a.b.tracker.net."] {
        assert!(
            matches!(
                eng.verdict(&name(q), RecordType::A, &client()),
                FilterVerdict::Block(_)
            ),
            "{q} should be blocked"
        );
    }
    assert!(matches!(
        eng.verdict(&name("nottracker.net."), RecordType::A, &client()),
        FilterVerdict::Allow
    ));
}

#[test]
fn explain_reports_stage_and_matched() {
    let mut parts = EngineParts::default();
    parts.block_important.add_suffix("ads.example.com");
    parts.refuse.add_exact("refused.test");
    parts.rewrite_nodata.add_suffix("nd.test");
    parts.allow.add_exact("ok.test");
    let eng = engine_with(parts);

    let imp = eng.explain(&name("x.ads.example.com."), RecordType::A, &client());
    assert_eq!(imp.stage, MatchStage::ImportantBlock);
    assert_eq!(imp.matched.as_deref(), Some("ads.example.com"));
    assert!(matches!(imp.verdict, FilterVerdict::Block(_)));

    let r = eng.explain(&name("refused.test."), RecordType::A, &client());
    assert_eq!(r.stage, MatchStage::Refuse);
    assert!(matches!(
        r.verdict,
        FilterVerdict::Block(BlockResponse::Refused)
    ));

    let nd = eng.explain(&name("a.nd.test."), RecordType::A, &client());
    assert_eq!(nd.stage, MatchStage::NoData);
    assert_eq!(nd.matched.as_deref(), Some("nd.test"));
    assert!(matches!(
        nd.verdict,
        FilterVerdict::Block(BlockResponse::NoData)
    ));

    let ok = eng.explain(&name("ok.test."), RecordType::A, &client());
    assert_eq!(ok.stage, MatchStage::Allow);
    assert_eq!(ok.matched.as_deref(), Some("ok.test"));

    let def = eng.explain(&name("unknown.test."), RecordType::A, &client());
    assert_eq!(def.stage, MatchStage::DefaultAllow);
    assert!(def.matched.is_none());
    assert!(matches!(def.verdict, FilterVerdict::Allow));
}

const LIST: &str = "https://lists.example/malware.txt";

/// Parts with `lines` as one subscribed list, and `user` rules entered by hand.
fn from_list(lines: &[&str], user: &[&str]) -> EngineParts {
    let dir = onetdns_core::test_scratch::ScratchDir::new();
    let path = dir.join("malware.list");
    std::fs::write(&path, lines.join("\n")).unwrap();
    crate::loader::load_parts_with_subscriptions(
        &[] as &[std::path::PathBuf],
        &[] as &[std::path::PathBuf],
        &[crate::loader::SubscriptionSource {
            name: LIST,
            path: &path,
        }],
        user,
        &[],
    )
    .unwrap()
}

#[test]
/// Building the engine freezes lists into automata, so sources must survive freezing. Rules
/// entered by hand are not a list and have no source.
fn explain_reports_source_list_after_freezing() {
    let parts = from_list(
        &[
            "||listed.example^",
            "@@||ok.listed.example^",
            "||hidden.example^$dnsrewrite=NORESPONSE",
        ],
        &["||typed.example^"],
    );
    let eng = engine_with(parts);

    let listed = eng.explain(&name("a.listed.example."), RecordType::A, &client());
    assert_eq!(listed.stage, MatchStage::Block);
    assert_eq!(listed.source.as_deref(), Some(LIST));
    let logged = eng
        .client(client())
        .verdict_with_rule(&name("a.listed.example."), RecordType::A);
    assert_eq!(
        logged.source.as_deref(),
        Some(LIST),
        "질의 기록에도 같은 목록이 출처로 남아야 합니다"
    );

    let allowed = eng.explain(&name("ok.listed.example."), RecordType::A, &client());
    assert_eq!(allowed.stage, MatchStage::Allow);
    assert_eq!(allowed.source.as_deref(), Some(LIST));

    let hidden = eng.explain(&name("a.hidden.example."), RecordType::A, &client());
    assert_eq!(hidden.stage, MatchStage::NoResponse);
    assert_eq!(hidden.source.as_deref(), Some(LIST));

    let typed = eng.explain(&name("typed.example."), RecordType::A, &client());
    assert_eq!(typed.stage, MatchStage::Block);
    assert!(typed.source.is_none());

    let unmatched = eng.explain(&name("other.example."), RecordType::A, &client());
    assert!(unmatched.source.is_none());
}

#[test]
/// A `$dnsrewrite` rule an exception lifts does not answer, so when an RPZ trigger or a local zone
/// answers at its stage, the list of the lifted rule is not the source.
fn explain_names_the_list_of_the_rule_that_answered() {
    let mut parts = from_list(
        &[
            "||lifted.example^$dnsrewrite=NXDOMAIN",
            "@@||lifted.example^$dnsrewrite",
            "||zoned.example^$dnsrewrite=REFUSED",
            "@@||zoned.example^$dnsrewrite",
        ],
        &[],
    );
    crate::parse_rpz_text("lifted.example CNAME .\n", &mut parts);
    parts
        .local_zones
        .insert("zoned.example", LocalZoneAction::Refuse)
        .unwrap();
    let eng = engine_with(parts);

    for (asked, stage) in [
        ("lifted.example", MatchStage::Block),
        ("zoned.example", MatchStage::Refuse),
    ] {
        let found = eng.explain(&name(asked), RecordType::A, &client());
        assert_eq!(
            (found.stage, found.matched.as_deref()),
            (stage, Some(asked))
        );
        assert_eq!(
            found.source, None,
            "예외로 거둔 규칙의 목록을 출처로 보이면 안 됩니다: {asked}"
        );
    }
}

#[test]
/// A `$dnsrewrite` rule counts once for each query it answers, and not at all when an exception
/// lifts it.
fn a_dnsrewrite_rule_counts_only_the_queries_it_answers() {
    let parts = from_list(
        &[
            "||gone.example^$dnsrewrite=NXDOMAIN",
            "||lifted.example^$dnsrewrite=NXDOMAIN",
            "@@||lifted.example^$dnsrewrite",
        ],
        &[],
    );
    let engine = engine_with(parts).with_hit_tracking(true);
    for asked in ["gone.example.", "a.gone.example.", "lifted.example."] {
        engine.verdict(&name(asked), RecordType::A, &client());
    }
    assert_eq!(
        rule_hits(&engine),
        vec![("gone.example".to_string(), 2)],
        "답한 규칙은 질의마다 한 번 세고, 예외로 거둔 규칙은 세지 않아야 합니다"
    );
}

#[test]
/// If they disagree, the explanation is false.
fn explain_verdict_agrees_with_verdict() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix("block.test");
    parts.allow.add_exact("allow.test");
    parts.refuse.add_exact("refuse.test");
    parts.rewrite_nodata.add_suffix("nodata.test");
    parts.no_response.add_suffix("quiet.test");
    let eng = engine_with(parts);
    for q in [
        "block.test.",
        "a.block.test.",
        "allow.test.",
        "refuse.test.",
        "x.nodata.test.",
        "x.quiet.test.",
        "free.test.",
    ] {
        let v = eng.verdict(&name(q), RecordType::A, &client());
        let e = eng.explain(&name(q), RecordType::A, &client());
        assert_eq!(
            std::mem::discriminant(&v),
            std::mem::discriminant(&e.verdict),
            "{q}: verdict/explain 일치하지 않습니다"
        );
        // The query path logs this instead of asking explain a second time.
        let r = eng
            .client(client())
            .verdict_with_rule(&name(q), RecordType::A);
        assert_eq!(
            std::mem::discriminant(&v),
            std::mem::discriminant(&r.verdict),
            "{q}"
        );
        if !matches!(v, FilterVerdict::Allow) {
            assert_eq!(
                (r.stage, &r.matched, &r.source),
                (e.stage, &e.matched, &e.source),
                "{q}"
            );
        }
    }
}

#[test]
/// If a block won, one block or refuse rule in another list would make the server answer a name
/// it was meant to hide. A plain allow does not lift no response; only an important allow does.
fn noresponse_sits_between_important_allow_and_important_block() {
    let mut parts = EngineParts::default();
    parts.no_response.add_suffix("quiet.test");
    parts.block_important.add_suffix("quiet.test");
    parts.refuse.add_suffix("quiet.test");
    parts.allow.add_exact("ok.quiet.test");
    parts.allow_important.add_exact("vip.quiet.test");
    parts.regex_no_response.push("^scan[0-9]+\\.test$".into());
    parts.regex_block_important.push("[0-9]+\\.test$".into());
    parts.block_important.add_exact("loud.test");
    parts.refuse.add_exact("refused.test");
    let eng = engine_with(parts);
    let ask = |q: &str| eng.explain(&name(q), RecordType::A, &client());

    let quiet = ask("a.quiet.test.");
    assert!(
        matches!(quiet.verdict, FilterVerdict::Drop),
        "같은 이름의 중요 차단이나 거부 규칙이 무응답을 이겼습니다: {quiet:?}"
    );
    assert_eq!(quiet.stage, MatchStage::NoResponse);
    assert_eq!(quiet.matched.as_deref(), Some("quiet.test"));
    assert!(
        matches!(ask("ok.quiet.test.").verdict, FilterVerdict::Drop),
        "일반 허용이 무응답을 풀었습니다"
    );
    assert_eq!(ask("vip.quiet.test.").stage, MatchStage::ImportantAllow);

    let scan = ask("scan7.test.");
    assert!(
        matches!(scan.verdict, FilterVerdict::Drop),
        "같은 이름의 정규식 중요 차단이 무응답을 이겼습니다: {scan:?}"
    );
    assert_eq!(scan.stage, MatchStage::NoResponse);
    assert_eq!(scan.matched.as_deref(), Some("^scan[0-9]+\\.test$"));

    for loud in ["loud.test.", "loud7.test."] {
        assert_eq!(
            ask(loud).stage,
            MatchStage::ImportantBlock,
            "대조군이 무효입니다: 무응답 규칙이 없는 {loud} 에 중요 차단이 걸리지 않았습니다"
        );
    }
    assert!(
        matches!(
            ask("refused.test.").verdict,
            FilterVerdict::Block(BlockResponse::Refused)
        ),
        "대조군이 무효입니다: 무응답 규칙이 없는 이름의 거부 규칙이 동작하지 않습니다"
    );
}

#[test]
fn allow_wins() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix("example.com");
    parts.allow.add_exact("good.example.com");
    let eng = engine_with(parts);
    assert!(matches!(
        eng.verdict(&name("good.example.com."), RecordType::A, &client()),
        FilterVerdict::Allow
    ));
    assert!(matches!(
        eng.verdict(&name("bad.example.com."), RecordType::A, &client()),
        FilterVerdict::Block(_)
    ));
}

#[test]
fn important_block_beats_allow() {
    let mut parts = EngineParts::default();
    parts.allow.add_suffix("example.com");
    parts.block_important.add_suffix("ads.example.com");
    let eng = engine_with(parts);

    assert!(matches!(
        eng.verdict(&name("ads.example.com."), RecordType::A, &client()),
        FilterVerdict::Block(_)
    ));
}

#[test]
/// The top of the ladder.
fn important_allow_beats_important_block() {
    let mut parts = EngineParts::default();
    parts.block_important.add_suffix("example.com");
    parts.allow_important.add_exact("vip.example.com");
    let eng = engine_with(parts);
    assert!(matches!(
        eng.verdict(&name("vip.example.com."), RecordType::A, &client()),
        FilterVerdict::Allow
    ));
}

#[test]
fn dnstype_block_only_matching_type() {
    let mut parts = EngineParts::default();
    let mut set = DomainSet::default();
    set.add_suffix("noaaaa.example.com");
    parts.typed_block.push((RecordType::AAAA, set));
    let eng = engine_with(parts);
    assert!(matches!(
        eng.verdict(&name("noaaaa.example.com."), RecordType::AAAA, &client()),
        FilterVerdict::Block(_)
    ));

    assert!(matches!(
        eng.verdict(&name("noaaaa.example.com."), RecordType::A, &client()),
        FilterVerdict::Allow
    ));
}

#[test]
fn regex_block_matches() {
    let mut parts = EngineParts::default();
    parts.regex_block.push(r"^ads?\d*\.".to_string());
    let eng = engine_with(parts);
    assert!(matches!(
        eng.verdict(&name("ad3.example.com."), RecordType::A, &client()),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(
        eng.verdict(&name("safe.example.com."), RecordType::A, &client()),
        FilterVerdict::Allow
    ));
}

#[test]
fn non_utf8_label_does_not_bypass_suffix_block() {
    let mut parts = EngineParts::default();
    parts.block.add_suffix("blocked.example");
    let eng = engine_with(parts);

    let evil =
        Name::from_labels(vec![vec![0xff], b"blocked".to_vec(), b"example".to_vec()]).unwrap();
    assert!(
        matches!(
            eng.verdict(&evil, RecordType::A, &client()),
            FilterVerdict::Block(_)
        ),
        "비-UTF8 라벨 접두 질의가 차단돼야 함"
    );

    let ok = Name::from_labels(vec![vec![0xff], b"safe".to_vec(), b"example".to_vec()]).unwrap();
    assert!(matches!(
        eng.verdict(&ok, RecordType::A, &client()),
        FilterVerdict::Allow
    ));
}

#[test]
fn rewrite_exact_and_wildcard() {
    use onetdns_proto::RData;
    let mut parts = EngineParts::default();
    parts.rewrites.add_exact(
        "router.lan",
        RewriteTarget::ip("192.168.1.1".parse().unwrap()),
    );
    parts.rewrites.add_suffix(
        "internal.test",
        RewriteTarget::Records(vec![RData::A(
            "10.0.0.9".parse::<std::net::Ipv4Addr>().unwrap(),
        )]),
    );
    parts.rewrites.add_suffix(
        "b.internal.test",
        RewriteTarget::Records(vec![RData::A(
            "10.0.0.10".parse::<std::net::Ipv4Addr>().unwrap(),
        )]),
    );
    let eng = engine_with(parts);
    assert!(matches!(
        eng.verdict(&name("router.lan."), RecordType::A, &client()),
        FilterVerdict::Rewrite(RewriteTarget::Records(_))
    ));

    let FilterVerdict::Rewrite(RewriteTarget::Records(records)) =
        eng.verdict(&name("a.b.internal.test."), RecordType::A, &client())
    else {
        panic!("가장 구체적인 suffix rewrite 기대");
    };
    assert!(
        matches!(records.as_slice(), [RData::A(ip)] if *ip == "10.0.0.10".parse::<std::net::Ipv4Addr>().unwrap())
    );
}

#[test]
fn refuse_set_returns_refused() {
    let mut parts = EngineParts::default();
    parts.refuse.add_suffix("blocked.test");
    let eng = engine_with(parts);
    assert!(matches!(
        eng.verdict(&name("x.blocked.test."), RecordType::A, &client()),
        FilterVerdict::Block(BlockResponse::Refused)
    ));
}
