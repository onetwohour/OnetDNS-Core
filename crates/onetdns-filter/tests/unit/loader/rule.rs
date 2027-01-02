use super::*;
use onetdns_core::{BlockResponse, ClientInfo, FilterVerdict, MatchStage, Transport};

use crate::engine::testing::{client, name};
use crate::engine::{BlockEngine, ClientPolicy, Rewrite};
use crate::loader::build_from_str;
use crate::loader::testing::verdict;

#[test]
fn network_modifiers_classified_not_applicable() {
    let text = "\
||ads.example.com^$third-party
||cdn.example.com^$script,image
||x.example.com^$domain=foo.com
||real.example.com^$app=org.example
||good.example.com^
";
    let eng = build_from_str(text, "", BlockResponse::NxDomain);
    let r = eng.load_report();
    assert_eq!(r.rules_total, 5);
    assert_eq!(r.not_applicable, 3, "third-party·script,image·domain은 N/A");

    assert_eq!(r.unsupported_modifier.get("app"), Some(&1));
    assert_eq!(r.rules_applied(), 1, "good.example.com만 적용");
    assert!(r.to_json().contains("\"not_applicable\":3"));
}

#[test]
fn a_rule_that_excludes_a_type_takes_every_other_type() {
    let eng = build_from_str("||a.test^$dnstype=MX|~A", "", BlockResponse::NxDomain);
    let blocked = |rtype| {
        let verdict = eng.verdict(&name("a.test"), rtype, &client());
        verdict == FilterVerdict::Block(BlockResponse::NxDomain)
    };
    let types = [RecordType::A, RecordType::MX, RecordType::TXT];
    assert_eq!(types.map(blocked), [false, true, true]);
}

#[test]
fn a_client_rule_without_a_domain_takes_every_name() {
    for rule in ["$client=192.0.2.1", "*$client=192.0.2.1"] {
        let eng = build_from_str(rule, "", BlockResponse::NxDomain);
        let blocked = |address: &str| {
            let source_ip = address.parse().unwrap();
            let client = ClientInfo {
                source_ip,
                ..client()
            };
            let verdict = eng.verdict(&name("a.test"), RecordType::A, &client);
            verdict == FilterVerdict::Block(BlockResponse::NxDomain)
        };
        assert_eq!(
            ["192.0.2.1", "192.0.2.2"].map(blocked),
            [true, false],
            "{rule}"
        );
    }
}

#[test]
fn dnstype_negation_blocks_except_listed() {
    let eng = build_from_str("||tracker.test^$dnstype=~A\n", "", BlockResponse::NxDomain);
    let q = |name: &str, qt: RecordType| {
        let client = ClientInfo {
            source_ip: "127.0.0.1".parse().unwrap(),
            client_id: None,
            transport: Transport::Do53Udp,
            authenticated: false,
        };
        eng.verdict(&Name::from_str(name).unwrap(), qt, &client)
    };
    assert!(
        matches!(q("tracker.test.", RecordType::A), FilterVerdict::Allow),
        "A 제외→통과"
    );
    assert!(
        matches!(
            q("tracker.test.", RecordType::AAAA),
            FilterVerdict::Block(_)
        ),
        "AAAA 차단"
    );
    assert!(
        matches!(q("tracker.test.", RecordType(15)), FilterVerdict::Block(_)),
        "MX 차단"
    );
    assert!(
        matches!(q("clean.test.", RecordType::AAAA), FilterVerdict::Allow),
        "무관 도메인 통과"
    );
}

#[test]
fn parses_mixed_formats() {
    let block = "\
# comment
0.0.0.0 ads.example.com
127.0.0.1 tracking.test localhost
||doubleclick.net^
analytics.bad
";
    let allow = "@@||ads.example.com^\n";
    let eng = build_from_str(block, allow, BlockResponse::NxDomain);

    assert!(matches!(
        verdict(&eng, "ads.example.com."),
        FilterVerdict::Allow
    ));
    assert!(matches!(
        verdict(&eng, "tracking.test."),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(
        verdict(&eng, "x.doubleclick.net."),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(
        verdict(&eng, "analytics.bad."),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(verdict(&eng, "safe.org."), FilterVerdict::Allow));
}

#[test]
fn a_pattern_is_a_domain_only_in_the_characters_of_a_host() {
    let taken: String = (0..=127)
        .map(char::from)
        .filter(|c| looks_like_domain(&format!("a.{c}")))
        .collect();
    assert_eq!(
        taken,
        "-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
    );
}

#[test]
fn important_modifier() {
    let eng = build_from_str(
        "||ads.example.com^$important\n",
        "@@||example.com^\n",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict(&eng, "ads.example.com."),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(
        verdict(&eng, "www.example.com."),
        FilterVerdict::Allow
    ));
}

#[test]
fn badfilter_disables_rule() {
    let eng = build_from_str(
        "||example.com^\n||example.com^$badfilter\n",
        "",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict(&eng, "example.com."),
        FilterVerdict::Allow
    ));
}

#[test]
fn a_type_named_twice_counts_once() {
    let placed = |rule| {
        let mut acc = Accum::new();
        parse_line(rule, &mut acc, false);
        let [block, _] = acc.sets.typed;
        let names = block
            .into_iter()
            .map(|(types, edits)| (types, edits.held()));
        (names.collect::<Vec<_>>(), acc.parts.regexes)
    };
    let types = TypeSet::only(vec![RecordType::A, RecordType::AAAA]);
    let [(typed, _)] = &placed("||typed.example^$dnstype=AAAA|A|AAAA").0[..] else {
        panic!("규칙 하나가 이름 집합 하나에 들어가지 않았습니다");
    };
    assert_eq!(*typed, types);
    for (twice, once) in [
        ("a.b$dnstype=A|MX|A", "a.b$dnstype=A|MX"),
        ("a.b$dnstype=~A|~MX|~A", "a.b$dnstype=~A|~MX"),
        ("/a/$dnstype=A|MX|A", "/a/$dnstype=A|MX"),
    ] {
        assert!(placed(twice) == placed(once), "{twice}");
    }
}

#[test]
fn a_rule_with_conditions_of_two_kinds_applies_only_where_both_hold() {
    let engine = build_from_str(
        "||one.test^$client=10.0.0.0/8,dnstype=AAAA|MX\n\
         ||two.test^$ctag=kids,dnstype=~A\n\
         ||three.test^$denyallow=ok.three.test,dnstype=TXT\n\
         /^four\\./$client=10.0.0.0/8,dnstype=AAAA\n",
        "",
        BlockResponse::NxDomain,
    );
    let policy = ClientPolicy::with_options(
        vec!["10.7.0.0/16".parse().unwrap()],
        vec![],
        vec!["kids".into()],
        &[],
        &[],
        false,
        None,
    );
    let engine = engine.with_clients(vec![policy]);
    let blocked = |asked: &str, qtype, address: &str| {
        let client = ClientInfo {
            source_ip: address.parse().unwrap(),
            ..client()
        };
        let verdict = engine.verdict(&name(asked), qtype, &client);
        matches!(verdict, FilterVerdict::Block(_))
    };
    let (a, aaaa, txt) = (RecordType::A, RecordType::AAAA, RecordType::TXT);
    for (asked, qtype, address, expected) in [
        ("x.one.test.", aaaa, "10.1.1.1", true),
        ("x.one.test.", a, "10.1.1.1", false),
        ("x.one.test.", aaaa, "192.0.2.1", false),
        ("two.test.", aaaa, "10.7.1.1", true),
        ("two.test.", a, "10.7.1.1", false),
        ("two.test.", aaaa, "10.1.1.1", false),
        ("three.test.", txt, "10.1.1.1", true),
        ("three.test.", a, "10.1.1.1", false),
        ("ok.three.test.", txt, "10.1.1.1", false),
        ("four.test.", aaaa, "10.1.1.1", true),
        ("four.test.", a, "10.1.1.1", false),
        ("four.test.", aaaa, "192.0.2.1", false),
    ] {
        assert_eq!(
            blocked(asked, qtype, address),
            expected,
            "{asked} {qtype:?} {address}"
        );
    }
}

#[test]
fn a_rewrite_with_conditions_rewrites_only_where_they_hold() {
    let engine = build_from_str(
        "||one.test^$dnsrewrite=192.0.2.1,client=10.0.0.0/8\n\
         ||one.test^$client=10.0.0.0/8\n\
         ||two.test^$dnsrewrite=192.0.2.2,dnstype=A\n\
         ||codes.test^$dnsrewrite=REFUSED,dnstype=A\n\
         ||codes.test^$dnsrewrite=NODATA,dnstype=MX\n\
         ||codes.test^$dnsrewrite=NORESPONSE,dnstype=TXT\n\
         ||codes.test^$dnsrewrite=NXDOMAIN,dnstype=AAAA\n\
         /^four\\./$dnsrewrite=192.0.2.4,dnstype=A\n\
         ||lifted.test^$dnsrewrite=192.0.2.5,client=10.0.0.0/8\n\
         @@||lifted.test^$dnsrewrite=192.0.2.5\n\
         ||lifted.test^$dnsrewrite=192.0.2.6,client=10.0.0.0/8\n",
        "",
        BlockResponse::ZeroIp,
    );
    let explain = |asked: &str, qtype, address: &str| {
        let client = ClientInfo {
            source_ip: address.parse().unwrap(),
            ..client()
        };
        let found = engine.explain(&name(asked), qtype, &client);
        (found.stage, found.verdict)
    };
    let ip = |text: &str| {
        let target = RewriteTarget::ip(text.parse::<IpAddr>().unwrap());
        (
            MatchStage::ClientRuleRewrite,
            FilterVerdict::Rewrite(target),
        )
    };
    let code = |verdict| (MatchStage::ClientRuleRewrite, verdict);
    let allowed = (MatchStage::DefaultAllow, FilterVerdict::Allow);
    let (a, aaaa) = (RecordType::A, RecordType::AAAA);
    for (asked, qtype, address, expected) in [
        ("x.one.test.", a, "10.1.1.1", ip("192.0.2.1")),
        ("x.one.test.", a, "192.0.2.9", allowed.clone()),
        ("two.test.", a, "10.1.1.1", ip("192.0.2.2")),
        ("two.test.", aaaa, "10.1.1.1", allowed.clone()),
        (
            "codes.test.",
            a,
            "10.1.1.1",
            code(FilterVerdict::Block(BlockResponse::Refused)),
        ),
        (
            "codes.test.",
            RecordType::MX,
            "10.1.1.1",
            code(FilterVerdict::Block(BlockResponse::NoData)),
        ),
        (
            "codes.test.",
            RecordType::TXT,
            "10.1.1.1",
            code(FilterVerdict::Drop),
        ),
        (
            "codes.test.",
            aaaa,
            "10.1.1.1",
            code(FilterVerdict::Block(BlockResponse::ZeroIp)),
        ),
        ("codes.test.", RecordType::NS, "10.1.1.1", allowed.clone()),
        ("four.test.", a, "10.1.1.1", ip("192.0.2.4")),
        ("four.test.", aaaa, "10.1.1.1", allowed),
        ("lifted.test.", a, "10.1.1.1", ip("192.0.2.6")),
    ] {
        assert_eq!(
            explain(asked, qtype, address),
            expected,
            "{asked} {qtype:?}"
        );
    }
}

#[test]
fn a_condition_that_would_be_lost_leaves_the_rule_out() {
    for (rule, reason) in [
        (
            "@@||a.test^$dnsrewrite,client=tv",
            "Unsupported modifier: $dnsrewrite",
        ),
        (
            "@@/^a/$dnsrewrite=192.0.2.1,dnstype=A",
            "Unsupported modifier: $dnsrewrite",
        ),
        (
            "||a.test^$dnsrewrite,client=tv",
            "Not a valid domain or rule pattern",
        ),
        (
            "||a.test^$dnsrewrite=?,dnstype=A",
            "Not a valid domain or rule pattern",
        ),
        ("||?^$client=tv", "Not a valid domain or rule pattern"),
    ] {
        assert_eq!(
            validate_rule(rule, false),
            Err(reason.to_string()),
            "{rule}"
        );
        let mut acc = Accum::new();
        parse_line(rule, &mut acc, false);
        assert_eq!(acc.parts.report.rules_skipped, 1, "{rule}");
        assert!(acc.into_parts().client_rules.is_empty(), "{rule}");
    }
    assert_eq!(validate_rule("*$client=tv,dnstype=A", false), Ok(()));
}

#[test]
fn badfilter_cancels_a_type_rule_only_with_the_same_types() {
    let types_of = |text: &str| {
        let mut acc = Accum::new();
        text.lines()
            .for_each(|line| parse_line(line, &mut acc, false));
        let names = acc.into_parts().typed_block.entries().into_iter();
        names.map(|(name, _)| name).collect::<Vec<_>>()
    };
    let rule = "||a.test^$dnstype=A|MX\n";
    assert_eq!(
        types_of(&[rule, "||a.test^$dnstype=MX,badfilter"].concat()),
        ["a.test"]
    );
    assert_eq!(
        types_of(&[rule, "||a.test^$dnstype=~A|~MX,badfilter"].concat()),
        ["a.test"]
    );
    assert!(types_of(&[rule, "||a.test^$dnstype=MX|A,badfilter"].concat()).is_empty());
}

#[test]
fn an_unsupported_modifier_counts_once() {
    let mut acc = Accum::new();
    parse_line("a.b$modifier", &mut acc, false);
    let once = acc.held();
    assert!(once > 0);
    parse_line("c.d$modifier", &mut acc, false);
    assert_eq!(acc.held(), once);
    assert_eq!(acc.parts.report.unsupported_modifier["modifier"], 2);
}

#[test]
fn a_cancelled_rule_leaves_the_others_as_if_it_was_never_written() {
    let placed = |lines: [&str; 3]| {
        let mut acc = Accum::new();
        for line in lines {
            parse_line(line, &mut acc, false);
        }
        let parts = acc.into_parts();
        let target = |rewrite: &Rewrite| format!("{:?}", rewrite.target);
        let exact = parts.rewrites.exact.iter();
        let exact = exact.map(|(name, rewrite)| (name.clone(), true, vec![target(rewrite)]));
        let rules = parts.rewrites.rules.iter();
        let rules = rules.map(|(name, rules)| {
            let targets = rules.iter().map(target).collect();
            (name.clone(), false, targets)
        });
        let mut rewrites: Vec<(_, _, Vec<String>)> = exact.chain(rules).collect();
        rewrites.sort();
        let rules = (parts.regexes, parts.client_rules, parts.rewrite_exceptions);
        assert_eq!(parts.report.rules_skipped, 0);
        (rules, rewrites)
    };
    for (one, other) in [
        (
            "||x.example^$dnsrewrite=192.0.2.1",
            "||x.example^$dnsrewrite=192.0.2.2",
        ),
        (
            "||x.example^$dnsrewrite=192.0.2.1",
            "||y.example^$dnsrewrite=192.0.2.1",
        ),
        ("||x.example^$dnsrewrite=192.0.2.1", "192.0.2.1 x.example"),
        ("192.0.2.1 x.example", "192.0.2.1 y.example"),
        (
            "||X.Example^$dnsrewrite=192.0.2.1",
            "||y.example^$dnsrewrite=192.0.2.1",
        ),
        ("/x/", "/x/$important"),
        ("/x/", "/y/"),
        ("||x.example^$client=a", "||x.example^$client=b"),
        (
            "@@||x.example^$dnsrewrite",
            "@@||x.example^$dnsrewrite=NXDOMAIN",
        ),
    ] {
        for (kept, gone) in [(one, other), (other, one)] {
            let join = if gone.contains('$') { ',' } else { '$' };
            let cancel = format!("{gone}{join}badfilter");
            let alone = placed([kept, "", ""]);
            assert_eq!(placed([kept, gone, &cancel]), alone, "{gone}");
            assert_eq!(placed([&cancel, gone, kept]), alone, "{gone}");
            assert_ne!(placed([kept, gone, ""]), alone, "{gone}");
        }
    }
}

#[test]
fn badfilter_cancels_only_the_rule_written_the_same_way() {
    let rules = "\
||imp.example^$important
||imp.example^$badfilter
||typed.example^$dnstype=AAAA
||typed.example^$badfilter
||gone-typed.example^$dnstype=AAAA
||gone-typed.example^$dnstype=AAAA,badfilter
/^re\\./$important
/^re\\./$badfilter
||both.example^
@@||both.example^
@@||both.example^$badfilter
||cl.example^$client=10.0.0.0/8
||cl.example^$client=10.0.0.0/8,badfilter
||only-bad.example^$dnsrewrite=192.0.2.1,badfilter
";
    let eng = build_from_str(rules, "", BlockResponse::NxDomain);
    let ask = |name: &str, qtype: RecordType, source: &str| {
        let client = ClientInfo {
            source_ip: source.parse().unwrap(),
            client_id: None,
            transport: Transport::Do53Udp,
            authenticated: false,
        };
        eng.verdict(&Name::from_str(name).unwrap(), qtype, &client)
    };
    let local = "127.0.0.1";
    let blocked = |v: FilterVerdict| matches!(v, FilterVerdict::Block(_));
    let allowed = |v: FilterVerdict| matches!(v, FilterVerdict::Allow);

    assert!(blocked(ask("imp.example.", RecordType::A, local)));
    assert!(blocked(ask("typed.example.", RecordType::AAAA, local)));
    assert!(allowed(ask("gone-typed.example.", RecordType::AAAA, local)));
    assert!(blocked(ask("re.example.", RecordType::A, local)));
    assert!(
        blocked(ask("both.example.", RecordType::A, local)),
        "the allow rule was cancelled, so the block rule applies"
    );
    assert!(allowed(ask("cl.example.", RecordType::A, "10.1.2.3")));
    assert!(
        allowed(ask("only-bad.example.", RecordType::A, local)),
        "a badfilter rule must not add a rule of its own"
    );
}

#[test]
fn dnsrewrite_to_ip() {
    let eng = build_from_str(
        "||rw.example.com^$dnsrewrite=1.2.3.4\n",
        "",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict(&eng, "rw.example.com."),
        FilterVerdict::Rewrite(_)
    ));
}

#[test]
fn regex_dnsrewrite_to_ip() {
    let eng = build_from_str(
        "/^[a-z0-9]{32}\\.t\\.e\\.s\\.t\\.onetwohour\\.com$/$dnsrewrite=158.247.221.46\n",
        "",
        BlockResponse::NxDomain,
    );
    match verdict(
        &eng,
        "0123456789abcdef0123456789abcdef.t.e.s.t.onetwohour.com.",
    ) {
        FilterVerdict::Rewrite(RewriteTarget::Records(rs)) => {
            assert_eq!(
                rs,
                vec![onetdns_proto::RData::A("158.247.221.46".parse().unwrap())]
            )
        }
        o => panic!("Rewrite 기대, {o:?}"),
    }
    assert!(
        matches!(
            verdict(&eng, "short.t.e.s.t.onetwohour.com."),
            FilterVerdict::Allow
        ),
        "패턴이 일치하지 않으면 통과"
    );
}

fn verdict_for(engine: &BlockEngine, q: &str, rtype: RecordType) -> FilterVerdict {
    let client = ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    };
    engine.verdict(&Name::from_str(q).unwrap(), rtype, &client)
}

fn rewrites_to(verdict: FilterVerdict, ip: &str) -> bool {
    matches!(verdict, FilterVerdict::Rewrite(t) if t == RewriteTarget::ip(ip.parse().unwrap()))
}

#[test]
fn allow_dnsrewrite_lifts_rules_with_its_value() {
    let eng = build_from_str(
        "||example.com^$dnsrewrite=192.0.2.1\n||sub.example.com^$dnsrewrite=192.0.2.2\n",
        "||sub.example.com^$dnsrewrite=192.0.2.2\n\
             ||only-allow.example^$dnsrewrite=192.0.2.3\n\
             ||only-allow.example^$dnsrewrite=NXDOMAIN\n",
        BlockResponse::NxDomain,
    );
    assert!(rewrites_to(verdict(&eng, "example.com."), "192.0.2.1"));
    assert!(
        rewrites_to(verdict(&eng, "deep.sub.example.com."), "192.0.2.1"),
        "the rule for the parent still applies"
    );
    assert!(matches!(
        verdict(&eng, "only-allow.example."),
        FilterVerdict::Allow
    ));
}

#[test]
fn allow_dnsrewrite_without_value_lifts_every_rewrite_below_it() {
    let eng = build_from_str(
        "||example.org^$dnsrewrite=192.0.2.1\n\
             ||refused.example^$dnsrewrite=REFUSED\n\
             ||refused.example^\n\
             192.0.2.7 keep.example.org\n",
        "@@||keep.example.org^$dnsrewrite\n@@||refused.example^$dnsrewrite\n",
        BlockResponse::NxDomain,
    );
    assert!(rewrites_to(verdict(&eng, "example.org."), "192.0.2.1"));
    assert!(rewrites_to(
        verdict(&eng, "other.example.org."),
        "192.0.2.1"
    ));
    assert!(
        rewrites_to(verdict(&eng, "keep.example.org."), "192.0.2.7"),
        "a hosts line is not a $dnsrewrite rule"
    );
    assert!(matches!(
        verdict(&eng, "deep.keep.example.org."),
        FilterVerdict::Allow
    ));
    assert!(
        matches!(
            verdict(&eng, "refused.example."),
            FilterVerdict::Block(BlockResponse::NxDomain)
        ),
        "a plain block rule still applies"
    );
}

#[test]
fn allow_dnsrewrite_on_one_name_lifts_each_value_and_covers_only_names_under_it() {
    let eng = build_from_str(
        "||example.net^$dnsrewrite=REFUSED\n\
             ||example.net^$dnsrewrite=NODATA\n\
             ||notexample.net^$dnsrewrite=REFUSED\n",
        "@@||example.net^$dnsrewrite=REFUSED\n@@||example.net^$dnsrewrite=NODATA\n",
        BlockResponse::NxDomain,
    );
    assert!(
        matches!(verdict(&eng, "a.b.example.net."), FilterVerdict::Allow),
        "같은 이름의 예외 둘이 각자의 값을 모두 풀어야 합니다"
    );
    assert!(
        matches!(
            verdict(&eng, "notexample.net."),
            FilterVerdict::Block(BlockResponse::Refused)
        ),
        "이름 끝만 같은 다른 이름에는 예외가 미치지 않습니다"
    );
}

#[test]
fn allow_dnsrewrite_lifts_response_codes() {
    let eng = build_from_str(
        "||quiet.example^$dnsrewrite=NORESPONSE\n\
             /^nx[0-9]\\./$dnsrewrite=NXDOMAIN\n\
             ||nd.example^$dnsrewrite=NODATA\n\
             ||both.example^\n\
             ||both.example^$dnsrewrite=NXDOMAIN\n\
             ||both.example^$badfilter\n",
        "||quiet.example^$dnsrewrite=NORESPONSE\n\
             /^nx1\\./$dnsrewrite=NXDOMAIN\n\
             ||nd.example^$dnsrewrite=REFUSED\n",
        BlockResponse::Refused,
    );
    assert!(matches!(
        verdict(&eng, "quiet.example."),
        FilterVerdict::Allow
    ));
    assert!(matches!(
        verdict(&eng, "nx1.example."),
        FilterVerdict::Allow
    ));
    assert!(matches!(
        verdict(&eng, "nx2.example."),
        FilterVerdict::Block(BlockResponse::Refused)
    ));
    assert!(
        matches!(
            verdict(&eng, "nd.example."),
            FilterVerdict::Block(BlockResponse::NoData)
        ),
        "another value is not lifted"
    );
    assert!(
        matches!(verdict(&eng, "both.example."), FilterVerdict::Block(_)),
        "$badfilter cancels only the rule written the same way"
    );
}

#[test]
fn allow_rules_with_dnstype_allow_only_those_types() {
    let eng = build_from_str(
        "||typed.example^\n||except.example^\n/^rx\\./\n",
        "||typed.example^$dnstype=TXT\n@@||except.example^$dnstype=~A\n/^rx\\./$dnstype=MX\n",
        BlockResponse::NxDomain,
    );
    let blocked = |q: &str, rtype| matches!(verdict_for(&eng, q, rtype), FilterVerdict::Block(_));
    assert!(blocked("typed.example.", RecordType::A));
    assert!(!blocked("sub.typed.example.", RecordType::TXT));
    assert!(blocked("except.example.", RecordType::A));
    assert!(!blocked("except.example.", RecordType::AAAA));
    assert!(blocked("rx.example.", RecordType::A));
    assert!(!blocked("rx.example.", RecordType::MX));
}

#[test]
fn hosts_line_in_an_allow_list_only_exempts_the_name() {
    let eng = build_from_str(
        "||hosts-allow.example^\n",
        "192.0.2.8 hosts-allow.example\n",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict(&eng, "hosts-allow.example."),
        FilterVerdict::Allow
    ));
    assert!(matches!(
        verdict(&eng, "sub.hosts-allow.example."),
        FilterVerdict::Block(_)
    ));
}

#[test]
fn dnsrewrite_full_form_without_value_answers_with_the_code() {
    let eng = build_from_str(
        "||rf.example^$dnsrewrite=REFUSED;;\n||nx.example^$dnsrewrite=NXDOMAIN;;\n",
        "",
        BlockResponse::ZeroIp,
    );
    assert!(matches!(
        verdict(&eng, "rf.example."),
        FilterVerdict::Block(BlockResponse::Refused)
    ));
    assert!(matches!(
        verdict(&eng, "nx.example."),
        FilterVerdict::Block(BlockResponse::ZeroIp)
    ));
}

#[test]
fn regex_dnsrewrite_status_values() {
    let eng = build_from_str(
        "/^rf\\./$dnsrewrite=REFUSED\n/^nd\\./$dnsrewrite=NODATA\n/^nx\\./$dnsrewrite=NXDOMAIN\n",
        "",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict(&eng, "rf.example.com."),
        FilterVerdict::Block(BlockResponse::Refused)
    ));
    assert!(matches!(
        verdict(&eng, "nd.example.com."),
        FilterVerdict::Block(BlockResponse::NoData)
    ));
    assert!(matches!(
        verdict(&eng, "nx.example.com."),
        FilterVerdict::Block(_)
    ));
}

#[test]
fn regex_allow_rule_with_at_at() {
    let eng = build_from_str(
        "||metrics.example.com^\n",
        "@@/^metrics\\.example\\.com$/\n",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict(&eng, "metrics.example.com."),
        FilterVerdict::Allow
    ));

    let eng = build_from_str(
        "||metrics.example.com^\n@@/^metrics\\.example\\.com$/\n",
        "",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict(&eng, "metrics.example.com."),
        FilterVerdict::Allow
    ));
}

#[test]
fn regex_important_beats_plain_allow() {
    let eng = build_from_str(
        "/banner\\./$important\n",
        "@@||banner.example.com^\n",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict(&eng, "banner.example.com."),
        FilterVerdict::Block(_)
    ));
}

#[test]
fn regex_dnstype_blocks_only_listed() {
    let eng = build_from_str("/^svc\\./$dnstype=HTTPS\n", "", BlockResponse::NxDomain);
    let client = ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    };
    let q = |qt: RecordType| eng.verdict(&Name::from_str("svc.example.com.").unwrap(), qt, &client);
    assert!(matches!(q(RecordType::HTTPS), FilterVerdict::Block(_)));
    assert!(matches!(q(RecordType::A), FilterVerdict::Allow));
}

#[test]
fn dnstype_reads_every_registered_type() {
    let eng = build_from_str(
        "||dane.test^$dnstype=TLSA|type65\n",
        "",
        BlockResponse::NxDomain,
    );
    let blocked = |rtype| {
        matches!(
            verdict_for(&eng, "dane.test.", rtype),
            FilterVerdict::Block(_)
        )
    };
    assert!(blocked(RecordType::TLSA));
    assert!(blocked(RecordType::HTTPS));
    assert!(!blocked(RecordType::A));
}

#[test]
fn regex_dnstype_negation() {
    let eng = build_from_str("/^svc\\./$dnstype=~A\n", "", BlockResponse::NxDomain);
    let client = ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    };
    let q = |qt: RecordType| eng.verdict(&Name::from_str("svc.example.com.").unwrap(), qt, &client);
    assert!(matches!(q(RecordType::A), FilterVerdict::Allow));
    assert!(matches!(q(RecordType::AAAA), FilterVerdict::Block(_)));
}

#[test]
fn regex_client_modifier_with_cidr_slash() {
    let eng = build_from_str("/^cam\\./$client=10.0.0.0/8\n", "", BlockResponse::NxDomain);
    let q = |ip: &str| {
        let client = ClientInfo {
            source_ip: ip.parse().unwrap(),
            client_id: None,
            transport: Transport::Do53Udp,
            authenticated: false,
        };
        eng.verdict(
            &Name::from_str("cam.example.com.").unwrap(),
            RecordType::A,
            &client,
        )
    };
    assert!(matches!(q("10.1.2.3"), FilterVerdict::Block(_)));
    assert!(matches!(q("192.168.1.1"), FilterVerdict::Allow));
}

#[test]
fn regex_badfilter_cancels_rule() {
    let eng = build_from_str(
        "/^ads\\./\n/^ads\\./$badfilter\n",
        "",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict(&eng, "ads.example.com."),
        FilterVerdict::Allow
    ));
}

#[test]
fn regex_unsupported_modifier_reported() {
    let eng = build_from_str("/^x\\./$removeparam=id\n", "", BlockResponse::NxDomain);
    let r = eng.load_report();
    assert_eq!(r.rules_skipped, 1);
    assert_eq!(r.not_applicable, 1, "웹 필터 수식어는 N/A로 집계");
    assert!(matches!(
        verdict(&eng, "x.example.com."),
        FilterVerdict::Allow
    ));
}

#[test]
fn validate_rule_reports_reasons() {
    assert!(validate_rule("||ads.example.com^", false).is_ok());
    assert!(validate_rule("@@||example.com^$important", false).is_ok());
    assert!(validate_rule(
        "/^[a-z0-9]{32}\\.t\\.e\\.s\\.t\\.onetwohour\\.com$/$dnsrewrite=158.247.221.46",
        false
    )
    .is_ok());
    assert!(validate_rule("0.0.0.0 ads.example.com", false).is_ok());

    assert!(validate_rule("", false).is_err(), "빈 규칙");
    assert!(validate_rule("! comment", false).is_err(), "주석");
    assert!(
        validate_rule("/unclosed", false).is_err(),
        "닫는 슬래시 없음"
    );
    assert!(
        validate_rule("/(*bad/", false).is_err(),
        "정규식 컴파일 실패"
    );
    let e = validate_rule("||x.example.com^$app=org.example", false).unwrap_err();
    assert!(e.contains("app"), "지원하지 않는 수식어 이름 포함: {e}");
    assert!(
        validate_rule("||x.example.com^$third-party", false).is_err(),
        "웹 필터 수식어"
    );
    assert!(
        validate_rule("not a domain !!", false).is_err(),
        "잘못된 패턴"
    );
    assert!(validate_rule("||x.example^$dnsrewrite", true).is_ok());
    assert!(validate_rule("@@||x.example^$dnsrewrite=1.2.3.4", false).is_ok());
    assert!(
        validate_rule("||x.example^$dnsrewrite", false).is_err(),
        "a block rule needs a value"
    );
    assert!(validate_rule("||x.example^$dnstype=A", true).is_ok());
    assert!(validate_rule("@@||x.example^$dnstype=~A", false).is_ok());
    assert!(
        validate_rule("||rw.example.com^$dnsrewrite=???", false).is_err(),
        "해석 불가 dnsrewrite 값"
    );
}

#[test]
fn dnsrewrite_nodata_is_empty_noerror() {
    for rule in [
        "$dnsrewrite=NODATA",
        "$dnsrewrite=NOERROR",
        "$dnsrewrite=NODATA;A;",
    ] {
        let eng = build_from_str(
            &format!("||nd.example.com^{rule}\n"),
            "",
            BlockResponse::NxDomain,
        );
        assert!(
            matches!(
                verdict(&eng, "nd.example.com."),
                FilterVerdict::Block(BlockResponse::NoData)
            ),
            "{rule} → NODATA 기대"
        );
    }
}

#[test]
fn dnsrewrite_noresponse_drops_names_and_patterns() {
    let rules = "\
||quiet.example^$dnsrewrite=NORESPONSE
/^scan[0-9]+\\.example$/$dnsrewrite=noresponse
||gone.example^$dnsrewrite=NORESPONSE
||gone.example^$dnsrewrite=NORESPONSE,badfilter
";
    let eng = build_from_str(rules, "", BlockResponse::NxDomain);
    for name in ["quiet.example.", "www.quiet.example.", "scan42.example."] {
        assert!(
            matches!(verdict(&eng, name), FilterVerdict::Drop),
            "{name} 이 무응답 판정을 받지 않았습니다"
        );
    }
    assert!(
        matches!(verdict(&eng, "gone.example."), FilterVerdict::Allow),
        "badfilter 가 무응답 규칙을 빼지 못했습니다"
    );
    assert!(
        matches!(verdict(&eng, "scan.example."), FilterVerdict::Allow),
        "대조군이 무효입니다: 규칙에 없는 이름이 막혔습니다"
    );
    assert!(validate_rule("||quiet.example^$dnsrewrite=NORESPONSE", false).is_ok());
    assert!(validate_rule("/^scan[0-9]+\\.example$/$dnsrewrite=NORESPONSE", false).is_ok());
}

#[test]
fn client_modifier_skipped() {
    let eng = build_from_str(
        "||x.example.com^$client=10.0.0.0/8\n",
        "",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict(&eng, "x.example.com."),
        FilterVerdict::Allow
    ));
}

fn verdict_from(engine: &BlockEngine, q: &str, ip: &str, id: Option<&str>) -> FilterVerdict {
    let client = ClientInfo {
        source_ip: ip.parse().unwrap(),
        client_id: id.map(Into::into),
        transport: Transport::Do53Udp,
        authenticated: false,
    };
    engine.verdict(&Name::from_str(q).unwrap(), RecordType::A, &client)
}

#[test]
fn client_modifier_targets_matching_client() {
    let eng = build_from_str(
        "||ads.example.com^$client=10.0.0.0/8\n||t.example.com^$client=~10.1.1.1\n",
        "",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict_from(&eng, "ads.example.com.", "10.2.3.4", None),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(
        verdict_from(&eng, "ads.example.com.", "192.168.1.5", None),
        FilterVerdict::Allow
    ));

    assert!(matches!(
        verdict_from(&eng, "t.example.com.", "10.1.1.1", None),
        FilterVerdict::Allow
    ));
    assert!(matches!(
        verdict_from(&eng, "t.example.com.", "10.1.1.2", None),
        FilterVerdict::Block(_)
    ));
}

#[test]
fn client_modifier_matches_client_id() {
    let eng = build_from_str(
        "||g.example.com^$client=Kids-Tablet\n||m.example.com^$client=AA-BB-CC-DD-EE-0F\n",
        "",
        BlockResponse::NxDomain,
    );
    assert!(
        matches!(
            verdict_from(&eng, "g.example.com.", "10.0.0.1", Some("kids-tablet")),
            FilterVerdict::Block(_)
        ),
        "대문자로 적은 ID 도 질의의 ID 와 맞아야 합니다"
    );
    assert!(
        matches!(
            verdict_from(
                &eng,
                "m.example.com.",
                "10.0.0.1",
                Some("aa:bb:cc:dd:ee:0f")
            ),
            FilterVerdict::Block(_)
        ),
        "하이픈으로 적은 MAC 도 이웃 표의 주소와 맞아야 합니다"
    );
    assert!(matches!(
        verdict_from(&eng, "g.example.com.", "10.0.0.1", None),
        FilterVerdict::Allow
    ));
}

#[test]
fn denyallow_modifier_excepts_domains() {
    let eng = build_from_str(
        "||example.org^$denyallow=safe.example.org\n",
        "",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict(&eng, "ads.example.org."),
        FilterVerdict::Block(_)
    ));
    assert!(matches!(
        verdict(&eng, "safe.example.org."),
        FilterVerdict::Allow
    ));
    assert!(matches!(
        verdict(&eng, "www.safe.example.org."),
        FilterVerdict::Allow
    ));
}

#[test]
fn ctag_modifier_matches_client_tags() {
    let eng = build_from_str(
        "||game.example.com^$ctag=kids\n",
        "",
        BlockResponse::NxDomain,
    )
    .with_clients(vec![crate::engine::ClientPolicy::with_options(
        vec!["10.0.0.5/32".parse().unwrap()],
        vec![],
        vec!["kids".to_string()],
        &[],
        &[],
        false,
        None,
    )]);
    assert!(
        matches!(
            verdict_from(&eng, "game.example.com.", "10.0.0.5", None),
            FilterVerdict::Block(_)
        ),
        "kids 태그 클라 차단"
    );
    assert!(
        matches!(
            verdict_from(&eng, "game.example.com.", "10.0.0.9", None),
            FilterVerdict::Allow
        ),
        "태그 없는 클라 통과"
    );
}

#[test]
fn client_rule_exception_wins() {
    let eng = build_from_str(
        "||news.example.com^\n@@||news.example.com^$client=10.0.0.5\n",
        "",
        BlockResponse::NxDomain,
    );
    assert!(matches!(
        verdict_from(&eng, "news.example.com.", "10.0.0.5", None),
        FilterVerdict::Allow
    ));
    assert!(matches!(
        verdict_from(&eng, "news.example.com.", "10.0.0.6", None),
        FilterVerdict::Block(_)
    ));
}
