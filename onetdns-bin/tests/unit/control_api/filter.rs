use super::*;

#[test]
fn a_rule_names_the_client_it_is_for() {
    let json = |client: Option<&str>| {
        let top = onetdns_filter::RuleHits {
            rule: "ads.example".to_string(),
            kind: onetdns_filter::RuleKind::LocalZone,
            client: client.map(str::to_string),
            hits: 3,
        };
        array([&top], write_top_rule).to_string()
    };
    assert_eq!(
        json(Some("kid's \"tablet\"")),
        r#"[{"rule":"ads.example","kind":"local_zone","client":"kid's \"tablet\"","hits":3}]"#
    );
    assert_eq!(
        json(None),
        r#"[{"rule":"ads.example","kind":"local_zone","client":null,"hits":3}]"#
    );
}

#[test]
fn a_source_tells_a_file_from_a_subscription_and_the_rules_of_no_list() {
    for (source, expected) in [
        (Some("https://lists.example/ads.txt"), "url"),
        (Some("/etc/OnetDNS/inline"), "file"),
        (Some("inline"), "file"),
        (None, "inline"),
    ] {
        let stats = [onetdns_filter::SourceStat {
            source: source.map(str::to_string),
            rules: 2,
            hits: 1,
        }];
        let text = array(&stats, write_source).to_string();
        let json = onetdns_core::json::parse(&text).unwrap();
        let json = &json.as_array().unwrap()[0];
        let text = |key: &str| json.get(key).and_then(Json::as_str).unwrap().to_string();
        assert_eq!(text("kind"), expected);
        assert_eq!(text("source"), source.unwrap_or("inline"));
    }
}

#[test]
fn control_backup_reads_the_fields_it_knows() {
    let current = r#"{"block":["ads.example"],"allow":[],"services":["youtube"],"refused_domains":["internal.example"],"safe_search":true}"#;
    let parsed = parse_control_backup(current).unwrap();
    assert_eq!(parsed.0, ["ads.example"]);
    assert!(parsed.1.is_empty());
    assert_eq!(parsed.2, ["youtube"]);
    assert_eq!(parsed.3, ["internal.example"]);
    assert!(parsed.4);
    for later in [
        current.replacen('{', r#"{"version":1,"#, 1),
        current.replacen('}', r#","rewrites":[{"domain":"a.example"}]}"#, 1),
    ] {
        assert_eq!(parse_control_backup(&later), Ok(parsed.clone()), "{later}");
    }

    assert!(parse_control_backup("[]").is_err());
    assert!(parse_control_backup(&current.replacen(",\"allow\":[]", "", 1)).is_err());
    assert!(parse_control_backup(&current.replacen(
        ",\"refused_domains\":[\"internal.example\"]",
        "",
        1
    ))
    .is_err());
    assert!(parse_control_backup(&current.replacen(
        "\"block\":[\"ads.example\"]",
        "\"block\":[1]",
        1
    ))
    .is_err());
}

#[test]
fn user_rules_are_validated_and_classified() {
    let mut cfg = Config::default();
    let exception = "@@||ok.example.com^";
    set_user_rule(&mut cfg, exception, false, true).unwrap();
    assert!(
        cfg.block_rules.is_empty(),
        "예외 규칙을 차단 목록에 넣었습니다"
    );
    assert_eq!(cfg.allow_rules, [exception]);

    for _ in 0..2 {
        set_user_rule(&mut cfg, " ||ads.example.com^ ", false, true).unwrap();
    }
    assert_eq!(cfg.block_rules, ["||ads.example.com^"]);

    let unsupported = "||x.example.com^$app=org.example";
    let error = set_user_rule(&mut cfg, unsupported, false, true).unwrap_err();
    assert!(error.contains("app"), "{error}");

    set_user_rule(&mut cfg, exception, false, false).unwrap();
    assert!(cfg.allow_rules.is_empty());

    let lift = "||rw.example.com^$dnsrewrite";
    set_user_rule(&mut cfg, lift, false, true).expect_err("a block rule needs a value");
    set_user_rule(&mut cfg, lift, true, true).unwrap();
    assert_eq!(cfg.allow_rules, [lift]);
}

#[test]
fn an_edit_writes_only_the_settings_it_changes() {
    let text = "# 서비스\nblocked_services = [\n  \"YouTube\", # 아이 방\n]\n# 거절\nrefused_domains = [\n  \"Internal.Example.\",\n]\n";
    let out = edit_filter_settings(text, |cfg| {
        set_refused_domain(cfg, "internal.example", false)?;
        cfg.safe_search = true;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        out,
        "# 서비스\nblocked_services = [\n  \"YouTube\", # 아이 방\n]\n# 거절\nrefused_domains = []\nsafe_search = true\n"
    );
    assert_eq!(edit_filter_settings(&out, |_| Ok(())).unwrap(), out);
}
