use super::*;

#[test]
fn update_policy_grant_deny_matching() {
    let rules: UpdatePolicy = [
        UpdateRule::new(false, "*", "locked.example", vec![]).unwrap(),
        UpdateRule::new(true, "dhcp-key", "*.dyn.example", vec![1, 28]).unwrap(),
    ]
    .into_iter()
    .collect();

    let identity = Name::from_str("dhcp-key").unwrap();
    let upper_identity = Name::from_str("DHCP-KEY").unwrap();
    let other_identity = Name::from_str("other").unwrap();
    let locked = Name::from_str("locked.example").unwrap();
    let dynamic = Name::from_str("host.dyn.example").unwrap();
    let dynamic_apex = Name::from_str("dyn.example").unwrap();
    let elsewhere = Name::from_str("elsewhere.example").unwrap();

    assert!(!rules.allows(Some(&identity), &locked, RecordType(1)));

    assert!(rules.allows(Some(&identity), &dynamic, RecordType(1)));
    assert!(rules.allows(Some(&upper_identity), &dynamic, RecordType(28)));
    assert!(
        !rules.allows(Some(&identity), &dynamic_apex, RecordType(1)),
        "*.dyn.example은 영역 정점 자체에 권한을 주면 안 됨"
    );

    assert!(!rules.allows(Some(&identity), &dynamic, RecordType(16)));

    assert!(!rules.allows(Some(&other_identity), &dynamic, RecordType(1)));

    assert!(!rules.allows(Some(&identity), &elsewhere, RecordType(1)));
}

#[test]
fn the_first_configured_rule_that_covers_an_update_decides() {
    let rule = |action: &str, identity: &str, types: &[&str]| onetdns_config::UpdatePolicyRule {
        action: action.to_string(),
        identity: identity.to_string(),
        name: "*.dyn.example".to_string(),
        types: types.iter().map(ToString::to_string).collect(),
    };
    let policy = |update_policy| {
        let cfg = Config {
            update_policy,
            ..Config::default()
        };
        UpdatePolicy::of(&cfg).unwrap()
    };
    let host = Name::from_str("host.dyn.example").unwrap();
    let key = Name::from_str("dhcp-key").unwrap();
    assert!(policy(Vec::new()).allows(None, &host, RecordType::A));

    let rules = policy(vec![
        rule("deny", "*", &["TXT"]),
        rule("grant", "dhcp-key", &[]),
    ]);
    assert!(!rules.allows(Some(&key), &host, RecordType::TXT));
    assert!(rules.allows(Some(&key), &host, RecordType::A));
    assert!(!rules.allows(None, &host, RecordType::A));
}

#[test]
fn update_policy_rejects_removed_subtree_alias() {
    assert!(UpdateRule::new(true, "*", ".dyn.example", vec![1]).is_none());
}

#[test]
fn update_policy_preserves_raw_name_octets() {
    let rules: UpdatePolicy = [UpdateRule::new(true, "*", "�", vec![1]).unwrap()]
        .into_iter()
        .collect();
    let configured = Name::from_str("�").unwrap();
    let raw = Name::from_labels(vec![vec![0xff]]).unwrap();

    assert!(rules.allows(None, &configured, RecordType(1)));
    assert!(!rules.allows(None, &raw, RecordType(1)));
}

#[test]
fn invalid_update_policy_name_cannot_disappear_silently() {
    let mut cfg = Config::default();
    cfg.update_policy.push(onetdns_config::UpdatePolicyRule {
        action: "grant".to_string(),
        identity: "bad..identity".to_string(),
        name: "*".to_string(),
        types: vec!["A".to_string()],
    });
    assert!(UpdatePolicy::of(&cfg).is_err());
}
