use super::*;

#[test]
/// A meta type the update stored would fail the zone's next load instead of the request.
fn updates_refuse_query_and_meta_types() {
    for meta in [0, 41, 128, 250, 252, 0xFFFF] {
        assert!(prohibited_update_type(ApRt(meta)), "{meta}");
    }
    for data in [1, 52, 255, 0xFF00] {
        assert!(!prohibited_update_type(ApRt(data)), "{data}");
    }
}

#[test]
fn update_policy_grant_deny_matching() {
    let rules = vec![
        UpdateRule::new(false, "*", "locked.example", vec![]).unwrap(),
        UpdateRule::new(true, "dhcp-key", "*.dyn.example", vec![1, 28]).unwrap(),
    ];

    let identity = ApName::from_str("dhcp-key").unwrap();
    let upper_identity = ApName::from_str("DHCP-KEY").unwrap();
    let other_identity = ApName::from_str("other").unwrap();
    let locked = ApName::from_str("locked.example").unwrap();
    let dynamic = ApName::from_str("host.dyn.example").unwrap();
    let dynamic_apex = ApName::from_str("dyn.example").unwrap();
    let elsewhere = ApName::from_str("elsewhere.example").unwrap();

    assert!(!update_granted(&rules, Some(&identity), &locked, 1));

    assert!(update_granted(&rules, Some(&identity), &dynamic, 1));
    assert!(update_granted(&rules, Some(&upper_identity), &dynamic, 28));
    assert!(
        !update_granted(&rules, Some(&identity), &dynamic_apex, 1),
        "*.dyn.example은 영역 정점 자체에 권한을 주면 안 됨"
    );

    assert!(!update_granted(&rules, Some(&identity), &dynamic, 16));

    assert!(!update_granted(&rules, Some(&other_identity), &dynamic, 1));

    assert!(!update_granted(&rules, Some(&identity), &elsewhere, 1));
}

#[test]
/// A removed alias left accepted would pass a rule with a different meaning.
fn update_policy_rejects_removed_subtree_alias() {
    assert!(UpdateRule::new(true, "*", ".dyn.example", vec![1]).is_none());
}

#[test]
fn update_policy_preserves_raw_name_octets() {
    let rules = vec![UpdateRule::new(true, "*", "�", vec![1]).unwrap()];
    let configured = ApName::from_str("�").unwrap();
    let raw = ApName::from_labels(vec![vec![0xff]]).unwrap();

    assert!(update_granted(&rules, None, &configured, 1));
    assert!(!update_granted(&rules, None, &raw, 1));
}
