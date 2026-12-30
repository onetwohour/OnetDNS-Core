use super::*;
use onetdns_core::{ClientInfo, FilterEngine, FilterVerdict};

use crate::engine::testing::{client, name};

#[test]
/// If wrong, the wire fast path skips the filter.
fn is_trivially_allow_is_sound_and_conservative() {
    use crate::build_from_str;

    let empty = build_from_str("", "", BlockResponse::NxDomain);
    assert!(empty.is_trivially_allow());
    assert!(matches!(
        empty.verdict(&name("anything.test"), RecordType::A, &client()),
        FilterVerdict::Allow
    ));
    assert_eq!(empty.client(client()).safe_search(), None);

    assert!(!build_from_str("||blocked.test^", "", BlockResponse::NxDomain).is_trivially_allow());

    let net = "10.0.0.0/8".parse().unwrap();
    let with_block = build_from_str("", "", BlockResponse::NxDomain).with_clients(vec![
        ClientPolicy::with_options(
            vec![net],
            vec![],
            vec![],
            &["ads.test".to_string()],
            &[],
            false,
            None,
        ),
    ]);
    assert!(!with_block.is_trivially_allow());

    let net = "10.0.0.0/8".parse().unwrap();
    let ss = build_from_str("", "", BlockResponse::NxDomain).with_clients(vec![
        ClientPolicy::with_options(vec![net], vec![], vec![], &[], &[], false, Some(true)),
    ]);
    assert!(
        !ss.is_trivially_allow(),
        "safe_search 클라가 있으면 자명-허용 금지(safe_search 우회 방지)"
    );
    let ss_client = ClientInfo {
        source_ip: "10.0.0.5".parse().unwrap(),
        ..client()
    };
    assert_eq!(
        ss.client(ss_client).safe_search(),
        Some(true),
        "그 클라는 실제로 safe_search 대상"
    );
}

#[test]
/// If wrong, the wire cache serves one client's answer to a client whose policy filters it.
fn client_specific_rules_include_policies_that_change_a_verdict() {
    let engine = |block: &[String], allow: &[String], disable_filtering, safe_search| {
        let net = "10.0.0.0/8".parse().unwrap();
        let policy = ClientPolicy::with_options(
            vec![net],
            vec![],
            vec![],
            block,
            allow,
            disable_filtering,
            safe_search,
        );
        crate::build_from_str("", "", BlockResponse::NxDomain).with_clients(vec![policy])
    };
    let rule = ["ads.test".to_string()];
    assert!(engine(&rule, &[], false, None).has_client_specific_rules());
    assert!(engine(&[], &rule, false, None).has_client_specific_rules());
    assert!(engine(&[], &[], true, None).has_client_specific_rules());
    assert!(
        !engine(&[], &[], false, Some(true)).has_client_specific_rules(),
        "safe search 만 정하는 정책은 판정을 바꾸지 않으므로 빠른 경로를 닫지 않아야 합니다"
    );
}
