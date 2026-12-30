use super::*;
use onetdns_filter::BlockEngine;

#[test]
fn invalid_rewrite_and_local_zone_cannot_disappear_silently() {
    let mut parts = EngineParts::default();
    let rewrites = vec![Rewrite {
        domain: "router.example".to_string(),
        answer: "bad..answer".to_string(),
    }];
    assert!(merge_config_filters(&mut parts, &rewrites, &[], &[], &[]).is_err());

    let zones = vec![LocalZone {
        name: "local".to_string(),
        kind: LocalZoneKind::Static,
        records: vec![
            "local 192.0.2.1".to_string(),
            "local target.example".to_string(),
        ],
    }];
    assert!(merge_config_filters(&mut parts, &[], &zones, &[], &[]).is_err());
}

#[test]
/// Loading a static zone like a redirect would answer unlisted names with the same address.
fn static_local_zone_from_config_answers_listed_names_only() {
    let zones = vec![LocalZone {
        name: "corp.example".to_string(),
        kind: LocalZoneKind::Static,
        records: vec![
            "www.corp.example 192.0.2.2".to_string(),
            "mail.corp.example www.corp.example".to_string(),
        ],
    }];
    let mut parts = EngineParts::default();
    merge_config_filters(&mut parts, &[], &zones, &[], &[]).unwrap();
    let engine = BlockEngine::new(parts, onetdns_core::BlockResponse::ZeroIp);
    let client = onetdns_core::ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    };
    let verdict = |q: &str| {
        onetdns_core::FilterEngine::verdict(
            &engine,
            &onetdns_proto::Name::from_str(q).unwrap(),
            onetdns_proto::RecordType::A,
            &client,
        )
    };
    assert!(matches!(
        verdict("www.corp.example"),
        onetdns_core::FilterVerdict::Rewrite(RewriteTarget::Records(_))
    ));
    assert!(matches!(
        verdict("mail.corp.example"),
        onetdns_core::FilterVerdict::Rewrite(RewriteTarget::Cname(_))
    ));
    assert!(matches!(
        verdict("other.corp.example"),
        onetdns_core::FilterVerdict::Block(onetdns_core::BlockResponse::NxDomain)
    ));
    assert!(matches!(
        verdict("corp.example"),
        onetdns_core::FilterVerdict::Block(onetdns_core::BlockResponse::NoData)
    ));
}

#[test]
/// A no-op transparent zone would silently ignore lifting a deny zone; lifting blocklists too
/// would disable the subscribed lists.
fn transparent_local_zone_lifts_enclosing_local_zone_only() {
    let zone = |name: &str, kind| LocalZone {
        name: name.to_string(),
        kind,
        records: vec![],
    };
    let zones = vec![
        zone("corp.example", LocalZoneKind::Deny),
        zone("api.corp.example", LocalZoneKind::Transparent),
        zone("ads.api.corp.example", LocalZoneKind::Transparent),
    ];
    let no_lists: [PathBuf; 0] = [];
    let mut parts = onetdns_filter::load_parts_with_subscriptions(
        &no_lists,
        &no_lists,
        &[],
        &["||ads.api.corp.example^"],
        &[],
    )
    .unwrap();
    merge_config_filters(&mut parts, &[], &zones, &[], &[]).unwrap();
    let engine = BlockEngine::new(parts, onetdns_core::BlockResponse::NxDomain);
    let client = onetdns_core::ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    };
    let verdict = |q: &str| {
        onetdns_core::FilterEngine::verdict(
            &engine,
            &onetdns_proto::Name::from_str(q).unwrap(),
            onetdns_proto::RecordType::A,
            &client,
        )
    };
    assert!(matches!(
        verdict("www.corp.example"),
        onetdns_core::FilterVerdict::Block(_)
    ));
    assert!(matches!(
        verdict("v1.api.corp.example"),
        onetdns_core::FilterVerdict::Allow
    ));
    assert!(matches!(
        verdict("ads.api.corp.example"),
        onetdns_core::FilterVerdict::Block(_)
    ));
}
