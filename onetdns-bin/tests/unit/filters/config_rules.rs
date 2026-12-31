use super::*;
use onetdns_config::Rewrite;
use onetdns_filter::BlockEngine;

fn zones_config(local_zones: Vec<LocalZone>) -> Config {
    Config {
        local_zones,
        ..Config::default()
    }
}

#[test]
fn invalid_rewrite_and_local_zone_cannot_disappear_silently() {
    let mut parts = EngineParts::default();
    let rewrites = vec![Rewrite {
        domain: "router.example".to_string(),
        answer: "bad..answer".to_string(),
    }];
    let config = Config {
        rewrites,
        ..Config::default()
    };
    assert!(merge_config_filters(&config, &mut parts).is_err());

    let local_zones = vec![LocalZone {
        name: "local".to_string(),
        kind: LocalZoneKind::Static,
        records: vec![
            "local 192.0.2.1".to_string(),
            "local target.example".to_string(),
        ],
    }];
    assert!(merge_config_filters(&zones_config(local_zones), &mut parts).is_err());
}

#[test]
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
    merge_config_filters(&zones_config(zones), &mut parts).unwrap();
    let engine = BlockEngine::new(parts, onetdns_core::BlockResponse::ZeroIp);
    let client = onetdns_core::ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    };
    let verdict = |q: &str| {
        onetdns_filter::BlockEngine::verdict(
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
    let sources = onetdns_filter::FilterSources {
        block_rules: &["||ads.api.corp.example^"],
        ..Default::default()
    };
    let mut parts = onetdns_filter::load_parts(&sources, usize::MAX, None, &|| false).unwrap();
    merge_config_filters(&zones_config(zones), &mut parts).unwrap();
    let engine = BlockEngine::new(parts, onetdns_core::BlockResponse::NxDomain);
    let client = onetdns_core::ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    };
    let verdict = |q: &str| {
        onetdns_filter::BlockEngine::verdict(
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
