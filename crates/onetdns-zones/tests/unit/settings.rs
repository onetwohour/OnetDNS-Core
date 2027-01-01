use super::*;

use std::path::PathBuf;

#[test]
fn authority_settings_find_what_the_config_names() {
    let mut cfg = Config::default();
    for name in ["one.key", "two.key"] {
        cfg.tsig_keys.push(onetdns_config::TsigKeyConfig {
            name: name.to_string(),
            secret: "AAAAAAAAAAAAAAAAAAAAAA==".to_string().into(),
        });
    }
    cfg.secondary.push(onetdns_config::SecondaryZone {
        origin: "Sec.Test".to_string(),
        primary: Some("192.0.2.1".parse().unwrap()),
        tsig_key: Some("ONE.key".to_string()),
        ..Default::default()
    });
    cfg.catalog.push(onetdns_config::SecondaryZone {
        origin: "cat.test".to_string(),
        primary: Some("192.0.2.2".parse().unwrap()),
        tsig_key: Some("two.key".to_string()),
        ..Default::default()
    });
    cfg.zones.push(onetdns_config::ZoneConfig {
        origin: "zone.test".to_string(),
        file: Some(PathBuf::from("zone.test.zone")),
        ..Default::default()
    });
    cfg.xfr_allow = vec!["198.51.100.0/24".parse().unwrap()];
    cfg.update_allow = vec!["203.0.113.0/24".parse().unwrap()];

    let settings = AuthoritySettings::new(&cfg).unwrap();
    let name = |text: &str| Name::from_str(text).unwrap();
    let notify = |zone: &str, source: &str| {
        settings
            .notify
            .keys(&name(zone), source.parse().unwrap())
            .map(<[_]>::to_vec)
    };
    assert_eq!(notify("SEC.test", "192.0.2.1"), Some(vec![name("one.key")]));
    assert_eq!(notify("sec.test", "192.0.2.9"), None);
    assert_eq!(
        notify("member.test", "192.0.2.2"),
        Some(vec![name("two.key")]),
        "카탈로그 프라이머리는 설정에 없는 구성원 영역도 알릴 수 있습니다"
    );
    assert!(settings
        .xfr_allow
        .contains(&"198.51.100.7".parse().unwrap()));
    assert!(!settings.xfr_allow.contains(&"203.0.113.7".parse().unwrap()));
    assert!(settings
        .update_allow
        .contains(&"203.0.113.7".parse().unwrap()));
    assert!(!settings
        .update_allow
        .contains(&"198.51.100.7".parse().unwrap()));
}
