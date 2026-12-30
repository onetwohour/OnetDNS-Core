use super::*;
use crate::settings::entries::SecondaryZone;
use crate::settings::testing::saved_with_advisory;

#[test]
fn tsig_secret_is_shared_and_redacted() {
    let secret = "MDEyMzQ1Njc4OWFiY2RlZg==";
    let config = Config::from_toml_str(&format!(
        "[[tsig_keys]]\nname = \"transfer.example\"\nsecret = \"{secret}\"\n"
    ))
    .unwrap();
    let cloned = config.clone();
    assert_eq!(
        config.tsig_keys[0].secret.as_ptr(),
        cloned.tsig_keys[0].secret.as_ptr()
    );
    assert!(!format!("{:?}", config.tsig_keys[0]).contains(secret));
}

#[test]
fn a_config_without_zone_sources_is_not_an_authority_server() {
    let mut cfg = Config::default();
    assert!(
        !cfg.has_zone_sources(),
        "영역 원본이 없는데 권한 서버로 판정함"
    );
    cfg.zones_dir = Some(PathBuf::from("zones"));
    assert!(
        cfg.has_zone_sources(),
        "zones_dir를 영역 원본으로 세지 않음"
    );
}

#[test]
/// Such values pass validation and then fail on every zone load, or stay as rules matching no
/// request.
fn unusable_authority_values_are_rejected() {
    for text in [
        "zones_db_table = \"\"\n",
        "zones_sql_table = \"bad;drop\"\n",
        "zones_etcd_prefix = \"\"\n",
        "zones_lmdb = \"\"\n",
        "zones_etcd = \"http://127.0.0.1:2379\"\nzones_etcd_user = \"u\"\n",
        "zones_etcd = \"http://127.0.0.1:2379\"\nzones_etcd_password = \"p\"\n",
        "catalog_serve = \"bad..name\"\n",
        "zones_etcd = \"https://127.0.0.1:2379\"\n",
        "zonemd_reject_absence = true\n",
        "[[tsig_keys]]\nname = \"k1.\"\nsecret = \"c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ==\"\n[[tsig_keys]]\nname = \"K1\"\nsecret = \"c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ==\"\n",
        "[[update_policy]]\naction = \"grant\"\nidentity = \"nokey.\"\nname = \"*\"\n",
    ] {
        assert!(Config::from_toml_str(text).is_err(), "{text:?}");
    }
    Config::from_toml_str(
        "zones_sql_table = \"dns.zones\"\ncatalog_serve = \"catalog.example\"\n[[tsig_keys]]\nname = \"k1.\"\nsecret = \"c2VjcmV0LXNlY3JldC1zZWNyZXQtMzItYnl0ZXMhIQ==\"\n[[update_policy]]\naction = \"grant\"\nidentity = \"K1\"\nname = \"*\"\n",
    )
    .expect("쓸 수 있는 값은 받아들인다");
}

#[test]
fn secondary_configuration_rejects_loops_duplicates_and_unknown_tsig() {
    let mut looped = Config::default();
    let listener = looped.listen[0];
    looped.secondary.push(SecondaryZone {
        origin: "loop.test".into(),
        file: None,
        primary: Some(listener.ip()),
        primary_port: Some(listener.port()),
        tsig_key: None,
    });
    assert!(looped.validate().is_err());

    let mut duplicate = Config::default();
    duplicate.secondary.extend([
        SecondaryZone {
            origin: "duplicate.test.".into(),
            file: None,
            primary: Some("192.0.2.1".parse().unwrap()),
            primary_port: Some(53),
            tsig_key: None,
        },
        SecondaryZone {
            origin: "DUPLICATE.TEST".into(),
            file: None,
            primary: Some("192.0.2.2".parse().unwrap()),
            primary_port: Some(53),
            tsig_key: None,
        },
    ]);
    assert!(duplicate.validate().is_err());

    let mut unknown_key = Config::default();
    unknown_key.secondary.push(SecondaryZone {
        origin: "signed.test".into(),
        file: None,
        primary: Some("192.0.2.1".parse().unwrap()),
        primary_port: Some(53),
        tsig_key: Some("missing-key".into()),
    });
    assert!(unknown_key.validate().is_err());

    let cached = Config::from_toml_str(
        "secondary = [{ origin = \"cached.test\", primary = \"192.0.2.1\", file = \"cached.test.zone\" }]\n",
    )
    .unwrap();
    assert_eq!(
        cached.secondary[0].file.as_deref(),
        Some(std::path::Path::new("cached.test.zone"))
    );
}

#[test]
fn a_transferred_zone_name_must_be_a_dns_name() {
    for kind in ["secondary", "catalog"] {
        for origin in ["a..test", &"x".repeat(64)] {
            let text = format!("{kind} = [{{ origin = \"{origin}\", primary = \"192.0.2.1\" }}]\n");
            assert!(Config::from_toml_str(&text).is_err(), "{text}");
        }
    }
}

#[test]
/// The published catalog would replace the configured zone and lose its records.
fn catalog_serve_needs_a_name_no_configured_zone_has() {
    for (table, kind) in [
        (
            "zones = [{ origin = \"Cat.Test.\", file = \"cat.zone\" }]",
            "zones",
        ),
        (
            "secondary = [{ origin = \"cat.test\", primary = \"192.0.2.1\" }]",
            "secondary",
        ),
        (
            "catalog = [{ origin = \"cat.test\", primary = \"192.0.2.1\" }]",
            "catalog",
        ),
    ] {
        assert!(
            Config::from_toml_str(&format!("catalog_serve = \"cat.test\"\n{table}\n")).is_err(),
            "{kind} 에 있는 이름으로 카탈로그를 게시하게 두었습니다"
        );
    }
    assert!(Config::from_toml_str(
        "catalog_serve = \"cat.test\"\nzones = [{ origin = \"a.cat.test\", file = \"a.zone\" }]\n"
    )
    .is_ok());
}

#[test]
fn notify_targets_require_explicit_endpoint_and_known_tsig_identity() {
    let configured = Config::from_toml_str(concat!(
        "notify = [{ address = \"127.0.0.1:5353\", tsig_key = \"notify-key\" }]\n",
        "[[tsig_keys]]\n",
        "name = \"notify-key\"\n",
        "secret = \"MDEyMzQ1Njc4OWFiY2RlZg==\"\n",
    ))
    .expect("NOTIFY endpoint와 TSIG identity");
    assert_eq!(configured.notify.len(), 1);
    assert_eq!(
        configured.notify[0].address,
        "127.0.0.1:5353".parse().unwrap()
    );
    assert_eq!(configured.notify[0].tsig_key.as_deref(), Some("notify-key"));

    assert!(Config::from_toml_str("notify = [{ address = \"127.0.0.1:0\" }]\n").is_err());
    assert!(Config::from_toml_str(
        "notify = [{ address = \"127.0.0.1:5353\", tsig_key = \"missing\" }]\n"
    )
    .is_err());
    assert!(Config::from_toml_str(
        "listen = [\"127.0.0.1:5353\"]\nnotify = [{ address = \"127.0.0.1:5353\" }]\n"
    )
    .is_err());
    assert!(Config::from_toml_str(
        "notify = [{ address = \"192.0.2.1:53\" }, { address = \"192.0.2.1:53\" }]\n"
    )
    .is_err());
    assert!(
        Config::from_toml_str("notify = [\"127.0.0.1\"]\n").is_err(),
        "배포 전 설정이므로 주소-only 레거시 문법은 제거"
    );
}

#[test]
fn zone_signing_algorithm_accepts_only_known_names() {
    let zone = |extra: &str| {
        format!("zones = [{{ origin = \"example.test\", dnssec_sign = true{extra} }}]\n")
    };
    assert!(Config::from_toml_str(&zone("")).is_ok(), "비우면 기본값");
    assert!(Config::from_toml_str(&zone(", dnssec_algorithm = \"ecdsap256\"")).is_ok());
    assert!(Config::from_toml_str(&zone(", dnssec_algorithm = \"ed25519\"")).is_ok());
    assert!(Config::from_toml_str(&zone(", dnssec_algorithm = \"mldsa44\"")).is_ok());
    assert!(
        Config::from_toml_str(&zone(", dnssec_algorithm = \"rsasha256\"")).is_err(),
        "지원하지 않는 알고리즘은 거부해야 합니다"
    );
    assert!(
        Config::from_toml_str(&zone(", dnssec_algorithm = 13")).is_err(),
        "문자열이 아니면 거부해야 합니다"
    );
}

#[test]
/// Higher counts burn validator CPU.
fn authoritative_nsec3_iterations_must_be_zero() {
    assert!(saved_with_advisory(
        "zones = [{ origin = \"example.\", dnssec_nsec3 = true, dnssec_nsec3_iterations = 1 }]\n"
    ));
    assert!(Config::from_toml_str(
        "zones = [{ origin = \"example.\", dnssec_nsec3 = true, dnssec_nsec3_iterations = 0 }]\n"
    )
    .is_ok());
}

#[test]
fn zone_backend_keys_parse_and_validate() {
    let toml = concat!(
        "zones_db = \"zones.db\"
",
        "zones_db_table = \"my_zones\"
",
        "zones_etcd = \"http://127.0.0.1:2379\"
",
        "zones_etcd_prefix = \"/dns/zones/\"
",
    );
    let cfg = Config::from_toml_str(toml).unwrap();
    assert_eq!(
        cfg.zones_db.as_deref(),
        Some(std::path::Path::new("zones.db"))
    );
    assert_eq!(cfg.zones_db_table, "my_zones");
    assert_eq!(cfg.zones_etcd.as_deref(), Some("http://127.0.0.1:2379"));
    assert_eq!(cfg.zones_etcd_prefix, "/dns/zones/");

    let d = Config::default();
    assert_eq!(d.zones_db_table, "zones");
    assert_eq!(d.zones_etcd_prefix, "/onetdns/zones/");

    let https = concat!(
        "zones_etcd = \"https://etcd.example:2379\"
",
        "zones_etcd_ca = \"etcd-ca.pem\"
",
        "zones_etcd_user = \"root\"
",
        "zones_etcd_password = \"hunter2\"
",
    );
    let c = Config::from_toml_str(https).unwrap();
    assert_eq!(
        c.zones_etcd_ca.as_deref(),
        Some(std::path::Path::new("etcd-ca.pem"))
    );
    assert_eq!(c.zones_etcd_user.as_deref(), Some("root"));

    let ej = c.effective_json();
    assert!(!ej.contains("hunter2"), "etcd 비밀번호 마스킹");
    assert!(ej.contains("\"zones_etcd_auth\":true"));
    assert!(Config::from_toml_str("zones_etcd = \"https://x:2379\"\n").is_err());
}
