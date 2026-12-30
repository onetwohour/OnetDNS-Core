use super::*;

#[test]
fn a_change_reports_only_the_advisories_it_brings() {
    let before = Config::from_toml_str("block_response = \"custom\"\n").unwrap();
    let after = Config::from_toml_str(
        "block_response = \"custom\"\nacl_allow = []\nacl_unlisted = \"drop\"\n",
    )
    .unwrap();
    let brought = after.advisories_since(&before);
    assert_eq!(
        brought.len(),
        1,
        "바뀌기 전에도 있던 경고는 다시 알리지 않아야 합니다: {brought:?}"
    );
    assert!(
        brought[0].contains("acl_unlisted"),
        "바뀐 설정이 새로 만든 경고는 알려야 합니다: {brought:?}"
    );
    assert!(
        before.advisories_since(&after).is_empty(),
        "경고를 없애기만 한 변경에는 알릴 것이 없어야 합니다"
    );
}

#[test]
fn defaults_validate() {
    let config = Config::default();
    config.validate().unwrap();
    assert!(config.dnssec_strict, "DNSSEC 활성화 시 기본은 fail-closed");
    assert_eq!(
        config.cookies,
        CookieMode::Lenient,
        "쿠키를 모르는 클라이언트는 허용하되 지원하는 클라이언트에는 기본으로 발급"
    );
}

#[test]
/// A bad `rebind_allow` name is filtered at runtime and the exception vanishes; a bad
/// `domain_insecure` name fails resolver setup. The server name goes in one TXT string, so over
/// 255 bytes no answer can be built.
fn values_dropped_or_fatal_at_runtime_are_rejected() {
    for text in [
        "rebind_allow = [\"bad name\"]\n",
        "domain_insecure = [\"a..b\"]\n",
        "name_ratelimit_labels = 0\n",
        "name_ratelimit_labels = 128\n",
    ] {
        assert!(Config::from_toml_str(text).is_err(), "{text:?}");
    }
    let long = format!("identity = \"{}\"\n", "x".repeat(256));
    assert!(Config::from_toml_str(&long).is_err());
    let long = format!("nsid = \"{}\"\n", "x".repeat(256));
    assert!(Config::from_toml_str(&long).is_err());
    Config::from_toml_str(
        "rebind_allow = [\"*.corp.example\", \"lan.\"]\ndomain_insecure = [\"test.example\"]\nidentity = \"ns1\"\n",
    )
    .expect("올바른 이름은 받아들인다");
}

#[test]
fn effective_json_is_valid_and_masks_secrets() {
    let toml = concat!(
        "control_listen = \"127.0.0.1:8080\"
",
        "control_token = \"super-secret-token-0123456789\"
",
        "zones_postgres = \"postgres://dns:pg-secret@127.0.0.1/zones\"\n",
        "zones_mysql = \"mysql://dns:mysql-secret@127.0.0.1/zones\"\n",
        "[[tsig_keys]]
",
        "name = \"xfer-key\"
",
        "secret = \"MDEyMzQ1Njc4OWFiY2RlZg==\"
",
    );
    let cfg = Config::from_toml_str(toml).unwrap();
    let j = cfg.effective_json();

    let parsed = onetdns_core::json::parse(&j).expect("유효한 JSON이어야");

    assert_eq!(
        parsed.get("cache_size").and_then(|v| v.as_num()),
        Some(4096.0),
        "기본 cache_size 노출"
    );
    assert_eq!(
        parsed
            .get("mode")
            .and_then(|v| v.as_str().map(String::from)),
        Some("personal".to_string())
    );

    assert!(!j.contains("super-secret-token"), "control_token 마스킹");
    assert!(!j.contains("c2VjcmV0"), "TSIG secret 마스킹");
    assert!(!j.contains("pg-secret"), "PostgreSQL 비밀번호 마스킹");
    assert!(!j.contains("mysql-secret"), "MySQL 비밀번호 마스킹");
    assert!(j.contains("postgres://dns:***@127.0.0.1/zones"));
    assert!(j.contains("mysql://dns:***@127.0.0.1/zones"));

    assert!(j.contains("xfer-key"));

    assert_eq!(
        parsed.get("control_admin_tokens").and_then(|v| v.as_num()),
        Some(1.0)
    );
}

/// The dashboard sends shown values back, and the schema's defaults are shown values.
#[test]
fn enum_values_are_shown_as_the_file_writes_them() {
    for key in KEYS {
        let crate::key::Kind::Enum(names) = key.kind() else {
            continue;
        };
        for &name in names {
            let mut cfg = Config::default();
            let value = crate::toml::Value::String(zeroize::Zeroizing::new(name.to_string()));
            key.read(&value, &mut cfg).unwrap();
            let mut shown = Shown::default();
            (key.show)(&cfg, &mut shown);
            assert_eq!(
                shown.finish(),
                format!("{{\"{}\":\"{name}\"}}", key.name),
                "설정 파일에 쓰는 이름과 다르게 보입니다"
            );
        }
    }
}
