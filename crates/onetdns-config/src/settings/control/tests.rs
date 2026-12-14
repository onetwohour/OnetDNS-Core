use super::*;

#[test]
fn management_credentials_are_shared_and_redacted() {
    let config = Config::from_toml_str(
        "control_token = \"primary-token-secret\"\n\
             control_admin_tokens = [\"admin-token-secret\"]\n\
             control_readonly_tokens = [\"readonly-token-secret\"]\n\
             zones_etcd_user = \"dns\"\n\
             zones_etcd_password = \"etcd-password-secret\"\n\
             zones_postgres = \"postgres://dns:postgres-password-secret@127.0.0.1/zones\"\n\
             zones_mysql = \"mysql://dns:mysql-password-secret@127.0.0.1/zones\"\n\
             [[users]]\n\
             name = \"admin\"\n\
             password_hash = \"password-hash-secret\"\n\
             role = \"admin\"\n",
    )
    .unwrap();
    let cloned = config.clone();

    assert_eq!(config.control_token.as_ptr(), cloned.control_token.as_ptr());
    assert_eq!(
        config.control_admin_tokens[0].as_ptr(),
        cloned.control_admin_tokens[0].as_ptr()
    );
    assert_eq!(
        config.control_readonly_tokens[0].as_ptr(),
        cloned.control_readonly_tokens[0].as_ptr()
    );
    assert_eq!(
        config.users[0].password_hash.as_ptr(),
        cloned.users[0].password_hash.as_ptr()
    );
    assert_eq!(
        config.zones_etcd_password.as_ref().unwrap().as_ptr(),
        cloned.zones_etcd_password.as_ref().unwrap().as_ptr()
    );
    assert_eq!(
        config.zones_postgres.as_ref().unwrap().as_ptr(),
        cloned.zones_postgres.as_ref().unwrap().as_ptr()
    );
    assert_eq!(
        config.zones_mysql.as_ref().unwrap().as_ptr(),
        cloned.zones_mysql.as_ref().unwrap().as_ptr()
    );
    let debug = format!("{config:?}");
    for secret in [
        "primary-token-secret",
        "admin-token-secret",
        "readonly-token-secret",
        "password-hash-secret",
        "etcd-password-secret",
        "postgres-password-secret",
        "mysql-password-secret",
    ] {
        assert!(
            !debug.contains(secret),
            "디버그 출력에서 비밀값 가림: {secret}"
        );
    }
}

#[test]
/// Without `control_listen_https` the two keys go together, proxies must be local and origins
/// path-less HTTPS. Origins are normalized to the form browsers send in Origin.
fn dashboard_reverse_proxy_settings_are_validated() {
    let parsed = Config::from_toml_str(
        "control_trusted_proxies = [\"127.0.0.1/32\"]\n\
             control_public_origins = [\"HTTPS://Admin.Example.com:443\"]\n",
    )
    .expect("정상 설정이 거부됨");
    assert_eq!(
        parsed.control_public_origins[0].to_string(),
        "https://admin.example.com"
    );
    assert!(parsed.validate().is_ok());

    for (proxies, origins) in [
        ("[\"127.0.0.1/32\"]", "[\"http://admin.example.com\"]"),
        ("[\"127.0.0.1/32\"]", "[\"https://admin.example.com/ui\"]"),
        ("[\"192.168.0.10/32\"]", "[\"https://admin.example.com\"]"),
        ("[\"::/0\"]", "[\"https://admin.example.com\"]"),
        ("[\"127.0.0.1/32\"]", "[]"),
        ("[]", "[\"https://admin.example.com\"]"),
    ] {
        let text =
            format!("control_trusted_proxies = {proxies}\ncontrol_public_origins = {origins}\n");
        assert!(
            Config::from_toml_str(&text)
                .and_then(|cfg| cfg.validate())
                .is_err(),
            "{text}"
        );
    }
}

#[test]
/// Only the identical address is shared; an overlapping one is still a conflict.
fn the_dashboard_shares_only_an_identical_doh_address() {
    const BASE: &str = "control_public_origins = [\"https://dns.example.com\"]\n\
                            tls_self_signed_host = \"dns.example.com\"\n";
    let config = |extra: &str| {
        Config::from_toml_str(&format!("{BASE}{extra}"))
            .and_then(|cfg| cfg.validate().map(|()| cfg))
    };
    let shared =
        config("listen_doh = [\"0.0.0.0:8443\"]\ncontrol_listen_https = \"0.0.0.0:8443\"\n")
            .expect("같은 주소를 나눠 쓰는 설정이 거부됨");
    assert_eq!(
        shared.shared_dashboard_addr(),
        Some("0.0.0.0:8443".parse().unwrap())
    );
    let apart =
        config("listen_doh = [\"0.0.0.0:8443\"]\ncontrol_listen_https = \"0.0.0.0:8444\"\n")
            .unwrap();
    assert_eq!(apart.shared_dashboard_addr(), None);

    let overlap =
        config("listen_doh = [\"127.0.0.1:8443\"]\ncontrol_listen_https = \"0.0.0.0:8443\"\n")
            .expect_err("겹치는 주소를 받음");
    assert!(overlap.to_string().contains("already covers"), "{overlap}");

    const SHARED: &str =
        "listen_doh = [\"0.0.0.0:8443\"]\ncontrol_listen_https = \"0.0.0.0:8443\"\n";
    let mtls = config(&format!("{SHARED}tls_client_ca = \"ca.pem\"\n"))
        .expect_err("공유 주소에서 클라이언트 인증서를 요구함");
    assert!(mtls.to_string().contains("tls_client_ca"), "{mtls}");
    for path in ["/", "/v1", "/v1/dns", "/healthz", "/.well-known"] {
        let error = config(&format!("{SHARED}doh_path = \"{path}\"\n"))
            .expect_err("대시보드 경로와 겹치는 doh_path를 받음");
        assert!(error.to_string().contains("doh_path"), "{path}: {error}");
    }
    assert!(config(&format!("{SHARED}doh_path = \"/v1x\"\n")).is_ok());
    let relay = config(&format!(
        "{SHARED}[[ohttp_relays]]\npath = \"/v1/relay\"\ngateway = \"https://gw.example/gateway\"\n"
    ))
    .expect_err("대시보드 API 경로를 가져가는 릴레이 경로를 받음");
    assert!(relay.to_string().contains("dashboard path /v1/"), "{relay}");
}

#[test]
fn control_allow_needs_a_remote_listener() {
    const ALLOW: &str = "control_allow = [\"198.51.100.0/24\", \"2001:db8::7\"]\n";
    const PROXY: &str = "control_trusted_proxies = [\"127.0.0.1/32\"]\n\
                             control_public_origins = [\"https://admin.example.com\"]\n";
    const HTTPS: &str = "control_listen_https = \"0.0.0.0:8554\"\n\
                             control_public_origins = [\"https://admin.example.com:8554\"]\n\
                             tls_self_signed_host = \"admin.example.com\"\n";
    let valid = |text: String| Config::from_toml_str(&text).and_then(|cfg| cfg.validate());

    let parsed = Config::from_toml_str(&format!("{ALLOW}{PROXY}")).unwrap();
    assert_eq!(
        parsed.control_allow,
        vec![
            "198.51.100.0/24".parse().unwrap(),
            "2001:db8::7/128".parse().unwrap()
        ]
    );
    assert!(valid(format!("{ALLOW}{PROXY}")).is_ok());
    assert!(valid(format!("{ALLOW}{HTTPS}")).is_ok());
    let alone = valid(ALLOW.into()).expect_err("원격 수신 주소 없이 control_allow를 받음");
    assert!(alone.to_string().contains("control_allow"), "{alone}");
    assert!(valid(format!("control_allow = [\"nope\"]\n{PROXY}")).is_err());
}

#[test]
/// The HTTPS listener may bind any address but needs a certificate and a public origin, the
/// only Host it answers.
fn the_https_dashboard_listener_needs_a_certificate_and_a_public_origin() {
    const CERT: &str = "tls_self_signed_host = \"admin.example.com\"\n";
    const ORIGIN: &str = "control_public_origins = [\"https://admin.example.com:8554\"]\n";
    const HTTPS: &str = "control_listen_https = \"0.0.0.0:8554\"\n";
    let valid = |text: String| Config::from_toml_str(&text).and_then(|cfg| cfg.validate());

    let parsed = Config::from_toml_str(&format!("{HTTPS}{ORIGIN}{CERT}")).unwrap();
    assert_eq!(
        parsed.control_listen_https,
        Some("0.0.0.0:8554".parse().unwrap())
    );
    assert!(parsed.validate().is_ok(), "{:?}", parsed.validate());

    for text in [
        format!("{HTTPS}{CERT}"),
        format!("{HTTPS}{ORIGIN}"),
        format!("{HTTPS}{ORIGIN}{CERT}control_listen = \"127.0.0.1:8554\"\n"),
        format!("control_listen_https = \"8554\"\n{ORIGIN}{CERT}"),
    ] {
        assert!(valid(text.clone()).is_err(), "{text}");
    }
}

#[test]
/// With no account, first-admin setup opens the control plane; with accounts, sign-in does. A
/// token is only one way in, so warning about its absence would make a working config look
/// broken.
fn control_listen_without_token_is_not_an_advisory() {
    let cfg = Config {
        control_listen: Some("127.0.0.1:8553".parse().unwrap()),
        ..Config::default()
    };
    assert!(cfg.validate().is_ok());
    assert!(cfg.advisories().is_empty(), "{:?}", cfg.advisories());
}

#[test]
/// Plain HTTP carries the token in the clear, and nothing past validation checks the address again.
fn plain_http_control_listens_only_on_loopback() {
    let listening_on = |addr: &str| Config {
        control_listen: Some(addr.parse().unwrap()),
        ..Config::default()
    };
    for addr in ["127.0.0.1:8553", "127.0.0.2:8553", "[::1]:8553"] {
        assert!(listening_on(addr).validate().is_ok(), "{addr}");
    }
    for addr in [
        "0.0.0.0:8553",
        "[::]:8553",
        "192.0.2.1:8553",
        "[::ffff:127.0.0.1]:8553",
    ] {
        assert!(listening_on(addr).validate().is_err(), "{addr}");
    }
}

#[test]
fn control_token_below_min_length_rejected() {
    let mut cfg = Config {
        control_listen: Some("127.0.0.1:8553".parse().unwrap()),
        control_token: "short".into(),
        ..Config::default()
    };
    assert!(!cfg.advisories().is_empty(), "24자 미만 토큰은 알린다");
    cfg.control_token = "x".repeat(24).into();
    assert!(cfg.validate().is_ok(), "24자 이상 토큰은 허용");
}

#[test]
fn auxiliary_control_tokens_require_minimum_length_and_uniqueness() {
    let mut cfg = Config {
        control_admin_tokens: vec!["x".into()],
        ..Config::default()
    };
    assert!(
        !cfg.advisories().is_empty(),
        "짧은 보조 관리자 토큰은 알린다"
    );

    let duplicate = "a".repeat(24);
    cfg.control_admin_tokens = vec![duplicate.clone().into()];
    cfg.control_readonly_tokens = vec![duplicate.into()];
    assert!(
        !cfg.advisories().is_empty(),
        "권한 목록 간 중복 토큰은 알린다"
    );

    cfg.control_admin_tokens = vec!["a".repeat(24).into(), String::new().into()];
    cfg.control_readonly_tokens = vec!["b".repeat(24).into()];
    assert!(cfg.validate().is_ok(), "서로 다른 강한 보조 토큰 허용");

    cfg.control_token = "a".repeat(24).into();
    assert!(
        cfg.validate().is_ok(),
        "같은 역할(admin) 안의 중복 기재는 허용"
    );
}

#[test]
/// A released version accepted any size, so a larger one still loads, but the log stops at the
/// cap instead of growing until memory runs out.
fn querylog_size_above_the_cap_loads_capped_with_warning() {
    let cfg =
        Config::from_toml_str("querylog_size = 1000000000\n").expect("이전 릴리스가 받던 값입니다");
    assert_eq!(cfg.querylog_capacity(), MAX_QUERYLOG_SIZE);
    assert!(cfg
        .advisories()
        .iter()
        .any(|line| line.contains("querylog_size")));

    let cfg = Config::from_toml_str("querylog_size = 0\n").unwrap();
    assert_eq!(cfg.querylog_capacity(), 1);
    assert!(Config::default().advisories().is_empty());
}

#[test]
fn anonymize_prefixes_stay_in_range() {
    let cfg = Config::default();
    assert_eq!(
        (
            cfg.anonymize_client_ip_v4_prefix,
            cfg.anonymize_client_ip_v6_prefix
        ),
        (24, 48)
    );
    for (toml, ok) in [
        (
            "anonymize_client_ip_v4_prefix = 31\nanonymize_client_ip_v6_prefix = 64\n",
            true,
        ),
        (
            "anonymize_client_ip_v4_prefix = 0\nanonymize_client_ip_v6_prefix = 0\n",
            true,
        ),
        ("anonymize_client_ip_v4_prefix = 32\n", false),
        ("anonymize_client_ip_v6_prefix = 65\n", false),
        ("anonymize_client_ip_v4_prefix = 256\n", false),
        ("anonymize_client_ip_v4_prefix = -1\n", false),
    ] {
        let result = Config::from_toml_str(toml).and_then(|cfg| cfg.validate());
        assert_eq!(result.is_ok(), ok, "{toml}");
    }
}
