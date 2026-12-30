use super::*;

#[test]
fn preflight_refuses_plain_http_etcd_off_this_machine_or_with_credentials() {
    let etcd = |endpoint: &str, auth: bool| {
        let mut cfg = Config::default();
        cfg.zones_etcd = Some(endpoint.to_string());
        if auth {
            cfg.zones_etcd_user = Some("root".to_string());
            cfg.zones_etcd_password = Some("secret".into());
        }
        runtime_preflight(&cfg)
    };
    etcd("http://127.0.0.1:2379", false).unwrap();
    etcd("https://127.0.0.1:2379", true).unwrap();
    for (endpoint, auth) in [
        ("http://192.0.2.10:2379", false),
        ("http://127.0.0.1:2379", true),
    ] {
        let error = etcd(endpoint, auth).unwrap_err();
        assert!(error.starts_with("zones_etcd: "), "{error}");
    }
}

#[test]
fn an_anchor_file_is_needed_only_while_validating() {
    let dir = onetdns_core::test_scratch::ScratchDir::new();
    let mut cfg = Config::default();
    cfg.dnssec = false;
    cfg.dnssec_anchor_file = Some(dir.join("moved.anchors"));
    runtime_preflight(&cfg).expect("쓰지 않는 앵커 파일이 없다고 거부했습니다");
    cfg.dnssec = true;
    assert!(runtime_preflight(&cfg).is_err());
}
