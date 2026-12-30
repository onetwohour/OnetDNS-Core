use super::*;

#[test]
fn invalid_tsig_key_cannot_disappear_silently() {
    let mut cfg = Config::default();
    cfg.tsig_keys.push(onetdns_config::TsigKeyConfig {
        name: "bad..key".to_string(),
        secret: "AAAAAAAAAAAAAAAAAAAAAA==".to_string().into(),
    });
    assert!(keys(&cfg).is_err());
}

#[test]
fn keys_are_found_by_name_without_case() {
    let mut cfg = Config::default();
    for name in ["first.key.", "second.key"] {
        cfg.tsig_keys.push(onetdns_config::TsigKeyConfig {
            name: name.to_string(),
            secret: "AAAAAAAAAAAAAAAAAAAAAA==".to_string().into(),
        });
    }
    let keys = keys(&cfg).unwrap();
    let found = |name: &str| keys.find(Some(name)).map(|key| key.name.to_ascii_lower());
    assert_eq!(found("FIRST.Key"), Some("first.key".to_string()));
    assert_eq!(found(" second.key. "), Some("second.key".to_string()));
    assert_eq!(found("third.key"), None);
    assert_eq!(keys.find(None).map(|key| key.name.clone()), None);
}
