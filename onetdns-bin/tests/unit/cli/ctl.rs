use super::*;
use onetdns_core::test_scratch::ScratchDir;

#[test]
fn a_config_without_control_listen_reaches_the_default_dashboard() {
    let dir = ScratchDir::new();
    let path = dir.join("OnetDNS.toml");
    std::fs::write(&path, "control_token = \"config-token\"\n").unwrap();
    let ctl = CtlArgs {
        config: Some(path.clone()),
        ..CtlArgs::default()
    };
    let (url, token) = resolve_ctl(&ctl).unwrap();
    assert_eq!(url, "http://127.0.0.1:8553");
    assert_eq!(token, "config-token");

    let typed = CtlArgs {
        config: Some(path.clone()),
        token: Some("typed-token".into()),
        ..CtlArgs::default()
    };
    assert_eq!(resolve_ctl(&typed).unwrap().1, "typed-token");
}

#[test]
fn a_typed_address_gets_only_a_typed_token() {
    let ctl = CtlArgs {
        url: Some("https://dns.example:8554".into()),
        ..CtlArgs::default()
    };
    assert_eq!(
        resolve_ctl(&ctl).unwrap(),
        ("https://dns.example:8554".to_string(), String::new())
    );
}
