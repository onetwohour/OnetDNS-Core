use super::*;
use onetdns_core::test_scratch::ScratchDir;

#[test]
fn the_unit_starts_the_server_with_the_pinned_config() {
    let unit = systemd_unit("/opt/onetdns/OnetDNS", "/etc/onetdns/OnetDNS.toml").unwrap();
    assert!(
        unit.contains(
            "ExecStart=\"/opt/onetdns/OnetDNS\" run --config \"/etc/onetdns/OnetDNS.toml\"\n"
        ),
        "{unit}"
    );
    assert!(unit.contains("\n[Install]\nWantedBy=multi-user.target\n"));
}

#[test]
fn systemd_specifiers_and_quotes_stay_literal() {
    assert_eq!(
        systemd_quote(r#"/a b/100%/"q"\z"#).unwrap(),
        r#""/a b/100%%/\"q\"\\z""#
    );
}

#[test]
fn dollar_is_escaped_only_in_arguments() {
    let unit = systemd_unit("/opt/$x/OnetDNS", "/etc/$y.toml").unwrap();
    assert!(
        unit.contains("ExecStart=\"/opt/$x/OnetDNS\" run --config \"/etc/$$y.toml\"\n"),
        "{unit}"
    );
}

#[test]
fn the_plist_escapes_xml_in_paths() {
    let plist = launchd_plist("/opt/a&b/OnetDNS", "/etc/<c>.toml").unwrap();
    assert!(plist.contains("<string>/opt/a&amp;b/OnetDNS</string>"));
    assert!(plist.contains("<string>/etc/&lt;c&gt;.toml</string>"));
}

#[test]
fn a_newline_cannot_inject_a_directive() {
    assert!(systemd_unit("/a\nExecStartPre=/evil", "/c").is_err());
    assert!(launchd_plist("/a", "/c\n</string>").is_err());
}

#[test]
fn an_existing_definition_is_left_alone() {
    let dir = ScratchDir::new();
    let path = dir.join("onetdns.service");

    write_new(&path, "first").unwrap();
    let error = write_new(&path, "second").unwrap_err();

    assert!(error.contains("already installed"), "{error}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "first");
}
