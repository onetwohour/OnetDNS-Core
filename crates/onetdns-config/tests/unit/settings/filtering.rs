use super::*;

use crate::entries::LocalAnswer;
use crate::settings::testing::saved_with_advisory;

#[test]
fn ambiguous_or_unused_local_zone_values_are_rejected() {
    for text in [
        "local_zones = [{ name = \"corp.example\", kind = \"deny\" }, { name = \"Corp.Example.\", kind = \"transparent\" }]\n",
        "local_zones = [{ name = \"corp.example\", kind = \"deny\", records = [\"192.0.2.1\"] }]\n",
        "local_zones = [{ name = \"a.corp.example\", kind = \"transparent\", records = [\"192.0.2.1\"] }]\n",
    ] {
        assert!(Config::from_toml_str(text).is_err(), "{text:?}");
    }
    Config::from_toml_str(
        "local_zones = [{ name = \"corp.example\", kind = \"deny\" }, { name = \"api.corp.example\", kind = \"transparent\" }, { name = \".\", kind = \"refuse\" }]\n",
    )
    .expect("겹치는 영역과 루트 영역은 받아들인다");
    Config::from_toml_str(
        "backend = \"split\"\nsplit_recurse = [\"corp.example\"]\nsplit_forward = [\"public.example\"]\n",
    )
    .expect("겹치지 않는 분할 이름은 받아들인다");
}

#[test]
fn local_zone_kinds_read_as_named() {
    for (name, kind, records) in [
        ("refuse", LocalZoneKind::Refuse, ""),
        ("deny", LocalZoneKind::Deny, ""),
        (
            "static",
            LocalZoneKind::Static,
            ", records = [\"corp.example 192.0.2.1\"]",
        ),
        (
            "redirect",
            LocalZoneKind::Redirect,
            ", records = [\"192.0.2.1\"]",
        ),
        ("always_null", LocalZoneKind::AlwaysNull, ""),
        ("transparent", LocalZoneKind::Transparent, ""),
    ] {
        let text =
            format!("local_zones = [{{ name = \"corp.example\", kind = \"{name}\"{records} }}]\n");
        let cfg = Config::from_toml_str(&text).unwrap_or_else(|error| panic!("{name}: {error:?}"));
        assert_eq!(cfg.local_zones[0].kind, kind, "{name}");
    }
    let unknown = "local_zones = [{ name = \"corp.example\", kind = \"nxdomain\" }]\n";
    assert!(
        Config::from_toml_str(unknown).is_err(),
        "모르는 종류를 받아들였다"
    );
}

#[test]
fn static_and_redirect_records_follow_their_kind() {
    for text in [
        "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"192.0.2.1\"] }]
",
        "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"www.other.example 192.0.2.1\"] }]
",
        "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"xcorp.example 192.0.2.1\"] }]
",
        "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"www.corp.example 192.0.2.1\", \"www.corp.example alias.example\"] }]
",
        "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"www.corp.example a.example\", \"www.corp.example b.example\"] }]
",
        "local_zones = [{ name = \"corp.example\", kind = \"redirect\", records = [\"www.corp.example 192.0.2.1\"] }]
",
    ] {
        assert!(Config::from_toml_str(text).is_err(), "{text:?}");
    }
    let cfg = Config::from_toml_str(
        "local_zones = [{ name = \"corp.example\", kind = \"static\", records = [\"corp.example 192.0.2.1\", \"WWW.corp.example. 192.0.2.2\", \"www.corp.example 2001:db8::2\", \"mail.corp.example www.corp.example\"] }]
",
    )
    .unwrap();
    assert_eq!(
        cfg.local_zones[0].answers().unwrap(),
        vec![
            (
                "corp.example".to_string(),
                LocalAnswer::Addresses(vec!["192.0.2.1".parse().unwrap()])
            ),
            (
                "www.corp.example".to_string(),
                LocalAnswer::Addresses(vec![
                    "192.0.2.2".parse().unwrap(),
                    "2001:db8::2".parse().unwrap()
                ])
            ),
            (
                "mail.corp.example".to_string(),
                LocalAnswer::Alias("www.corp.example".to_string())
            ),
        ]
    );
    let root = Config::from_toml_str(
        "local_zones = [{ name = \".\", kind = \"static\", records = [\"router.lan 192.0.2.9\"] }]
",
    )
    .unwrap();
    assert_eq!(root.local_zones[0].answers().unwrap()[0].0, "router.lan");
}

#[test]
fn unusable_urls_ports_and_rewrite_answers_are_rejected() {
    for text in [
        "blocklist_urls = [\"ftp://x/y\"]
",
        "rpz_urls = [\"notaurl\"]
",
        "rpz_urls = [\"https:///path\"]
",
        "cachedb_redis_port = 0
",
        "[[rewrites]]
domain = \"rw.example\"
answer = \"not valid answer!!\"
",
    ] {
        assert!(Config::from_toml_str(text).is_err(), "{text:?}");
    }
    Config::from_toml_str(
        "blocklist_urls = [\"https://lists.example/a.txt\"]
rpz_urls = [\"http://rpz.example\"]
[[rewrites]]
domain = \"rw.example\"
answer = \"target.example\"
",
    )
    .expect("쓸 수 있는 값은 받아들인다");
}

#[test]
fn a_client_mac_that_is_not_an_address_is_refused() {
    for mac in ["aa:bb:cc:dd:ee:0f", "AA-BB-CC-DD-EE-0F"] {
        let toml = format!("[[clients]]\nname = \"tv\"\nmac = [\"{mac}\"]\n");
        let cfg = Config::from_toml_str(&toml).expect("하드웨어 주소는 받아들여야 합니다");
        assert!(cfg.advisories().is_empty(), "{mac}: {:?}", cfg.advisories());
    }
    for mac in ["aabb.ccdd.eeff", "aabbccddeeff", "aa:bb:cc:dd:ee"] {
        let toml = format!("[[clients]]\nname = \"tv\"\nmac = [\"{mac}\"]\n");
        assert!(
            Config::from_toml_str(&toml).is_err(),
            "어떤 장치와도 맞지 않는 주소는 거부해야 합니다: {mac}"
        );
    }
}

#[test]
fn a_client_list_entry_that_names_no_domain_is_refused() {
    let cfg = Config::from_toml_str(
        "[[clients]]\nname = \"kids\"\n\
         block = [\"ads.example\", \"||spy.example^\", \"*.track.example\"]\n\
         allow = [\"ok.example\", \"@@||ok.example^\"]\n",
    )
    .expect("도메인과 규칙 표기는 받아들여야 합니다");
    assert!(cfg.advisories().is_empty(), "{:?}", cfg.advisories());
    for (key, entry) in [
        ("block", "/ads/"),
        ("block", "@@||ok.example^"),
        ("allow", "@@/ok/"),
    ] {
        let toml = format!("[[clients]]\nname = \"kids\"\n{key} = [\"{entry}\"]\n");
        assert!(
            Config::from_toml_str(&toml).is_err(),
            "아무 도메인도 가리키지 않는 항목은 거부해야 합니다: {key} = {entry}"
        );
    }
}

#[test]
fn custom_block_requires_ip() {
    let toml = r#"block_response = "custom""#;
    assert!(saved_with_advisory(toml));
    let toml = "block_response = \"custom\"\nblock_ipv4 = \"0.0.0.0\"\n";
    assert!(Config::from_toml_str(toml).is_ok());
}

#[test]
fn a_name_answered_twice_is_refused() {
    let dynamic = |second: &str| {
        Config::from_toml_str(&format!(
            "dynamic_records = [{{ name = \"pool.example\", values = [\"192.0.2.1\"] }}, {second}]\n"
        ))
    };
    assert!(
        dynamic("{ name = \"POOL.example.\", qtype = \"A\", values = [\"192.0.2.2\"] }").is_err(),
        "같은 이름과 유형의 동적 레코드를 받았습니다"
    );
    assert!(
        dynamic("{ name = \"pool.example\", qtype = \"AAAA\", values = [\"2001:db8::1\"] }")
            .is_ok()
    );

    let stub = |second: &str| {
        Config::from_toml_str(&format!(
            "stub_zones = [{{ suffix = \"corp.example\", servers = [\"192.0.2.1\"] }}, {{ suffix = \"{second}\", servers = [\"192.0.2.2\"] }}]\n"
        ))
    };
    assert!(
        stub("CORP.example.").is_err(),
        "같은 stub 접미사를 받았습니다"
    );
    assert!(stub("lab.corp.example").is_ok());
}

#[test]
fn a_blocked_name_is_answered_as_configured() {
    let answer = |text: &str| Config::from_toml_str(text).unwrap().blocked_answer();
    assert_eq!(
        answer("block_response = \"zero_ip\"\n"),
        BlockResponse::ZeroIp
    );
    assert_eq!(
        answer("block_response = \"refused\"\n"),
        BlockResponse::Refused
    );
    assert_eq!(
        answer("block_response = \"nxdomain\"\n"),
        BlockResponse::NxDomain
    );
    let custom =
        "block_response = \"custom\"\nblock_ipv4 = \"192.0.2.1\"\nblock_ipv6 = \"2001:db8::1\"\n";
    let expected = BlockResponse::Custom {
        v4: Some("192.0.2.1".parse().unwrap()),
        v6: Some("2001:db8::1".parse().unwrap()),
    };
    assert_eq!(answer(custom), expected);
}
