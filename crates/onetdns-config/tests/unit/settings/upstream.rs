use super::*;

use crate::entries::ClientConfig;
use crate::url::DEFAULT_UPSTREAM_URLS;

#[test]
fn upstream_proxy_is_parsed_and_its_password_kept_secret() {
    let cfg = Config::from_toml_str(concat!(
        "upstream_urls = [\"tls://dns.example#dns.example\", \"https://dns.example/dns-query\"]\n",
        "upstream_proxy = \"SOCKS5://[::1]:9050\"\n",
        "upstream_proxy_username = \"onet\"\n",
        "upstream_proxy_password = \"proxy-password-secret\"\n",
    ))
    .unwrap();
    assert_eq!(cfg.upstream_proxy, Some("[::1]:9050".parse().unwrap()));
    assert_eq!(cfg.upstream_proxy_username.as_deref(), Some("onet"));
    assert!(!format!("{cfg:?}").contains("proxy-password-secret"));
    let json = cfg.effective_json().to_string();
    assert!(!json.contains("proxy-password-secret"));
    assert!(json.contains("\"upstream_proxy\":\"socks5://[::1]:9050\""));
    assert!(json.contains("\"upstream_proxy_password_set\":true"));

    let default_port = Config::from_toml_str(concat!(
        "upstream_urls = [\"tls://192.0.2.1\"]\n",
        "upstream_proxy = \"socks5://127.0.0.1\"\n",
    ))
    .unwrap();
    assert_eq!(
        default_port.upstream_proxy,
        Some("127.0.0.1:1080".parse().unwrap())
    );

    for proxy in [
        "127.0.0.1:9050",
        "socks4://127.0.0.1:9050",
        "socks5h://127.0.0.1:9050",
        "socks5://localhost:9050",
        "socks5://user:pass@127.0.0.1:9050",
        "socks5://127.0.0.1:0",
        "socks5://127.0.0.1:9050/",
    ] {
        let toml = format!("upstream_urls = [\"tls://192.0.2.1\"]\nupstream_proxy = \"{proxy}\"\n");
        assert!(Config::from_toml_str(&toml).is_err(), "{proxy}");
    }
}

#[test]
fn upstream_proxy_refuses_upstreams_it_cannot_carry() {
    let base = Config {
        upstreams: vec![],
        upstream_urls: vec!["tls://192.0.2.1#dns.example".into()],
        upstream_proxy: Some("127.0.0.1:9050".parse().unwrap()),
        ..Config::default()
    };
    base.validate().unwrap();

    let default_urls = Config {
        upstream_proxy: base.upstream_proxy,
        ..Config::default()
    };
    let error = default_urls.validate().unwrap_err().to_string();
    assert!(error.contains("CONNECT-UDP"), "{error}");

    let mut plain = base.clone();
    plain.upstreams = vec!["192.0.2.53".parse().unwrap()];
    assert!(plain.validate().is_err());

    for url in ["udp://192.0.2.1", "tcp://192.0.2.1", "192.0.2.1"] {
        let mut fallback = base.clone();
        fallback.fallback_upstreams = vec![url.into()];
        let error = fallback.validate().unwrap_err().to_string();
        assert!(error.contains("plain DNS"), "{url}: {error}");
    }

    let mut dnscrypt = base.clone();
    dnscrypt.upstream_urls = vec!["sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20".into()];
    let error = dnscrypt.validate().unwrap_err().to_string();
    assert!(error.contains("DNSCrypt"), "{error}");

    for (scheme, name) in [
        ("odoh", "Oblivious DoH"),
        ("odoh+h3", "Oblivious DoH"),
        ("ohttp", "Oblivious HTTP"),
        ("ohttp+h3", "Oblivious HTTP"),
    ] {
        let mut oblivious = base.clone();
        let path = "192.0.2.1/relay?targethost=198.51.100.2&targetpath=/dns-query";
        oblivious.upstream_urls = vec![format!("{scheme}://{path}")];
        let error = oblivious.validate().unwrap_err().to_string();
        assert!(error.contains(name), "{scheme}: {error}");
    }

    let mut client = base.clone();
    client.clients = vec![ClientConfig {
        name: "laptop".into(),
        upstreams: vec!["quic://192.0.2.1".into()],
        ..ClientConfig::default()
    }];
    let error = client.validate().unwrap_err().to_string();
    assert!(error.contains("client 'laptop'"), "{error}");

    let mut recurse = base.clone();
    recurse.backend = BackendKind::Recurse;
    assert!(recurse.validate().is_err());

    let mut split = base.clone();
    split.backend = BackendKind::Split;
    assert!(split
        .advisories()
        .iter()
        .any(|warning| warning.contains("upstream_proxy")));

    let mut revocation = base.clone();
    revocation.tls_revocation = "ocsp".into();
    revocation.validate().unwrap();
    assert!(revocation
        .advisories()
        .iter()
        .any(|warning| warning.contains("tls_revocation")));
    assert!(base.advisories().is_empty(), "{:?}", base.advisories());
}

#[test]
fn upstream_proxy_credentials_go_together_and_fit_socks5() {
    let base = Config {
        upstream_urls: vec!["https://192.0.2.1/dns-query".into()],
        upstream_proxy: Some("127.0.0.1:9050".parse().unwrap()),
        upstream_proxy_username: Some("onet".into()),
        upstream_proxy_password: Some("secret".into()),
        ..Config::default()
    };
    base.validate().unwrap();

    let mut username_only = base.clone();
    username_only.upstream_proxy_password = None;
    assert!(username_only.validate().is_err());

    let mut long_password = base.clone();
    long_password.upstream_proxy_password = Some("p".repeat(256).into());
    assert!(long_password.validate().is_err());

    let mut empty_username = base.clone();
    empty_username.upstream_proxy_username = Some(String::new());
    assert!(empty_username.validate().is_err());

    let mut without_proxy = base.clone();
    without_proxy.upstream_proxy = None;
    without_proxy.validate().unwrap();
    assert!(without_proxy
        .advisories()
        .iter()
        .any(|warning| warning.contains("upstream_proxy_username")));
}

#[test]
fn fallback_upstreams_accept_supported_urls_without_defaults() {
    let cfg = Config::from_toml_str(
        "fallback_upstreams = [\"1.1.1.1:5353\", \"https://1.1.1.1/dns-query#cloudflare-dns.com\", \"tls://9.9.9.9:853#dns.quad9.net\", \"quic://1.0.0.1:853#cloudflare-dns.com\"]\n",
    )
    .unwrap();
    assert_eq!(cfg.fallback_upstreams.len(), 4);

    assert!(Config::from_toml_str("fallback_upstreams = [\"ftp://1.1.1.1\"]\n").is_err());
}

#[test]
fn a_padded_upstream_url_is_read_without_its_padding() {
    let cfg = Config::from_toml_str(
        "upstream_urls = [\" tls://9.9.9.9#dns.quad9.net \"]\nfallback_upstreams = [\"\\t1.1.1.1\"]\n",
    )
    .unwrap();
    assert_eq!(cfg.upstream_urls, ["tls://9.9.9.9#dns.quad9.net"]);
    assert_eq!(cfg.fallback_upstreams, ["1.1.1.1"]);
}

#[test]
fn upstreams_carry_no_credentials() {
    for url in [
        "https://user:secret@dns.example:443/dns-query",
        "tls://user@dns.example",
    ] {
        for key in ["upstream_urls", "fallback_upstreams"] {
            let text = format!("{key} = [\"{url}\"]\n");
            assert!(Config::from_toml_str(&text).is_err(), "{key} = {url}");
        }
        let client = format!(
            "[[clients]]\nname = \"lan\"\nids = [\"192.0.2.0/24\"]\nupstreams = [\"{url}\"]\n"
        );
        assert!(
            Config::from_toml_str(&client).is_err(),
            "clients.upstreams = {url}"
        );
    }
    assert!(
        Config::from_toml_str("upstream_urls = [\"https://dns.example:443/dns-query\"]\n").is_ok(),
        "대조군이 무효입니다: 자격 증명이 없는 같은 주소는 받아야 합니다"
    );
}

const ADGUARD_DNSCRYPT: &str = "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20";

#[test]
fn dnscrypt_stamps_are_upstreams() {
    for key in ["upstream_urls", "fallback_upstreams"] {
        let text = format!("{key} = [\"{ADGUARD_DNSCRYPT}\"]\n");
        assert!(Config::from_toml_str(&text).is_ok(), "{key}");
        let damaged = &ADGUARD_DNSCRYPT[..ADGUARD_DNSCRYPT.len() - 3];
        let text = format!("{key} = [\"{damaged}\"]\n");
        assert!(Config::from_toml_str(&text).is_err(), "{key}");
        let doh = "sdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5";
        let text = format!("{key} = [\"{doh}\"]\n");
        assert!(Config::from_toml_str(&text).is_err(), "{key}");
        let relayed = format!("{key} = [\"{ADGUARD_DNSCRYPT}#sdns://gQ4xOTIuMC4yLjE6NTQ0Mw\"]\n");
        assert!(Config::from_toml_str(&relayed).is_ok(), "{key}");
        let text = format!("{key} = [\"{ADGUARD_DNSCRYPT}#{doh}\"]\n");
        assert!(Config::from_toml_str(&text).is_err(), "{key}");
    }
    let looped = format!(
        "listen_dnscrypt = [\"94.140.14.14:5443\"]\nupstream_urls = [\"{ADGUARD_DNSCRYPT}\"]\n"
    );
    let refused = Config::from_toml_str(&looped)
        .expect_err("자기 DNSCrypt 수신 주소를 가리키는 스탬프를 받았습니다")
        .to_string();
    assert!(refused.contains("query loop"), "{refused}");
}

#[test]
fn naming_one_upstream_list_drops_the_other_default() {
    let defaults = Config::from_toml_str("").unwrap();
    assert!(
        defaults.upstreams.is_empty(),
        "기본값에 평문 업스트림이 있습니다"
    );
    assert_eq!(
        defaults.upstream_urls,
        DEFAULT_UPSTREAM_URLS.map(str::to_string).to_vec(),
        "기본값은 Cloudflare DNS-over-HTTP/3 입니다"
    );
    assert!(DEFAULT_UPSTREAM_URLS
        .iter()
        .all(|url| url.starts_with("h3://1.") && url.ends_with("#cloudflare-dns.com")));

    let plain_only = Config::from_toml_str("upstreams = [\"9.9.9.9\"]\n").unwrap();
    assert!(
        plain_only.upstream_urls.is_empty(),
        "평문만 적었는데 기본 암호화 업스트림이 남았습니다: {:?}",
        plain_only.upstream_urls
    );
    assert!(!plain_only.mixes_plain_and_encrypted_upstreams());

    let encrypted_only =
        Config::from_toml_str("upstream_urls = [\"tls://1.1.1.1:853#cloudflare-dns.com\"]\n")
            .unwrap();
    assert!(
        encrypted_only.upstreams.is_empty(),
        "암호화만 적었는데 평문 업스트림이 생겼습니다: {:?}",
        encrypted_only.upstreams
    );
    assert_eq!(
        encrypted_only.upstream_urls.len(),
        1,
        "적은 것만 남아야 합니다"
    );
    assert!(!encrypted_only.mixes_plain_and_encrypted_upstreams());
    assert!(
        !encrypted_only
            .advisories()
            .iter()
            .any(|line| line.contains("plain upstream")),
        "섞이지 않았는데 섞였다고 알렸습니다"
    );

    let mixed = Config::from_toml_str(
        "upstreams = [\"9.9.9.9\"]\nupstream_urls = [\"tls://1.1.1.1:853#cloudflare-dns.com\"]\n",
    )
    .unwrap();
    assert_eq!(mixed.upstreams.len(), 1, "적어 놓은 평문은 남아야 합니다");
    assert!(mixed.mixes_plain_and_encrypted_upstreams());
    assert!(
        mixed
            .advisories()
            .iter()
            .any(|line| line.contains("plain upstream")),
        "섞였다는 것을 알리지 않았습니다"
    );

    let plain_urls =
        Config::from_toml_str("upstream_urls = [\"udp://9.9.9.9\", \"TCP://9.9.9.9\"]\n").unwrap();
    assert_eq!(plain_urls.upstream_url_counts(), (0, 2));
    assert!(!plain_urls.mixes_plain_and_encrypted_upstreams());
    let mixed_urls = Config::from_toml_str(
        "upstream_urls = [\"udp://9.9.9.9\", \"h3://1.1.1.1/dns-query#cloudflare-dns.com\"]\n",
    )
    .unwrap();
    assert_eq!(mixed_urls.upstream_url_counts(), (1, 1));
    assert!(mixed_urls.mixes_plain_and_encrypted_upstreams());
    let stamp = Config::from_toml_str(
        "upstream_urls = [\"sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20\"]
",
    )
    .unwrap();
    assert_eq!(
        stamp.upstream_url_counts(),
        (1, 0),
        "DNSCrypt 는 암호화입니다"
    );
    for scheme in ["odoh", "odoh+h3", "ohttp", "ohttp+h3"] {
        let to = "192.0.2.1/proxy?targethost=198.51.100.2&targetpath=/dns-query";
        let text = format!("upstream_urls = [\"{scheme}://{to}\"]\n");
        let counts = Config::from_toml_str(&text).unwrap().upstream_url_counts();
        assert_eq!(counts, (1, 0), "{scheme} 는 암호화입니다");
    }
}

#[test]
fn stub_zone_requires_servers() {
    let toml = "[[stub_zones]]\nsuffix = \"corp.internal\"\nservers = []\n";
    assert!(Config::from_toml_str(toml).is_err());
}

#[test]
fn client_upstreams_require_matcher() {
    let toml = "[[clients]]\nname = \"orphan\"\nupstreams = [\"1.1.1.1\"]\n";
    assert!(Config::from_toml_str(toml).is_err());
}

#[test]
fn rejects_direct_dns_self_reference() {
    assert!(
        Config::from_toml_str("listen = [\"127.0.0.1:53\"]\nupstreams = [\"127.0.0.1\"]\n")
            .is_err()
    );
    assert!(Config::from_toml_str(
        "listen = [\"0.0.0.0:53\"]\nupstream_urls = [\"udp://127.0.0.1:53\"]\n"
    )
    .is_err());
    assert!(Config::from_toml_str(
        "listen = [\"127.0.0.1:53\"]\nfallback_upstreams = [\"127.0.0.1\"]\n"
    )
    .is_err());
    assert!(Config::from_toml_str(
        "listen = [\"127.0.0.1:53\"]\nupstream_urls = [\"tls://127.0.0.1:853\"]\n"
    )
    .is_ok());
    assert!(
        Config::from_toml_str("listen = [\"[::]:53\"]\nupstreams = [\"127.0.0.1\"]\n").is_err()
    );
    assert!(Config::from_toml_str(
        "listen = [\"127.0.0.1:53\"]\nupstream_urls = [\"udp://[::ffff:127.0.0.1]:53\"]\n"
    )
    .is_err());
    assert!(
        Config::from_toml_str("listen = [\"127.0.0.1:53\"]\nbootstrap = [\"127.0.0.1\"]\n")
            .is_err()
    );
    assert!(Config::from_toml_str(
        "listen = [\"127.0.0.1:53\"]\nroot_hints = [\"::ffff:127.0.0.1\"]\n"
    )
    .is_err());
    assert!(Config::from_toml_str(
        "listen = [\"127.0.0.1:53\"]\n[[stub_zones]]\nsuffix = \"corp.test\"\nservers = [\"localhost\"]\n"
    )
    .is_err());
    assert!(Config::from_toml_str(
        "listen = [\"127.0.0.1:53\"]\n[[clients]]\nname = \"local\"\nids = [\"127.0.0.1/32\"]\nupstreams = [\"localhost\"]\n"
    )
    .is_err());
    assert!(Config::from_toml_str(
        "listen_doh = [\"127.0.0.1:443\"]\nupstream_urls = [\"https://localhost/dns-query\"]\n"
    )
    .is_err());
}
