use super::*;
use crate::settings::entries::{ClientConfig, DynamicRecord, StubZone};
use crate::settings::filtering::MAX_DYNAMIC_RECORD_VALUES;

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
    let json = cfg.effective_json();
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
/// A query sent around the proxy would reveal what the proxy is there to hide.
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

    let mut odoh = base.clone();
    odoh.upstream_urls =
        vec!["odoh://192.0.2.1/proxy?targethost=198.51.100.2&targetpath=/dns-query".into()];
    let error = odoh.validate().unwrap_err().to_string();
    assert!(error.contains("Oblivious DoH"), "{error}");

    let mut ohttp = base.clone();
    ohttp.upstream_urls =
        vec!["ohttp://192.0.2.1/relay?targethost=198.51.100.2&targetpath=/dns-query".into()];
    let error = ohttp.validate().unwrap_err().to_string();
    assert!(error.contains("Oblivious HTTP"), "{error}");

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
fn rejects_upstream_sets_that_amplify_per_query_work() {
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    let mut primary = Config::default();
    primary.upstreams = vec![ip; MAX_UPSTREAMS_PER_RESOLVER + 1];
    assert!(primary.validate().is_err());

    let mut fallback = Config::default();
    fallback.fallback_upstreams = vec!["192.0.2.1".into(); MAX_UPSTREAMS_PER_RESOLVER + 1];
    assert!(fallback.validate().is_err());

    let mut stub = Config::default();
    stub.stub_zones.push(StubZone {
        suffix: "internal.example".into(),
        servers: vec!["192.0.2.1".into(); MAX_UPSTREAMS_PER_RESOLVER + 1],
    });
    assert!(stub.validate().is_err());

    let mut client = Config::default();
    client.clients.push(ClientConfig {
        name: "bounded-client".into(),
        client_ids: vec!["client-id".into()],
        upstreams: vec!["192.0.2.1".into(); MAX_UPSTREAMS_PER_RESOLVER + 1],
        ..Default::default()
    });
    assert!(client.validate().is_err());

    let mut concurrency = Config::default();
    concurrency.upstream_concurrency = MAX_UPSTREAMS_PER_RESOLVER + 1;
    assert!(concurrency.validate().is_err());

    let mut dynamic = Config::default();
    dynamic.dynamic_records.push(DynamicRecord {
        name: "pool.example".into(),
        qtype: "A".into(),
        mode: "failover".into(),
        values: vec!["192.0.2.1".into(); MAX_DYNAMIC_RECORD_VALUES + 1],
        ttl: 60,
        probe_port: 443,
        ..Default::default()
    });
    assert!(dynamic.validate().is_err());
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
/// The list and its removal both go by the address every user reads, so padding names nothing.
fn a_padded_upstream_url_is_read_without_its_padding() {
    let cfg = Config::from_toml_str(
        "upstream_urls = [\" tls://9.9.9.9#dns.quad9.net \"]\nfallback_upstreams = [\"\\t1.1.1.1\"]\n",
    )
    .unwrap();
    assert_eq!(cfg.upstream_urls, ["tls://9.9.9.9#dns.quad9.net"]);
    assert_eq!(cfg.fallback_upstreams, ["1.1.1.1"]);
}

#[test]
fn upstream_schemes_accept_only_canonical_names() {
    for scheme in ["udp", "tcp", "tls", "https", "quic", "h3"] {
        let text = format!("upstream_urls = [\"{scheme}://192.0.2.1\"]\n");
        assert!(Config::from_toml_str(&text).is_ok(), "{scheme}");
    }
    for removed_alias in ["dot", "doh", "h2", "doq", "doh3"] {
        let text = format!("upstream_urls = [\"{removed_alias}://192.0.2.1\"]\n");
        assert!(Config::from_toml_str(&text).is_err(), "{removed_alias}");
    }
}

#[test]
/// The forwarder would read a userinfo as part of the host name and log it, password included,
/// when that name does not resolve.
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
/// Every place that takes an upstream takes a DNSCrypt stamp; a damaged one or a stamp of
/// another kind is refused when the config is read.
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
/// Selection goes by round-trip time, so plain always wins; mixed defaults would send queries
/// from someone who wrote one list to servers never chosen.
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

    // Control: written plain upstreams stay and the mix is advised.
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

    // `upstream_urls` also takes plain servers, and only the scheme tells them apart.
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
    let odoh = Config::from_toml_str(
        "upstream_urls = [\"odoh://192.0.2.1/proxy?targethost=198.51.100.2&targetpath=/dns-query\"]
",
    )
    .unwrap();
    assert_eq!(
        odoh.upstream_url_counts(),
        (1, 0),
        "Oblivious DoH 는 암호화입니다"
    );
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
/// The address is needed for diagnostics.
fn url_credentials_are_redacted_without_hiding_endpoint() {
    assert_eq!(
        redact_url_credentials("postgres://alice:p%40ss@127.0.0.1:5432/zones?sslmode=disable"),
        "postgres://alice:***@127.0.0.1:5432/zones?sslmode=disable"
    );
    assert_eq!(
        redact_url_credentials("mysql://127.0.0.1/zones"),
        "mysql://127.0.0.1/zones"
    );
    assert_eq!(redact_url_credentials("not-a-url"), "<redacted-url>");
}

#[test]
/// The zone sources read a '?', '#' or '@' left unencoded as part of the password.
fn url_passwords_are_hidden_where_the_zone_sources_end_them() {
    assert_eq!(
        redact_url_credentials("postgres://dns:pa?ss@db:5432/zones"),
        "postgres://dns:***@db:5432/zones"
    );
    assert_eq!(
        redact_url_credentials("mysql://dns:pa#ss@db/zones"),
        "mysql://dns:***@db/zones"
    );
    assert_eq!(
        redact_url_credentials("mysql://dns:p@ss@db/zones"),
        "mysql://dns:***@db/zones"
    );
    assert_eq!(
        redact_url_credentials("postgres://dns:pa/ss@db/zones"),
        "<redacted-url>"
    );
}

#[test]
/// Queries would loop forever.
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

#[test]
fn parses_numeric_upstream_endpoints_for_loop_checks() {
    assert_eq!(
        numeric_upstream_endpoint("udp://127.0.0.1"),
        Some("127.0.0.1:53".parse().unwrap())
    );
    assert_eq!(
        numeric_upstream_endpoint("https://[::1]:444/dns-query"),
        Some("[::1]:444".parse().unwrap())
    );
    assert_eq!(
        numeric_upstream_endpoint("udp://localhost:5300"),
        Some("127.0.0.1:5300".parse().unwrap())
    );
    assert!(numeric_upstream_endpoint("https://dns.example/dns-query").is_none());
    assert_eq!(
        numeric_upstream_endpoints(
            "odoh://192.0.2.1/proxy?targethost=127.0.0.1:8443&targetpath=/dns-query#proxy.example"
        )
        .collect::<Vec<_>>(),
        [
            "192.0.2.1:443".parse().unwrap(),
            "127.0.0.1:8443".parse().unwrap()
        ],
        "the target is checked as well as the proxy"
    );
    assert_eq!(
        numeric_upstream_endpoints(
            "ohttp://192.0.2.1/relay?targethost=127.0.0.1:8443&targetpath=/dns-query"
        )
        .collect::<Vec<_>>(),
        [
            "192.0.2.1:443".parse().unwrap(),
            "127.0.0.1:8443".parse().unwrap()
        ],
        "the gateway is checked as well as the relay"
    );
}

#[test]
fn oblivious_upstreams_name_a_relay_path_and_a_target() {
    assert_eq!(
        parse_oblivious_upstream_path("/proxy?targetpath=/dns-query&targethost=odoh.example:8443"),
        Some(ObliviousUpstreamPath {
            relay_path: "/proxy",
            target_host: "odoh.example:8443",
            target_path: "/dns-query",
        })
    );
    for path in [
        "/proxy",
        "/proxy?targethost=odoh.example",
        "/proxy?targethost=odoh.example&targetpath=/q&targethost=other.example",
        "/proxy?targethost=odoh.example&targetpath=/q&extra=1",
        "/proxy?targethost=odoh.example&targetpath=q",
        "/proxy?targethost=odoh.example:0&targetpath=/q",
        "/proxy?targethost=odoh.example=x&targetpath=/q",
        "/proxy?targethost=2001:db8::1&targetpath=/q",
        "proxy?targethost=odoh.example&targetpath=/q",
    ] {
        assert_eq!(parse_oblivious_upstream_path(path), None, "{path}");
    }
    assert!(
        parse_oblivious_upstream_path("/p?targethost=[2001:db8::1]:8443&targetpath=/q").is_some()
    );

    let accepted = "upstream_urls = [\"odoh://proxy.example/proxy?targethost=odoh.example&targetpath=/dns-query\"]\n";
    Config::from_toml_str(accepted).expect("an ODoH upstream");
    let accepted = "upstream_urls = [\"ohttp://relay.example/relay?targethost=dns.example&targetpath=/dns-query\"]\n";
    Config::from_toml_str(accepted).expect("an OHTTP upstream");
    for rejected in [
        "upstream_urls = [\"ohttp://relay.example/relay\"]\n",
        "upstream_urls = [\"odoh://proxy.example/proxy\"]\n",
        "upstream_urls = [\"odoh://proxy.example?targethost=odoh.example&targetpath=/q\"]\n",
        "upstream_urls = [\"odoh://proxy.example/p?targethost=bad name&targetpath=/q\"]\n",
    ] {
        assert!(Config::from_toml_str(rejected).is_err(), "{rejected}");
    }
}
