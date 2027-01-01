use super::*;

use crate::keys::Config;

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
    for scheme in ["odoh", "odoh+h3", "ohttp", "ohttp+h3"] {
        let to = "192.0.2.1/proxy?targethost=127.0.0.1:8443&targetpath=/dns-query#proxy.example";
        let url = format!("{scheme}://{to}");
        assert_eq!(
            numeric_upstream_endpoints(&url).collect::<Vec<_>>(),
            [
                "192.0.2.1:443".parse().unwrap(),
                "127.0.0.1:8443".parse().unwrap()
            ],
            "{scheme}: the server behind the relay is checked as well"
        );
    }
    let plain = "https://192.0.2.1/q?targethost=127.0.0.1&targetpath=/dns-query";
    assert_eq!(
        numeric_upstream_endpoints(plain).collect::<Vec<_>>(),
        ["192.0.2.1:443".parse().unwrap()]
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

    for scheme in ["odoh", "odoh+h3", "ohttp", "OHTTP+H3"] {
        let to = "relay.example/relay?targethost=dns.example&targetpath=/dns-query";
        let accepted = format!("upstream_urls = [\"{scheme}://{to}\"]\n");
        Config::from_toml_str(&accepted).expect(scheme);
    }
    for rejected in [
        "upstream_urls = [\"https+h3://dns.example/dns-query\"]\n",
        "upstream_urls = [\"odoh+h2://p.example/p?targethost=t.example&targetpath=/q\"]\n",
        "upstream_urls = [\"odoh+h3://p.example/p\"]\n",
        "upstream_urls = [\"ohttp://relay.example/relay\"]\n",
        "upstream_urls = [\"odoh://proxy.example/proxy\"]\n",
        "upstream_urls = [\"odoh://proxy.example?targethost=odoh.example&targetpath=/q\"]\n",
        "upstream_urls = [\"odoh://proxy.example/p?targethost=bad name&targetpath=/q\"]\n",
    ] {
        assert!(Config::from_toml_str(rejected).is_err(), "{rejected}");
    }
}
