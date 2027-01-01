use super::*;

#[test]
fn unusable_protocol_values_are_rejected() {
    for text in [
        "query_source = \"not-an-ip\"\n",
        "query_source = \"::1\"\n",
        "query_source_v6 = \"127.0.0.1\"\n",
        "edns_padding_block = 70000\n",
        "edns_tcp_keepalive_secs = 100000\n",
        "ecs_mode = \"send\"\n",
        "doh_path = \"\"\n",
        "doh_path = \"no-slash\"\n",
        "doh_path = \"/a b\"\n",
        "odoh_target = true\n",
        "ohttp_gateway = true\n",
        "[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://gw.example/.well-known/ohttp-gateway\"\n",
        "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/dns-query\"\ngateway = \"https://gw.example/g\"\n",
        "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/dns-query/client\"\ngateway = \"https://gw.example/g\"\n",
        "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/.well-known/ohttp-gateway\"\ngateway = \"https://gw.example/g\"\n",
        "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"relay\"\ngateway = \"https://gw.example/g\"\n",
        "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://gw.example\"\n",
        "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"http://gw.example/g\"\n",
        "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://gw.example/g\"\n[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://other.example/g\"\n",
        "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay\"\n",
        "odoh_proxy_targets = [\"https://odoh.example/dns-query\"]\n",
        "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example\"]\n",
        "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"tls://odoh.example/q\"]\n",
        "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/a b\"]\n",
        "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/q?x=1\"]\n",
        "listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/q\", \"https://ODOH.example/q\"]\n",
        "dnscrypt_provider_name = \"\"\n",
        "dnscrypt_provider_name = \"not a name!\"\n",
        "acme_challenge = \"tls-alpn-01\"\n",
        "update_channel = \"beta\"\n",
        "acme_directory_url = \"not a url\"\n",
        "acme_directory_url = \"http://ca.example/dir\"\n",
        "acme_contact_email = \"not-an-email\"\n",
        "acme_domains = [\"bad name!\"]\n",
        "acme_domains = [\"*.example.com\"]\n",
        "acme_cert_file = \"\"\n",
        "acme_cert_file = \"cert.pem\"\n",
    ] {
        assert!(Config::from_toml_str(text).is_err(), "{text:?}");
    }
    Config::from_toml_str("acme_directory_url = \"http://127.0.0.1:14000/dir\"\nacme_challenge = \"dns01\"\nacme_domains = [\"*.example.com\", \"dns.example.com\"]\nacme_contact_email = \"ops@example.com\"\nacme_cert_file = \"c.pem\"\nacme_key_file = \"k.pem\"\necs_mode = \"send\"\necs_custom_ip = \"203.0.113.0\"\nquery_source = \"127.0.0.1\"\nedns_tcp_keepalive_secs = 6553\n")
        .expect("쓸 수 있는 값은 받아들인다");
    let relays = Config::from_toml_str(
        "listen_doh = [\"127.0.0.1:8443\"]\n[[ohttp_relays]]\npath = \"/relay/a\"\ngateway = \"https://gw.example/.well-known/ohttp-gateway\"\n[[ohttp_relays]]\npath = \"/dns-queryx\"\ngateway = \"https://[2001:db8::1]:8443/g#gw.example\"\n",
    )
    .expect("OHTTP relays with a DoH listener");
    assert_eq!(relays.ohttp_relays[0].path, "/relay/a");
    assert_eq!(
        relays.ohttp_relays[1].gateway,
        "https://[2001:db8::1]:8443/g#gw.example"
    );
    Config::from_toml_str("listen_doh = [\"127.0.0.1:8443\"]\nodoh_proxy_targets = [\"https://odoh.example/dns-query\", \"https://[2001:db8::1]:8443/q#odoh.example\"]\n")
        .expect("ODoH proxy targets with a DoH listener");
}

#[test]
fn oblivious_services_need_a_listener_that_speaks_http() {
    let services = [
        ("odoh_target", "odoh_target = true\n"),
        ("ohttp_gateway", "ohttp_gateway = true\n"),
        (
            "odoh_proxy_targets",
            "odoh_proxy_targets = [\"https://odoh.example/q\"]\n",
        ),
        (
            "ohttp_relays",
            "[[ohttp_relays]]\npath = \"/relay\"\ngateway = \"https://gw.example/g\"\n",
        ),
    ];
    for (key, service) in services {
        for listener in ["listen_doh", "listen_doh3"] {
            let text = format!("{listener} = [\"127.0.0.1:8443\"]\n{service}");
            Config::from_toml_str(&text).unwrap_or_else(|error| panic!("{text}: {error}"));
        }
        for listener in ["", "listen_doq = [\"127.0.0.1:853\"]\n"] {
            let text = format!("{listener}{service}");
            let error = Config::from_toml_str(&text).unwrap_err().to_string();
            let named = [key, "listen_doh or listen_doh3"].map(|part| error.contains(part));
            assert_eq!(named, [true; 2], "{error}");
        }
    }
}

#[test]
fn a_doh_path_a_uri_template_would_change_is_rejected() {
    for path in ["/a{b}", "/dns'query", "/쿼리", "/a|b", "/q%4", "/q%zz"] {
        let text = format!("doh_path = \"{path}\"\n");
        assert!(Config::from_toml_str(&text).is_err(), "{path}");
    }
    for path in ["/dns-query", "/q%41", "/a/b~c_d.e-f!$&()*+,;=:@"] {
        let text = format!("doh_path = \"{path}\"\n");
        assert!(Config::from_toml_str(&text).is_ok(), "{path}");
    }
}

#[test]
fn a_wildcard_listener_names_the_address_it_already_covers() {
    let reason = |listen: &[&str]| {
        let config = Config {
            listen: listen.iter().map(|a| a.parse().unwrap()).collect(),
            ..Config::default()
        };
        match config.validate() {
            Err(ConfigError::Invalid(msg)) => msg,
            other => panic!("{listen:?} was not rejected: {other:?}"),
        }
    };
    assert!(reason(&["127.0.0.1:53", "0.0.0.0:53"])
        .contains("listen(TCP)=0.0.0.0:53 already covers listen(TCP)=127.0.0.1:53"),);
    assert!(reason(&["0.0.0.0:53", "[::]:53"])
        .contains("listen(TCP)=[::]:53 already covers listen(TCP)=0.0.0.0:53"));
    assert!(reason(&["127.0.0.1:53", "127.0.0.1:53"]).contains("are the same address"));
    assert!(reason(&["127.0.0.1:53", "[::ffff:127.0.0.1]:53"]).contains("are the same address"));
    assert!(reason(&["0.0.0.0:53", "[::ffff:192.0.2.1]:53"]).contains("already covers"));
}

#[test]
fn rejects_port_zero_listener() {
    assert!(Config::from_toml_str("listen = [\"127.0.0.1:0\"]\n").is_err());
    assert!(
        Config::from_toml_str("listen = [\"127.0.0.1:53\"]\nlisten_dot = [\"0.0.0.0:0\"]\n")
            .is_err()
    );
}

#[test]
fn rejects_same_transport_listener_conflict() {
    assert!(Config::from_toml_str("listen = [\"0.0.0.0:53\", \"0.0.0.0:53\"]\n").is_err());

    assert!(Config::from_toml_str("listen = [\"0.0.0.0:53\", \"127.0.0.1:53\"]\n").is_err());

    assert!(Config::from_toml_str("listen = [\"127.0.0.1:53\", \"192.168.1.1:5353\"]\n").is_ok());

    assert!(Config::from_toml_str("listen = [\"[::]:53\", \"0.0.0.0:53\"]\n").is_err());
}

#[test]
fn dnscrypt_address_conflicts_with_tcp_listeners_too() {
    let doh = "listen_doh = [\"127.0.0.1:8443\"]\nlisten_dnscrypt = [\"127.0.0.1:8443\"]\n";
    assert!(
        Config::from_toml_str(doh).is_err(),
        "DoH 와 포트가 겹치면 거부해야 합니다"
    );

    let dot = "listen_dot = [\"127.0.0.1:853\"]\nlisten_dnscrypt = [\"127.0.0.1:853\"]\n";
    assert!(
        Config::from_toml_str(dot).is_err(),
        "DoT 와 포트가 겹치면 거부해야 합니다"
    );

    let apart = "listen_doh = [\"127.0.0.1:8443\"]\nlisten_dnscrypt = [\"127.0.0.1:8444\"]\n";
    assert!(
        Config::from_toml_str(apart).is_ok(),
        "포트가 다르면 함께 열 수 있습니다"
    );
}

#[test]
fn ddr_name_requires_a_reachable_encrypted_listener() {
    assert!(Config::from_toml_str("ddr_name = \"dns.example.net\"\n").is_err());
    assert!(Config::from_toml_str(
        "ddr_name = \"dns.example.net\"\nlisten_dnscrypt = [\"127.0.0.1:5443\"]\n"
    )
    .is_err());

    const CERT: &str = "tls_self_signed_host = \"dns.example.net\"\n";
    for key in ["listen_dot", "listen_doh", "listen_doq", "listen_doh3"] {
        let toml = format!("ddr_name = \"dns.example.net\"\n{key} = [\"127.0.0.1:8853\"]\n{CERT}");
        assert!(
            Config::from_toml_str(&toml).is_ok(),
            "{key}만 열려 있어도 알릴 것이 있습니다"
        );
    }

    let with_dot =
        |name: &str| format!("ddr_name = \"{name}\"\nlisten_dot = [\"127.0.0.1:853\"]\n{CERT}");
    assert!(Config::from_toml_str(&with_dot("dns.example.net.")).is_ok());
    assert!(Config::from_toml_str(&with_dot("dns..example")).is_err());
    assert!(Config::from_toml_str(&with_dot("dns example")).is_err());
    assert!(Config::from_toml_str(&with_dot(&"a".repeat(64))).is_err());

    assert!(Config::from_toml_str("ddr_name = \"\"\n").is_ok());
}

#[test]
fn listeners_that_take_no_query_are_advised_about() {
    for (toml, advised) in [
        ("listen = []", "no listening addresses"),
        ("proxy_protocol_ports = [853]", "`proxy_protocol_trusted`"),
        (
            "proxy_protocol_ports = [853]\nproxy_protocol_trusted = [\"192.0.2.0/24\"]",
            "",
        ),
    ] {
        let config = Config::from_toml_str(toml).unwrap();
        let advisories = config.advisories_since(&Config::default());
        assert_eq!(advisories.len(), usize::from(!advised.is_empty()), "{toml}");
        assert!(advisories.concat().contains(advised), "{advisories:?}");
    }
}
