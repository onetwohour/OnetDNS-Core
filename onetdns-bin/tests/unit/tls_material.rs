use super::*;

use onetdns_core::test_scratch::ScratchDir;

use crate::tls_material::slots::{PreparedTls, TicketKeys};

#[test]
fn a_self_signed_host_takes_precedence_over_certificate_files() {
    let source = |text: &str| {
        let cfg = Config::from_toml_str(text).unwrap();
        TlsSource::of(&cfg).map(|source| source.name())
    };
    let files = "tls_cert = \"/c.pem\"\ntls_key = \"/k.pem\"\n";
    assert_eq!(source(files), Some("files"));
    let both = format!("{files}tls_self_signed_host = \"dns.example\"\n");
    assert_eq!(source(&both), Some("self_signed"));
    assert_eq!(source("tls_cert = \"/c.pem\"\n"), None);
}

#[test]
fn a_self_signed_certificate_is_a_whole_chain() {
    let made = SelfSigned::server("dns.example");
    let info = inspect_chain(&[made.certificate().to_vec()]).unwrap();
    assert!(info.self_signed && info.chain_links_valid && info.all_times_valid);
    assert!(info.chain_constraints_valid);
}

#[test]
fn the_self_signed_certificate_is_kept_while_its_host_stays() {
    let dir = ScratchDir::new();
    let file = self_signed_file(Some(&dir.join("OnetDNS.toml"))).unwrap();
    let served = |host, file| self_signed_identity(host, file).chain()[0].clone();

    for host in ["dns.example", "192.0.2.1", "2001:db8::1"] {
        let first = served(host, Some(&file));
        assert!(self_signed_is_kept(Some(&file), &first));
        assert_eq!(
            served(host, Some(&file)),
            first,
            "다시 시작하면 인증서가 바뀝니다: {host}"
        );

        let other = served("other.example", Some(&file));
        assert_ne!(first, other, "다른 호스트에 이전 인증서를 썼습니다");
        assert!(!self_signed_is_kept(Some(&file), &first));
        assert!(self_signed_is_kept(Some(&file), &other));
    }
    assert!(!self_signed_is_kept(None, &served("dns.example", None)));
}

#[test]
fn a_saved_certificate_that_cannot_be_served_is_replaced() {
    let dir = ScratchDir::new();
    let file = dir.join("tls-self-signed.pem");
    let (one, other) = (
        SelfSigned::server("dns.example"),
        SelfSigned::server("dns.example"),
    );
    for kept in [
        String::new(),
        one.certificate_pem(),
        [one.certificate_pem().as_str(), &other.key_pem()].concat(),
    ] {
        std::fs::write(&file, &kept).unwrap();
        let served = self_signed_identity("dns.example", Some(&file));
        assert_ne!(served.chain()[0], one.certificate(), "{kept}");
        assert!(self_signed_is_kept(Some(&file), &served.chain()[0]));
    }
}

fn config(text: &str) -> Config {
    Config::from_toml_str(text).unwrap()
}

#[test]
fn a_chain_clients_would_refuse_is_not_served() {
    let identity = |made: &SelfSigned, above: Option<&SelfSigned>| {
        let above = above.map(SelfSigned::certificate_pem).unwrap_or_default();
        let chain = [made.certificate_pem(), above].concat();
        Identity::from_pem(chain.as_bytes(), made.key_pem().as_bytes()).unwrap()
    };
    let server = SelfSigned::server("dns.example");
    assert_eq!(require_servable(&identity(&server, None)), Ok(()));
    let stranger = SelfSigned::server("other.example");
    let client = SelfSigned::client("client.example");
    for (refused, why) in [
        (identity(&server, Some(&stranger)), "do not link"),
        (identity(&client, None), "EKU"),
    ] {
        let error = require_servable(&refused).unwrap_err();
        assert!(error.contains(why), "{error}");
    }
}

#[test]
fn encrypted_dns_asks_for_client_certificates_and_the_control_plane_does_not() {
    let material = |client_ca| TlsMaterial {
        identity: Arc::new(SelfSigned::server("dns.example").into_identity()),
        client_ca,
    };
    let asking = material(Some(Arc::new(TrustStore::empty())));
    let cfg = config("tls_key_exchange = \"require_hybrid\"\n");
    let dns = native_tls_config(&cfg, &[b"dot"], &asking, None);
    let control = control_tls_config(&cfg, &asking);
    assert!(dns.client_ca.is_some() && dns.resumption.is_none());
    assert!(control.client_ca.is_none() && control.resumption.is_some());
    let open = native_tls_config(&cfg, &[b"dot"], &material(None), None);
    assert!(open.client_ca.is_none() && open.resumption.is_some());

    let hybrid = onetdns_tls::KeyExchangePolicy::RequireHybrid;
    assert_eq!(
        [&dns, &control].map(|tls| tls.key_exchange == hybrid),
        [true, false]
    );
    let cfg = config("control_tls_key_exchange = \"require_hybrid\"\n");
    let dns = native_tls_config(&cfg, &[b"dot"], &asking, None);
    let control = control_tls_config(&cfg, &asking);
    assert_eq!(
        [&dns, &control].map(|tls| tls.key_exchange == hybrid),
        [false, true]
    );
}

#[test]
fn an_issued_certificate_goes_where_the_listeners_read_it() {
    let config_path = Path::new("/etc/OnetDNS/OnetDNS.toml");
    let beside = AcmeFiles::of(&config(""), Some(config_path)).unwrap();
    assert_eq!(beside.cert, Path::new("/etc/OnetDNS/acme-cert.pem"));
    assert_eq!(beside.key, Path::new("/etc/OnetDNS/acme-key.pem"));
    assert_eq!(
        beside.account_key.as_deref(),
        Some(Path::new("/etc/OnetDNS/acme-account-key.pem"))
    );
    assert!(AcmeFiles::of(&config(""), None).is_none());

    let served = config("tls_cert = \"/srv/cert.pem\"\ntls_key = \"/srv/key.pem\"\n");
    let files = AcmeFiles::of(&served, Some(config_path)).unwrap();
    assert_eq!(files.cert, Path::new("/srv/cert.pem"));
    assert!(!files.needs_serving(&served));

    let separate = config(
        "tls_cert = \"/srv/cert.pem\"\ntls_key = \"/srv/key.pem\"\nacme_cert_file = \"/acme/cert.pem\"\nacme_key_file = \"/acme/key.pem\"\n",
    );
    let files = AcmeFiles::of(&separate, Some(config_path)).unwrap();
    assert_eq!(files.cert, Path::new("/acme/cert.pem"));
    assert!(
        !files.needs_serving(&separate),
        "tls_cert 가 가리키는 다른 파일을 바꿨습니다"
    );

    let self_signed = config("tls_self_signed_host = \"dns.example\"\n");
    let files = AcmeFiles::of(&self_signed, Some(config_path)).unwrap();
    assert!(files.needs_serving(&self_signed));
    let after = config(
        &files
            .serve("tls_self_signed_host = \"dns.example\"\n")
            .unwrap(),
    );
    assert_eq!(after.tls_cert.as_deref(), Some(files.cert.as_path()));
    assert_eq!(after.tls_key.as_deref(), Some(files.key.as_path()));
    assert_eq!(after.tls_self_signed_host, None);
    assert!(!files.needs_serving(&after));
}

#[test]
fn a_request_without_a_directory_uses_lets_encrypt_and_is_recorded() {
    let before = config("");
    let request = AcmeRequest::parse(
        "{\"domains\":[\"dns.example.com\"],\"challenge\":\"dns01\"}",
        &before,
    )
    .unwrap();
    assert!(!request.recorded_in(&before));
    let after = config(&request.record("").unwrap());
    assert_eq!(
        after.acme_directory_url.as_deref(),
        Some(DEFAULT_ACME_DIRECTORY)
    );
    assert_eq!(after.acme_domains, ["dns.example.com"]);
    assert_eq!(after.acme_challenge, "dns01");
    assert!(request.recorded_in(&after));

    let again = AcmeRequest::parse("{}", &after).unwrap();
    assert!(
        again.recorded_in(&after),
        "설정에 있는 값으로 다시 발급하지 않습니다"
    );
    assert!(AcmeRequest::renewal(&before).is_none());
    assert!(AcmeRequest::renewal(&after).is_some());
}

#[test]
fn renewal_starts_with_a_third_of_the_lifetime_left() {
    let day = 86_400;
    assert!(!renewal_due(0, 90 * day, 59 * day));
    assert!(renewal_due(0, 90 * day, 60 * day));
    assert!(!renewal_due(0, 6 * day, 3 * day));
    assert!(renewal_due(0, 6 * day, 4 * day));
}

#[test]
fn an_uploaded_certificate_without_tls_cert_goes_next_to_the_config() {
    let dir = ScratchDir::new();
    let config_path = dir.join("OnetDNS.toml");
    std::fs::write(&config_path, "tls_self_signed_host = \"dns.example\"\n").unwrap();
    let made = SelfSigned::server("dns.example");
    let (cert, key) = (made.certificate_pem(), made.key_pem());
    let body = format!(
        "{{\"certificate_chain\":{},\"private_key\":{}}}",
        onetdns_core::json::escape(cert.as_str()),
        onetdns_core::json::escape(key.as_str())
    );
    let reload = Signal::default();

    tls_configure(
        &body,
        &None,
        &None,
        &Some(config_path.clone()),
        &ConfigTextSlot::default(),
        &reload,
    )
    .unwrap();

    let after = config(&std::fs::read_to_string(&config_path).unwrap());
    assert_eq!(after.tls_cert, Some(dir.join("tls-cert.pem")));
    assert_eq!(after.tls_key, Some(dir.join("tls-key.pem")));
    assert_eq!(
        after.tls_self_signed_host, None,
        "자체 서명 인증서가 앞섭니다"
    );
    let saved = std::fs::read_to_string(dir.join("tls-cert.pem")).unwrap();
    assert_eq!(saved.trim(), cert.trim());
}

#[test]
fn every_encrypted_transport_presents_the_same_self_signed_certificate() {
    let cfg = Config {
        tls_self_signed_host: Some("localhost".to_string()),
        ..Config::default()
    };
    let tls = PreparedTls::load(&cfg, None, TicketKeys::default()).unwrap();
    let served = tls.dot.identity.chain();
    for other in [&tls.doh, &tls.doq, &tls.doh3] {
        assert_eq!(other.identity.chain(), served);
    }
}
