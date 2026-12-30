use super::*;
use crate::transport::tls_configs_from;
use onetdns_core::test_scratch::ScratchDir;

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
/// The served chain is checked without its key, which only the listeners hold.
fn the_served_key_is_checked_against_the_served_leaf() {
    let material = |host| {
        let (cert, key) = onetdns_transport::generate_self_signed_pem(host).unwrap();
        onetdns_transport::parse_pem(&cert, &key).unwrap()
    };
    let signer = |(certs, key): &(Vec<Vec<u8>>, Vec<u8>)| {
        let served = onetdns_tls::ServerConfig::from_chain_pkcs8(certs.clone(), key).unwrap();
        Signer {
            scheme: served.sign_scheme,
            sign: served.sign.clone(),
        }
    };
    let (served, other) = (material("dns.example"), material("other.example"));
    let (info, key_matches) = inspect_served(&served.0, &signer(&served)).unwrap();
    assert!(key_matches, "서비스 중인 키를 맞지 않는다고 했습니다");
    assert!(info.self_signed && info.chain_links_valid && info.all_times_valid);
    let (_, key_matches) = inspect_served(&served.0, &signer(&other)).unwrap();
    assert!(!key_matches, "다른 키로 서명하는데 맞는다고 했습니다");
}

#[test]
fn the_self_signed_certificate_is_kept_while_its_host_stays() {
    let dir = ScratchDir::new();
    let file = self_signed_file(Some(&dir.join("OnetDNS.toml"))).unwrap();

    let (first, _) = self_signed_material("dns.example", Some(&file)).unwrap();
    assert!(self_signed_is_kept(Some(&file), &first[0]));
    let (again, _) = self_signed_material("dns.example", Some(&file)).unwrap();
    assert_eq!(first, again, "다시 시작하면 인증서가 바뀝니다");

    let (other, _) = self_signed_material("other.example", Some(&file)).unwrap();
    assert_ne!(first, other, "다른 호스트에 이전 인증서를 썼습니다");
    assert!(!self_signed_is_kept(Some(&file), &first[0]));
    assert!(self_signed_is_kept(Some(&file), &other[0]));

    let (unkept, _) = self_signed_material("dns.example", None).unwrap();
    assert!(!self_signed_is_kept(None, &unkept[0]));
}

fn config(text: &str) -> Config {
    Config::from_toml_str(text).unwrap()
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
    let (cert, key) = onetdns_transport::generate_self_signed_pem("dns.example").unwrap();
    let body = format!(
        "{{\"certificate_chain\":{},\"private_key\":{}}}",
        onetdns_core::json::escape(&cert),
        onetdns_core::json::escape(&key)
    );
    let reload = Arc::new(std::sync::atomic::AtomicBool::new(false));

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
/// Clients pin a self-signed certificate; if transports differed, a certificate taken from one
/// would not work on another, which shows when DDR advertises several encrypted addresses.
fn every_encrypted_transport_presents_the_same_self_signed_certificate() {
    let cfg = Config {
        tls_self_signed_host: Some("localhost".to_string()),
        ..Config::default()
    };
    let material = native_tls_material(&cfg, None).expect("TLS 인증서를 읽지 못했습니다");
    let (dot, doh, doq, doh3) =
        tls_configs_from(&cfg, &material, crate::transport::TicketKeys::default())
            .expect("TLS 설정을 만들지 못했습니다");
    assert!(!dot.cert_chain.is_empty(), "인증서 체인이 비었습니다");
    assert_eq!(dot.cert_chain, doh.cert_chain, "DoH가 다른 인증서를 냅니다");
    assert_eq!(dot.cert_chain, doq.cert_chain, "DoQ가 다른 인증서를 냅니다");
    assert_eq!(
        dot.cert_chain, doh3.cert_chain,
        "DoH3가 다른 인증서를 냅니다"
    );
}
