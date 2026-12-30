use super::*;
use crate::testing::{der_tlv, ml_dsa_cert, ml_dsa_pkcs8};

#[test]
/// Without anti-replay, 0 is a correctness condition, not a policy.
fn secure_resumption_default_refuses_early_data() {
    assert_eq!(
        ServerResumption::secure_default().max_early_data,
        0,
        "안티리플레이 없이 0-RTT를 받으면 재생된 질의를 그대로 처리한다"
    );
}

#[test]
fn invalid_wire_configuration_is_rejected_before_handshake() {
    let mut cfg = ClientConfig {
        server_name: "dns.example".to_string(),
        alpn: vec![b"h2".to_vec()],
        ..Default::default()
    };
    assert!(client_config_wire_is_valid(&cfg));

    cfg.alpn.push(b"h2".to_vec());
    assert!(!client_config_wire_is_valid(&cfg));
    cfg.alpn.pop();

    cfg.session = Some(crate::session::TlsSession {
        server_name: "dns.example".to_string(),
        suite: TLS_AES_128_GCM_SHA256,
        psk: vec![0; 31],
        ticket: vec![1],
        lifetime_secs: 60,
        age_add: 0,
        max_early_data: 0,
        alpn: Some(b"h2".to_vec()),
        server_transport_params: Vec::new(),
        obtained_at_ms: 0,
    });
    assert!(!client_config_wire_is_valid(&cfg));
    cfg.session.as_mut().unwrap().psk.push(0);
    assert!(client_config_wire_is_valid(&cfg));
    cfg.session.as_mut().unwrap().alpn = Some(b"h3".to_vec());
    assert!(!client_config_wire_is_valid(&cfg));

    let mut server = ServerConfig {
        cert_chain: vec![vec![1]],
        sign_scheme: ECDSA_SECP256R1_SHA256,
        sign: Arc::new(|_| Vec::new()),
        alpn: Vec::new(),
        client_ca: None,
        resumption: Some(ServerResumption {
            ticketer: Arc::new(crate::session::Ticketer::from_key([1; 32])),
            lifetime_secs: crate::session::MAX_TICKET_LIFETIME_SECS,
            max_early_data: 0,
        }),
        key_exchange: Default::default(),
    };
    assert!(server_config_wire_is_valid(&server));
    server.resumption.as_mut().unwrap().lifetime_secs += 1;
    assert!(!server_config_wire_is_valid(&server));
}

#[test]
/// RFC 9881 allows a seed, an expanded key, or both; only forms with a seed are read, and an
/// expanded key beside the seed must be the one the seed expands to.
fn ml_dsa_44_keys_load_only_with_a_seed() {
    use crate::der::{OCTET_STRING, SEQUENCE};
    let seed = [0x43; 32];
    let (cert, seed_form) = ml_dsa_cert::<MlDsa44>(seed, "dns.test", false, None);
    assert!(ServerConfig::from_pkcs8(cert.clone(), &seed_form).is_some());

    let expanded = der_tlv(OCTET_STRING, &[0; 2560]);
    let both = [der_tlv(OCTET_STRING, &seed), expanded.clone()].concat();
    let both = ml_dsa_pkcs8::<MlDsa44>(&der_tlv(SEQUENCE, &both));
    assert!(
        ServerConfig::from_pkcs8(cert.clone(), &both).is_none(),
        "시드와 맞지 않는 확장 키는 거부해야 한다"
    );
    assert!(ServerConfig::from_pkcs8(cert.clone(), &ml_dsa_pkcs8::<MlDsa44>(&expanded)).is_none());

    let (_, other_key) = ml_dsa_cert::<MlDsa44>([0x44; 32], "dns.test", false, None);
    assert!(
        ServerConfig::from_pkcs8(cert, &other_key).is_none(),
        "인증서와 다른 키는 거부해야 합니다"
    );
}
