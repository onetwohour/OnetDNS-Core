use super::*;
use crate::msg::consts::TLS_AES_128_GCM_SHA256;
use crate::testing::{insecure_test_client, self_signed_server};

#[test]
fn secure_resumption_default_refuses_early_data() {
    assert_eq!(
        ServerResumption::secure_default().max_early_data,
        0,
        "안티리플레이 없이 0-RTT를 받으면 재생된 질의를 그대로 처리한다"
    );
}

#[test]
fn a_client_trusts_nobody_until_it_is_told_whom() {
    let server = self_signed_server("dns.example");
    let message = crate::cert::certificate_message(&server.identity.chain);
    let trusts = |client: &ClientConfig| {
        let certificates = CertificateList::tls13(&message.body).unwrap();
        client.verified(certificates).is_ok()
    };
    let mut client = ClientConfig {
        server_name: "dns.example".to_string(),
        ..Default::default()
    };
    assert!(!trusts(&client));
    client.insecure_verifier = insecure_test_client("").insecure_verifier;
    assert!(trusts(&client));
    client.server_name = "other.example".to_string();
    assert!(!trusts(&client));
    client.verify_name = false;
    assert!(trusts(&client));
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
        rtt_ms: None,
        obtained_at_ms: 0,
    });
    assert!(!client_config_wire_is_valid(&cfg));
    cfg.session.as_mut().unwrap().psk.push(0);
    assert!(client_config_wire_is_valid(&cfg));
    cfg.session.as_mut().unwrap().alpn = Some(b"h3".to_vec());
    assert!(!client_config_wire_is_valid(&cfg));

    let mut server = self_signed_server("dns.example").with_resumption(ServerResumption {
        lifetime_secs: crate::session::MAX_TICKET_LIFETIME_SECS,
        ..ServerResumption::secure_default()
    });
    assert!(server_config_wire_is_valid(&server));
    server.resumption.as_mut().unwrap().lifetime_secs += 1;
    assert!(!server_config_wire_is_valid(&server));
}
