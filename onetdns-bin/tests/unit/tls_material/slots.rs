use super::*;

use onetdns_core::test_scratch::ScratchDir;
use onetdns_tls::SelfSigned;

fn slots_of(cfg: &Config, self_signed_file: Option<&std::path::Path>) -> TlsSlots {
    TlsSlots::new(PreparedTls::load(cfg, self_signed_file, TicketKeys::default()).unwrap())
}

#[test]
fn every_transport_keeps_its_own_ticket_key() {
    let cfg = Config {
        tls_self_signed_host: Some("localhost".to_string()),
        ..Config::default()
    };
    let keys = || TicketKeys::from_each([1, 2, 3, 4].map(|byte| Some([byte; 32].into())));
    let slots = TlsSlots::new(PreparedTls::load(&cfg, None, keys()).unwrap());
    assert_eq!(slots.ticket_keys().each(), keys().each());
}

#[test]
fn replacing_the_certificate_file_swaps_the_live_certificate() {
    let dir = ScratchDir::new();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let write = |host: &str| {
        let made = SelfSigned::server(host);
        std::fs::write(&cert_path, made.certificate_pem()).expect("인증서 저장");
        std::fs::write(&key_path, made.key_pem().as_bytes()).expect("개인키 저장");
    };
    write("first.test");

    let cfg = Config {
        tls_cert: Some(cert_path.clone()),
        tls_key: Some(key_path.clone()),
        ..Config::default()
    };
    let slots = slots_of(&cfg, None);
    let before = slots.dot.load().identity.clone();

    assert!(
        slots
            .refresh_certificate_files(&cfg)
            .expect("같은 파일 재확인")
            .is_empty(),
        "내용이 그대로인데 인증서를 갈았습니다"
    );

    write("second.test");
    assert_eq!(
        slots
            .refresh_certificate_files(&cfg)
            .expect("바뀐 파일 재확인"),
        vec!["tls_cert"],
        "갱신된 인증서를 읽지 못했습니다"
    );
    let after = slots.identity();
    assert_ne!(
        before.chain(),
        after.chain(),
        "수신 주소가 이전 인증서를 계속 내밉니다"
    );
    for served in [
        &slots.dot,
        &slots.doh,
        &slots.doq,
        &slots.doh3,
        &slots.control,
    ] {
        assert!(
            Arc::ptr_eq(&served.load().identity, &after),
            "전송 하나만 새 인증서로 갈렸습니다"
        );
    }

    let ca_path = dir.join("ca.pem");
    let write_ca = |name| {
        std::fs::write(&ca_path, SelfSigned::server(name).certificate_pem()).expect("CA 저장")
    };
    write_ca("ca-one.test");
    let mtls = Config {
        tls_client_ca: Some(ca_path.clone()),
        ..cfg.clone()
    };
    let mtls_slots = slots_of(&mtls, None);
    assert!(
        mtls_slots
            .refresh_certificate_files(&mtls)
            .expect("같은 CA 재확인")
            .is_empty(),
        "CA 번들이 그대로인데 교체했습니다"
    );
    write_ca("ca-two.test");
    assert_eq!(
        mtls_slots
            .refresh_certificate_files(&mtls)
            .expect("바뀐 CA 재확인"),
        vec!["tls_client_ca"],
        "갱신된 mTLS CA 번들을 읽지 못했습니다"
    );

    let self_signed = Config {
        tls_self_signed_host: Some("localhost".to_string()),
        ..cfg.clone()
    };
    assert!(
        slots
            .refresh_certificate_files(&self_signed)
            .expect("자체 서명 확인")
            .is_empty(),
        "자체 서명으로 도는 동안에는 파일이 근거가 아닙니다"
    );
}

#[test]
fn quic_reset_key_follows_the_private_key() {
    let dir = ScratchDir::new();
    let kept = dir.join("self-signed.pem");
    let cfg = Config {
        tls_self_signed_host: Some("dns.test".into()),
        ..Config::default()
    };
    let token = |file: Option<&std::path::Path>| slots_of(&cfg, file).quic_reset.token(b"SERVERID");

    let first = token(Some(&kept));
    assert_eq!(token(Some(&kept)), first, "a restart with the same key");
    assert_ne!(token(None), first, "a new private key");
}
