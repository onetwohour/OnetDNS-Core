use super::*;
use crate::config::ClientConfig;
use crate::engine::testing::{make_server_cfg, rewrite_messages, run_handshake, test_client};
use crate::engine::ClientHandshake;
use crate::kx::KeyExchange;
use crate::msg::ServerHello;
use crate::testing::{handshake_messages, insecure_test_client};

#[test]
fn kdig_gnutls_client_hello_produces_server_hello() {
    let ch_wire = onetdns_core::from_hex("01000152030373c67427c6b2c1c098088176799beb520c0fe6eacadb08e91a61293356a5cdd90000081302130313011304010001210039003c0f1401fe406eefb89ce19ac3f4e60e199bf31a56fed90508ffffffffffffffff0408ffffffffffffffff0b0243e80102538811080000000100000001002d000302010000170000000500050100000000002b0003020304ff01000100001c00024001000b00020100000a000a0008001d001700180019000d00220020040108090804040308070501080a0805050308080601080b08060603020102030033006b0069001d0020715352b8da70c372eaad650b085d39b492052afcc8cd1210fb700d301e73110c0017004104f94eccac641524772d8d098b30afda56d38a6a7d043824537d906b3c5ccdd66895c057ce35c1016cce7f6351714017c375b8a93e0a90f9cb2c9b8eedc53431f0002300000016000000100006000403646f71").unwrap();

    let mut server = ServerHandshake::new(
        Arc::new(make_server_cfg(vec![b"doq".to_vec()])),
        b"stp".to_vec(),
    );
    server
        .provide(Level::Initial, &ch_wire)
        .expect("kdig CH 수용");
    let flight = server.take_crypto();
    assert!(
        !flight.is_empty(),
        "kdig CH에 서버가 아무 crypto도 내지 않았다. DoQ 무응답의 근본 원인"
    );

    let initial: Vec<u8> = flight
        .iter()
        .filter(|(l, _)| *l == Level::Initial)
        .flat_map(|(_, d)| d.clone())
        .collect();
    assert!(
        !initial.is_empty(),
        "Initial 레벨 출력 없음(ServerHello 미생성)"
    );
    assert_eq!(
        initial[0], 0x02,
        "첫 핸드셰이크 메시지가 ServerHello(0x02)가 아님"
    );
}

#[test]
/// A hello whose signature algorithms omit this side's scheme is answered with the certificate
/// at hand, as RFC 8446 allows.
fn quic_server_answers_only_acceptable_client_hellos() {
    let client_cfg = ClientConfig {
        alpn: vec![b"doq".to_vec()],
        ..insecure_test_client("localhost")
    };
    let mut client = ClientHandshake::new(client_cfg, b"ctp".to_vec()).unwrap();
    let initial = client.take_crypto();
    let hello = ClientHello::parse(&handshake_messages(&initial[0].1)[0].body).unwrap();

    let cfg = Arc::new(make_server_cfg(vec![b"doq".to_vec()]));
    let answer = |hello: &ClientHello| {
        let mut server = ServerHandshake::new(Arc::clone(&cfg), b"stp".to_vec());
        let accepted = server
            .provide(Level::Initial, &hello.to_handshake().encode())
            .is_ok();
        (accepted, !server.take_crypto().is_empty())
    };
    assert_eq!(
        answer(&hello),
        (true, true),
        "정상 ClientHello 에는 답해야 한다"
    );

    let mut broken_share = hello.clone();
    broken_share
        .extensions
        .iter_mut()
        .find(|extension| extension.ext_type == EXT_KEY_SHARE)
        .unwrap()
        .data
        .push(0);
    assert_eq!(
        answer(&broken_share),
        (false, false),
        "키 공유가 깨진 ClientHello 에는 HelloRetryRequest 도 보내지 않아야 한다"
    );

    let other_schemes = |hello: &ClientHello| {
        let mut changed = hello.clone();
        let signature_algorithms = changed
            .extensions
            .iter_mut()
            .find(|extension| extension.ext_type == EXT_SIGNATURE_ALGORITHMS)
            .unwrap();
        let offered: Vec<u16> = signature_algorithms
            .as_signature_algorithms()
            .unwrap()
            .into_iter()
            .filter(|scheme| *scheme != cfg.sign_scheme)
            .collect();
        *signature_algorithms = Extension::signature_algorithms(&offered);
        changed
    };
    assert_eq!(
        answer(&other_schemes(&hello)),
        (true, true),
        "이쪽 서명 방식이 목록에 없어도 가진 인증서로 답해야 한다"
    );

    let mut empty_shares = hello;
    empty_shares
        .extensions
        .iter_mut()
        .find(|extension| extension.ext_type == EXT_KEY_SHARE)
        .unwrap()
        .data = vec![0, 0];
    assert_eq!(
        answer(&empty_shares),
        (true, true),
        "키 공유가 비었으면 다시 시도를 요청해야 한다"
    );
    assert_eq!(
        answer(&other_schemes(&empty_shares)),
        (true, true),
        "서명 방식 목록과 무관하게 다시 시도를 요청해야 한다"
    );
}

#[test]
/// A server that has not asked for a certificate takes only Finished from the client. The header of
/// another message, or of a longer one, fails before its body arrives.
fn a_refused_header_fails_before_its_body() {
    for (header, expected) in [
        (
            [HandshakeType::Certificate.0, 0x10, 0, 0],
            TlsError::UnexpectedMessage,
        ),
        ([HandshakeType::Finished.0, 0x10, 0, 0], TlsError::Decode),
    ] {
        let cfg = Arc::new(make_server_cfg(vec![b"doq".to_vec()]));
        let mut server = ServerHandshake::new(cfg, b"stp".to_vec());
        let mut client = test_client(&[b"doq"]);
        for (level, data) in client.take_crypto() {
            server.provide(level, &data).unwrap();
        }
        assert_eq!(
            server.provide(Level::Handshake, &header),
            Err(expected),
            "{header:?}"
        );
    }
}

#[test]
fn server_handshake_retains_shared_server_config() {
    let config = Arc::new(make_server_cfg(vec![b"doq".to_vec()]));
    let certificate = config.cert_chain[0].as_ptr();
    let handshake = ServerHandshake::new(config.clone(), b"transport".to_vec());

    assert!(Arc::ptr_eq(&handshake.cfg, &config));
    assert_eq!(handshake.cfg.cert_chain[0].as_ptr(), certificate);
    assert_eq!(Arc::strong_count(&config), 2);
}

#[test]
fn quic_engine_mtls_rejects_missing_cert() {
    use crate::trust::TrustStore;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut scfg = make_server_cfg(vec![]);
    scfg.client_ca = Some(TrustStore::from_ders([ca_cert.der().as_ref()]));
    let mut server = ServerHandshake::new(Arc::new(scfg), b"stp".to_vec());

    let client_cfg = ClientConfig {
        server_name: "localhost".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(
            crate::config::InsecureVerifier::dangerously_disable_certificate_verification(),
        ),
        alpn: vec![],
        ..Default::default()
    };
    let mut client = ClientHandshake::new(client_cfg, b"ctp".to_vec()).unwrap();

    for (lvl, d) in client.take_crypto().drain(..) {
        server.provide(lvl, &d).unwrap();
    }
    for (lvl, d) in server.take_crypto().drain(..) {
        client.provide(lvl, &d).unwrap();
    }

    let mut err = None;
    for (lvl, d) in client.take_crypto().drain(..) {
        if let Err(e) = server.provide(lvl, &d) {
            err = Some(e);
            break;
        }
    }
    assert_eq!(err, Some(TlsError::CertificateRequired));
    assert!(!server.is_complete());
}

#[test]
/// Otherwise mimicking a ticket would resume.
fn quic_engine_psk_forged_binder_rejected() {
    use crate::config::ServerResumption;

    let res = ServerResumption::secure_default();
    let make = || make_server_cfg(vec![b"doq".to_vec()]).with_resumption(res.clone());

    let mut server = ServerHandshake::new(Arc::new(make()), b"stp".to_vec());
    let client_cfg = ClientConfig {
        verify_name: true,
        alpn: vec![b"doq".to_vec()],
        ..insecure_test_client("localhost")
    };
    let mut client = ClientHandshake::new(client_cfg, b"ctp".to_vec()).unwrap();
    let (_, _, post) = run_handshake(&mut server, &mut client);
    for (lvl, d) in post {
        client.provide(lvl, &d).unwrap();
    }
    let mut session = client.take_sessions().into_iter().next().unwrap();

    session.psk[0] ^= 0xFF;
    let mut server2 = ServerHandshake::new(Arc::new(make()), b"stp".to_vec());
    let client_cfg2 = ClientConfig {
        verify_name: true,
        alpn: vec![b"doq".to_vec()],
        session: Some(session),
        ..insecure_test_client("localhost")
    };
    let mut client2 = ClientHandshake::new(client_cfg2, b"ctp".to_vec()).unwrap();
    let mut err = None;
    for (lvl, d) in client2.take_crypto().drain(..) {
        if let Err(e) = server2.provide(lvl, &d) {
            err = Some(e);
        }
    }
    assert_eq!(
        err,
        Some(TlsError::BadSignature),
        "위조 binder는 거부되어야"
    );
}

#[test]
/// RFC 8446 requires secp256r1 key exchange. The hellos are the engine client's with only
/// supported groups and key shares changed.
fn quic_engine_server_negotiates_p256_key_exchange() {
    let p256 = KeyExchange::from_seed(SECP256R1, &[0x32; 32]).unwrap();
    let x25519 = KeyExchange::from_seed(X25519, &[0x31; 32]).unwrap();
    let share = |kx: &KeyExchange| (kx.group(), kx.public_bytes());
    let original = test_client(&[b"doq"]).take_crypto().remove(0).1;
    let hello = |shares: Vec<(u16, Vec<u8>)>, cookie: Option<Vec<u8>>| {
        rewrite_messages(&original, &|message| {
            let mut ch = ClientHello::from_handshake(message).unwrap();
            for extension in &mut ch.extensions {
                match extension.ext_type {
                    EXT_KEY_SHARE => *extension = Extension::key_share_client(&shares),
                    EXT_SUPPORTED_GROUPS => *extension = Extension::supported_groups(&[SECP256R1]),
                    _ => {}
                }
            }
            if let Some(cookie) = &cookie {
                ch.extensions.push(Extension::cookie(cookie));
            }
            *message = ch.to_handshake();
        })
    };
    let new_server = || {
        ServerHandshake::new(
            Arc::new(make_server_cfg(vec![b"doq".to_vec()])),
            b"stp".to_vec(),
        )
    };
    let server_hello = |server: &mut ServerHandshake| {
        let flight = server.take_crypto();
        assert_eq!(flight[0].0, Level::Initial);
        let message = HandshakeMsg::parse(&flight[0].1).unwrap().unwrap().0;
        ServerHello::from_handshake(&message).unwrap()
    };
    let agreed = |reply: &ServerHello, kx: &KeyExchange| {
        let (group, public) = reply
            .ext(EXT_KEY_SHARE)
            .and_then(Extension::as_key_share_server)
            .unwrap();
        reply.random != crate::msg::HRR_RANDOM
            && group == kx.group()
            && kx.shared_secret(&public).is_some()
    };

    let mut server = new_server();
    server
        .provide(Level::Initial, &hello(vec![share(&p256)], None))
        .unwrap();
    assert!(
        agreed(&server_hello(&mut server), &p256),
        "P-256 키 공유만 보낸 ClientHello 에는 P-256 으로 답해야 한다"
    );

    for (retry_share, expected) in [
        (share(&p256), Ok(())),
        (share(&x25519), Err(TlsError::IllegalParameter)),
    ] {
        let group = retry_share.0;
        let mut server = new_server();
        server
            .provide(Level::Initial, &hello(Vec::new(), None))
            .unwrap();
        let retry = server_hello(&mut server);
        assert_eq!(retry.random, crate::msg::HRR_RANDOM);
        assert_eq!(
            retry
                .ext(EXT_KEY_SHARE)
                .and_then(Extension::as_key_share_hrr),
            Some(SECP256R1)
        );
        let cookie = retry.ext(EXT_COOKIE).and_then(Extension::as_cookie);
        assert_eq!(
            server.provide(Level::Initial, &hello(vec![retry_share], cookie)),
            expected,
            "다시 보낸 ClientHello 의 키 공유 곡선 {group:#06x}"
        );
        if expected.is_ok() {
            assert!(agreed(&server_hello(&mut server), &p256));
        }
    }
}

#[test]
fn quic_engine_server_checks_the_retried_client_hello() {
    let p256 = KeyExchange::from_seed(SECP256R1, &[0x32; 32]).unwrap();
    let share = [(SECP256R1, p256.public_bytes())];
    let original = test_client(&[b"doq"]).take_crypto().remove(0).1;
    let hello = |shares: &[(u16, Vec<u8>)], cookie: Option<&[u8]>, server_name: &str| {
        rewrite_messages(&original, &|message| {
            let mut ch = ClientHello::from_handshake(message).unwrap();
            for extension in &mut ch.extensions {
                match extension.ext_type {
                    EXT_KEY_SHARE => *extension = Extension::key_share_client(shares),
                    EXT_SUPPORTED_GROUPS => *extension = Extension::supported_groups(&[SECP256R1]),
                    EXT_SERVER_NAME => *extension = Extension::server_name(server_name),
                    _ => {}
                }
            }
            if let Some(cookie) = cookie {
                ch.extensions.push(Extension::cookie(cookie));
            }
            *message = ch.to_handshake();
        })
    };
    let new_server = || {
        ServerHandshake::new(
            Arc::new(make_server_cfg(vec![b"doq".to_vec()])),
            b"stp".to_vec(),
        )
    };
    let retried = |second: &dyn Fn(&[u8]) -> Vec<u8>| {
        let mut server = new_server();
        server
            .provide(Level::Initial, &hello(&[], None, "localhost"))
            .unwrap();
        let flight = server.take_crypto();
        let message = HandshakeMsg::parse(&flight[0].1).unwrap().unwrap().0;
        let cookie = ServerHello::from_handshake(&message)
            .unwrap()
            .ext(EXT_COOKIE)
            .and_then(Extension::as_cookie)
            .unwrap();
        server.provide(Level::Initial, &second(&cookie))
    };

    assert_eq!(
        retried(&|cookie| hello(&share, Some(cookie), "localhost")),
        Ok(()),
        "쿠키를 그대로 돌려준 ClientHello 는 받아야 한다"
    );
    assert_eq!(
        retried(&|_| hello(&share, None, "localhost")),
        Err(TlsError::MissingExtension),
        "HelloRetryRequest 뒤의 ClientHello 에 쿠키가 없으면 거절해야 한다"
    );
    assert_eq!(
        retried(&|_| hello(&share, Some(&[7; 32]), "localhost")),
        Err(TlsError::IllegalParameter),
        "다른 쿠키를 돌려준 ClientHello 는 거절해야 한다"
    );
    assert_eq!(
        retried(&|cookie| hello(&share, Some(cookie), "other.test")),
        Err(TlsError::IllegalParameter),
        "SNI 를 바꾼 ClientHello 는 거절해야 한다"
    );
    assert_eq!(
        new_server().provide(Level::Initial, &hello(&share, Some(&[7; 32]), "localhost")),
        Err(TlsError::IllegalParameter),
        "HelloRetryRequest 전에 쿠키를 보낸 ClientHello 는 거절해야 한다"
    );
}
