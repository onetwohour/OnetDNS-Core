use super::*;
use std::io::Read;
use std::net::TcpListener;
use std::thread;

use onetdns_core::test_sockets::{deadline_accept, deadline_connect};

use crate::config::{ClientCert, ClientConfig};
use crate::conn::client::{build_client_hello, client_handshake, validate_tls12_server_hello};
use crate::conn::testing::{
    first_server_hello, valid_tls12_hellos, withdraw_signature_scheme, Scripted,
};
use crate::kx::KeyExchange;
use crate::record::{ContentType, TlsRecord, MAX_FRAGMENT};
use crate::testing::insecure_test_client;
use crate::tls12;

#[test]
fn tls12_hello_validation_rejects_downgrade_and_unsolicited_values() {
    let (cfg, mut ch, mut sh) = valid_tls12_hellos();
    assert!(validate_tls12_client_hello(&ch, ECDSA_SECP256R1_SHA256).is_ok());
    assert_eq!(
        validate_tls12_server_hello(&cfg, &ch, &sh).unwrap(),
        Some(b"dot".to_vec())
    );

    sh.extensions
        .retain(|extension| extension.ext_type != tls12::EXT_EXTENDED_MASTER_SECRET);
    assert_eq!(
        validate_tls12_server_hello(&cfg, &ch, &sh),
        Err(TlsError::HandshakeFailure)
    );
    sh.extensions.push(tls12::ext_extended_master_secret());
    sh.extensions.push(Extension::new(0x1234, Vec::new()));
    assert_eq!(
        validate_tls12_server_hello(&cfg, &ch, &sh),
        Err(TlsError::UnsupportedExtension)
    );
    sh.extensions.pop();
    ch.extensions.push(Extension::server_name("dns.example"));
    sh.extensions
        .push(Extension::new(EXT_SERVER_NAME, Vec::new()));
    assert!(
        validate_tls12_server_hello(&cfg, &ch, &sh).is_ok(),
        "보낸 서버 이름을 썼다는 빈 응답은 받아들인다"
    );
    ch.extensions
        .retain(|extension| extension.ext_type != EXT_SERVER_NAME);
    assert_eq!(
        validate_tls12_server_hello(&cfg, &ch, &sh),
        Err(TlsError::UnsupportedExtension),
        "보내지 않은 서버 이름에 대한 응답은 거부한다"
    );
    sh.extensions.pop();
    *sh.extensions
        .iter_mut()
        .find(|extension| extension.ext_type == EXT_ALPN)
        .unwrap() = Extension::alpn(&[b"h2"]);
    assert_eq!(
        validate_tls12_server_hello(&cfg, &ch, &sh),
        Err(TlsError::IllegalParameter)
    );

    ch.compression_methods = vec![1];
    assert_eq!(
        validate_tls12_client_hello(&ch, ECDSA_SECP256R1_SHA256),
        Err(TlsError::IllegalParameter)
    );
}

#[test]
fn tls12_server_answers_point_formats_only_when_offered() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap();
    let (_, mut hello, _) = valid_tls12_hellos();
    hello
        .extensions
        .push(Extension::supported_groups(&[X25519]));
    let answer = |hello: &ClientHello| first_server_hello(&cfg, hello.to_handshake().encode());

    let reply = answer(&hello).expect("정상 1.2 ClientHello 에는 답해야 한다");
    assert_eq!(
        reply.ext(tls12::EXT_EC_POINT_FORMATS),
        Some(&tls12::ext_ec_point_formats()),
        "보낸 점 형식 확장에는 압축하지 않은 형식으로 답해야 한다"
    );

    let mut omitted = hello.clone();
    omitted
        .extensions
        .retain(|extension| extension.ext_type != tls12::EXT_EC_POINT_FORMATS);
    let reply = answer(&omitted).expect("점 형식 확장이 없어도 답해야 한다");
    assert_eq!(
        reply.ext(tls12::EXT_EC_POINT_FORMATS),
        None,
        "보내지 않은 확장으로 답하면 안 된다"
    );

    let mut compressed_only = hello;
    *compressed_only
        .extensions
        .iter_mut()
        .find(|extension| extension.ext_type == tls12::EXT_EC_POINT_FORMATS)
        .unwrap() = Extension::new(tls12::EXT_EC_POINT_FORMATS, vec![1, 1]);
    assert!(
        answer(&compressed_only).is_none(),
        "압축하지 않은 형식이 빠진 목록에는 답하지 않아야 한다"
    );
}

#[test]
/// supported_versions absent with legacy_version above 1.2 negotiates 1.2. legacy_version of
/// SSL 3.0 or lower is refused with protocol_version whatever else is offered.
fn tls12_server_marks_downgrade_and_accepts_rfc_variants() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap();
    let (_, mut hello, _) = valid_tls12_hellos();
    hello
        .extensions
        .push(Extension::supported_groups(&[X25519]));
    let answer = |hello: &ClientHello| first_server_hello(&cfg, hello.to_handshake().encode());
    let failure = |hello: &ClientHello| {
        let mut stream = Scripted {
            input: std::io::Cursor::new(
                TlsRecord::new(ContentType::Handshake, hello.to_handshake().encode()).encode(),
            ),
            output: Vec::new(),
        };
        server_handshake(&mut stream, &cfg).err()
    };

    let reply = answer(&hello).expect("정상 1.2 ClientHello 에는 답해야 한다");
    assert_eq!(
        reply.random[24..],
        DOWNGRADE_TLS12,
        "1.2 로 답하면 다운그레이드 표식을 넣어야 한다"
    );

    let mut newer_legacy = hello.clone();
    newer_legacy.legacy_version = TLS13;
    assert!(
        answer(&newer_legacy).is_some(),
        "supported_versions 가 없으면 legacy_version 이 높아도 1.2 로 답해야 한다"
    );
    let mut compression = hello.clone();
    compression.compression_methods = vec![1, 0];
    assert!(
        answer(&compression).is_some(),
        "무압축이 들어 있는 압축 방식 목록은 받아들여야 한다"
    );
    let mut scsv = hello.clone();
    scsv.extensions
        .retain(|extension| extension.ext_type != tls12::EXT_RENEGOTIATION_INFO);
    scsv.cipher_suites
        .push(tls12::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
    assert!(
        answer(&scsv).is_some(),
        "SCSV 도 첫 연결의 재협상 정보로 받아들여야 한다"
    );

    let mut no_renegotiation_info = scsv;
    no_renegotiation_info
        .cipher_suites
        .retain(|suite| *suite != tls12::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
    let mut renegotiating = hello.clone();
    *renegotiating
        .extensions
        .iter_mut()
        .find(|extension| extension.ext_type == tls12::EXT_RENEGOTIATION_INFO)
        .unwrap() = Extension::new(tls12::EXT_RENEGOTIATION_INFO, vec![1, 7]);
    let mut ssl3 = hello.clone();
    ssl3.legacy_version = 0x0300;
    ssl3.extensions
        .push(Extension::supported_versions_client(&[TLS12]));
    let mut tls11_only = hello;
    tls11_only
        .extensions
        .push(Extension::supported_versions_client(&[0x0302]));
    for (case, rejected, expected) in [
        (
            "재협상 정보 없음",
            no_renegotiation_info,
            TlsError::HandshakeFailure,
        ),
        ("재협상 요청", renegotiating, TlsError::HandshakeFailure),
        (
            "1.2 를 제안해도 legacy_version 이 SSL 3.0",
            ssl3,
            TlsError::ProtocolVersion,
        ),
        ("1.1 만 제안", tls11_only, TlsError::ProtocolVersion),
    ] {
        assert_eq!(failure(&rejected), Some(expected), "{case}");
    }
}

fn mtls_ca_and_leaf(cn: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, format!("{cn} CA"));
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec![cn.to_string()]).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    (
        ca_cert.der().to_vec(),
        leaf_cert.der().to_vec(),
        leaf_key.serialize_der(),
    )
}

fn mtls_server_cfg(client_ca: Option<crate::trust::TrustStore>) -> ServerConfig {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = ck.cert.der().as_ref().to_vec();
    let key_der = ck.key_pair.serialize_der();
    let mut cfg = ServerConfig::from_pkcs8(cert_der, &key_der).unwrap();
    cfg.client_ca = client_ca;
    cfg
}

#[test]
fn mtls_handshake_with_client_cert() {
    use crate::trust::TrustStore;
    let (ca_der, leaf_der, leaf_key) = mtls_ca_and_leaf("client.example");
    let server_cfg = mtls_server_cfg(Some(TrustStore::from_ders([ca_der.as_slice()])));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        let mut conn = server_handshake(&mut s, &server_cfg).expect("mTLS 서버 핸드셰이크");
        let req = conn.read_app(&mut s).expect("요청");
        assert_eq!(req, b"auth-ping");
        conn.write_app(&mut s, b"auth-pong").unwrap();
    });

    let mut c = deadline_connect(addr);
    let mut client_cfg = insecure_test_client("localhost");
    client_cfg.client_cert = Some(ClientCert::from_pkcs8(vec![leaf_der], &leaf_key).unwrap());
    let mut conn = client_handshake(&mut c, &client_cfg).expect("mTLS 클라 핸드셰이크");
    conn.write_app(&mut c, b"auth-ping").unwrap();
    assert_eq!(conn.read_app(&mut c).unwrap(), b"auth-pong");
    server.join().unwrap();
}

#[test]
fn mtls_rejects_client_without_cert() {
    use crate::trust::TrustStore;
    let (ca_der, _, _) = mtls_ca_and_leaf("client.example");
    let server_cfg = mtls_server_cfg(Some(TrustStore::from_ders([ca_der.as_slice()])));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);

        assert!(matches!(
            server_handshake(&mut s, &server_cfg),
            Err(TlsError::CertificateRequired)
        ));
        let _ = s.read_to_end(&mut Vec::new());
    });

    let mut c = deadline_connect(addr);
    // Without an alert the client waits for a reply and the server for the close; the timeout
    // makes the test fail instead of hanging.
    let client_cfg = insecure_test_client("localhost");

    let mut conn = client_handshake(&mut c, &client_cfg)
        .expect("클라이언트는 서버 Finished 까지 확인하고 핸드셰이크를 마친다");
    assert_eq!(
        conn.read_app(&mut c),
        Err(TlsError::PeerAlert {
            level: 2,
            description: 116,
        }),
        "서버가 응용 키로 보낸 certificate_required 를 읽어야 한다"
    );
    drop(c);
    server.join().unwrap();
}

#[test]
fn mtls_rejects_untrusted_client_cert() {
    use crate::trust::TrustStore;
    let (trusted_ca, _, _) = mtls_ca_and_leaf("good.example");

    let (_other_ca, evil_leaf, evil_key) = mtls_ca_and_leaf("evil.example");
    let server_cfg = mtls_server_cfg(Some(TrustStore::from_ders([trusted_ca.as_slice()])));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        assert_eq!(
            server_handshake(&mut s, &server_cfg).err(),
            Some(TlsError::UnknownCa)
        );
    });

    let mut c = deadline_connect(addr);
    let mut client_cfg = insecure_test_client("localhost");
    client_cfg.client_cert = Some(ClientCert::from_pkcs8(vec![evil_leaf], &evil_key).unwrap());
    let _ = client_handshake(&mut c, &client_cfg);
    server.join().unwrap();
}

#[test]
fn hrr_round_trip_when_client_omits_key_share() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = ck.cert.der().as_ref().to_vec();
    let key_der = ck.key_pair.serialize_der();
    let server_cfg = ServerConfig::from_pkcs8(cert_der, &key_der).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        let mut conn = server_handshake(&mut s, &server_cfg).expect("HRR 서버 핸드셰이크");
        let req = conn.read_app(&mut s).expect("요청");
        assert_eq!(req, b"hrr-ping");
        conn.write_app(&mut s, b"hrr-pong").unwrap();
    });

    let mut c = deadline_connect(addr);
    let mut client_cfg = insecure_test_client("localhost");
    client_cfg.send_key_share = false;
    let mut conn = client_handshake(&mut c, &client_cfg).expect("HRR 클라 핸드셰이크");
    conn.write_app(&mut c, b"hrr-ping").unwrap();
    assert_eq!(conn.read_app(&mut c).unwrap(), b"hrr-pong");
    server.join().unwrap();
}

#[test]
fn normal_handshake_no_hrr_when_key_share_present() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = ck.cert.der().as_ref().to_vec();
    let key_der = ck.key_pair.serialize_der();
    let server_cfg = ServerConfig::from_pkcs8(cert_der, &key_der).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        let mut conn = server_handshake(&mut s, &server_cfg).unwrap();
        let req = conn.read_app(&mut s).unwrap();
        conn.write_app(&mut s, &req).unwrap();
    });
    let mut c = deadline_connect(addr);
    let cfg = insecure_test_client("localhost");
    let mut conn = client_handshake(&mut c, &cfg).unwrap();
    conn.write_app(&mut c, b"hello").unwrap();
    assert_eq!(conn.read_app(&mut c).unwrap(), b"hello");
    server.join().unwrap();
}

#[test]
/// Extensions this side does not parse are answered whatever they contain.
fn server_answers_only_acceptable_client_hellos() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap();
    let kx = KeyExchange::from_seed(X25519, &[0x31; 32]).unwrap();
    let client_cfg = ClientConfig {
        alpn: vec![b"dot".to_vec()],
        ..insecure_test_client("localhost")
    };
    let hello = build_client_hello(&client_cfg, std::slice::from_ref(&kx), None, None);
    let answer = |hello: &ClientHello| first_server_hello(&cfg, hello.to_handshake().encode());
    let reply = answer(&hello).expect("정상 ClientHello 에는 답해야 한다");
    assert_ne!(
        reply.random,
        crate::msg::HRR_RANDOM,
        "키 공유가 맞으므로 HelloRetryRequest 가 아니어야 한다"
    );

    let mut unknown = hello.clone();
    unknown
        .extensions
        .push(Extension::new(0xfe0d, vec![0xff; 5]));
    assert!(
        answer(&unknown).is_some(),
        "해석하지 않는 확장은 내용을 보지 않아야 한다"
    );

    for extension in &hello.extensions {
        if extension.client_hello_syntax_ok().is_none() {
            continue;
        }
        let mut broken = hello.clone();
        broken
            .extensions
            .iter_mut()
            .find(|candidate| candidate.ext_type == extension.ext_type)
            .unwrap()
            .data
            .push(0);
        assert!(
            answer(&broken).is_none(),
            "확장 {}: 형식이 깨진 ClientHello 에는 답하지 않아야 한다",
            extension.ext_type
        );
    }

    let without = |ext_type: u16| {
        let mut changed = hello.clone();
        changed
            .extensions
            .retain(|extension| extension.ext_type != ext_type);
        changed
    };
    assert!(
        answer(&without(EXT_SIGNATURE_ALGORITHMS)).is_none(),
        "재개 제안 없이 서명 방식이 빠지면 답하지 않아야 한다"
    );
    assert!(
        answer(&without(EXT_KEY_SHARE)).is_none(),
        "지원 곡선만 있고 키 공유가 빠지면 HelloRetryRequest 도 보내지 않아야 한다"
    );
    let mut psk_without_modes = without(EXT_PSK_KEY_EXCHANGE_MODES);
    psk_without_modes
        .extensions
        .push(Extension::pre_shared_key_client(b"ticket", 0, 32));
    assert!(
        answer(&psk_without_modes).is_none(),
        "재개 방식 없이 재개를 제안하면 답하지 않아야 한다"
    );

    let mut other_schemes = hello.clone();
    withdraw_signature_scheme(&mut other_schemes, cfg.sign_scheme);
    assert!(
        answer(&other_schemes).is_some_and(|reply| reply.random != crate::msg::HRR_RANDOM),
        "이쪽 서명 방식이 목록에 없어도 RFC 8446 대로 가진 인증서로 답해야 한다"
    );

    let mut empty_shares = hello;
    empty_shares
        .extensions
        .iter_mut()
        .find(|extension| extension.ext_type == EXT_KEY_SHARE)
        .unwrap()
        .data = vec![0, 0];
    let retry = answer(&empty_shares).expect("키 공유가 비었으면 다시 시도를 요청해야 한다");
    assert_eq!(retry.random, crate::msg::HRR_RANDOM);
    withdraw_signature_scheme(&mut empty_shares, cfg.sign_scheme);
    assert_eq!(
        answer(&empty_shares).map(|reply| reply.random),
        Some(crate::msg::HRR_RANDOM),
        "서명 방식 목록과 무관하게 다시 시도를 요청해야 한다"
    );
}

#[test]
/// With shares for both groups X25519 is chosen; the retried hello must carry one share for the
/// requested group.
fn tls13_server_negotiates_p256_key_exchange() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap();
    let x25519 = KeyExchange::from_seed(X25519, &[0x31; 32]).unwrap();
    let p256 = KeyExchange::from_seed(SECP256R1, &[0x32; 32]).unwrap();
    let share = |kx: &KeyExchange| (kx.group(), kx.public_bytes());
    let hello = |shares: Vec<(u16, Vec<u8>)>, groups: &[u16]| {
        let client_cfg = insecure_test_client("localhost");
        let mut hello = build_client_hello(&client_cfg, std::slice::from_ref(&x25519), None, None);
        for extension in &mut hello.extensions {
            match extension.ext_type {
                EXT_KEY_SHARE => *extension = Extension::key_share_client(&shares),
                EXT_SUPPORTED_GROUPS => *extension = Extension::supported_groups(groups),
                _ => {}
            }
        }
        hello
    };
    let answer = |hello: &ClientHello| first_server_hello(&cfg, hello.to_handshake().encode());
    let agreed = |hello: &ClientHello, kx: &KeyExchange| {
        let reply = answer(hello).expect("ServerHello 로 답해야 한다");
        let (group, public) = reply
            .ext(EXT_KEY_SHARE)
            .and_then(Extension::as_key_share_server)
            .expect("ServerHello 에 키 공유가 있어야 한다");
        reply.random != crate::msg::HRR_RANDOM
            && group == kx.group()
            && kx.shared_secret(&public).is_some()
    };
    assert!(
        agreed(&hello(vec![share(&p256)], &[SECP256R1]), &p256),
        "P-256 키 공유만 보낸 ClientHello 에는 P-256 으로 답해야 한다"
    );
    assert!(
        agreed(
            &hello(vec![share(&p256), share(&x25519)], &[SECP256R1, X25519]),
            &x25519
        ),
        "두 곡선의 키 공유가 모두 있으면 X25519 를 골라야 한다"
    );
    let hybrid = KeyExchange::from_seed(X25519MLKEM768, &[0x33; crate::kx::SEED_LEN]).unwrap();
    assert!(
        agreed(
            &hello(
                vec![share(&hybrid), share(&x25519)],
                &[X25519MLKEM768, X25519]
            ),
            &hybrid
        ),
        "하이브리드 키 공유가 있으면 하이브리드를 골라야 한다"
    );
    for group in [SECP256R1MLKEM768, SECP384R1MLKEM1024] {
        let hybrid = KeyExchange::from_seed(group, &[0x34; crate::kx::SEED_LEN]).unwrap();
        assert!(
            agreed(
                &hello(vec![share(&hybrid), share(&x25519)], &[group, X25519]),
                &hybrid
            ),
            "{group:#06x} 키 공유가 있으면 그 하이브리드를 골라야 한다"
        );
    }
    assert!(
        agreed(
            &hello(vec![share(&x25519)], &[X25519MLKEM768, X25519]),
            &x25519
        ),
        "X25519 키 공유만 있으면 HelloRetryRequest 없이 X25519 로 답해야 한다"
    );

    let retry = answer(&hello(Vec::new(), &[SECP256R1])).expect("다시 시도를 요청해야 한다");
    assert_eq!(retry.random, crate::msg::HRR_RANDOM);
    assert_eq!(
        retry
            .ext(EXT_KEY_SHARE)
            .and_then(Extension::as_key_share_hrr),
        Some(SECP256R1)
    );
    assert!(
        answer(&hello(Vec::new(), &[SECP384R1])).is_none(),
        "공통 곡선이 없으면 답하지 않아야 한다"
    );

    let retried = |shares| hello(shares, &[SECP256R1]);
    assert_eq!(
        retry_key_share(&retried(vec![share(&p256)]), SECP256R1),
        Ok(p256.public_bytes())
    );
    for (case, shares) in [
        ("다른 곡선", vec![share(&x25519)]),
        ("키 공유 둘", vec![share(&p256), share(&x25519)]),
        ("키 공유 없음", Vec::new()),
    ] {
        assert_eq!(
            retry_key_share(&retried(shares), SECP256R1),
            Err(TlsError::IllegalParameter),
            "다시 보낸 ClientHello 의 {case}"
        );
    }
}

#[test]
fn a_server_requiring_a_hybrid_takes_no_classical_key_exchange_or_tls12() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let prefer = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap();
    let require = prefer
        .clone()
        .with_key_exchange(crate::negotiate::KeyExchangePolicy::RequireHybrid);
    let x25519 = KeyExchange::from_seed(X25519, &[0x31; 32]).unwrap();
    let hybrid = KeyExchange::from_seed(X25519MLKEM768, &[0x33; crate::kx::SEED_LEN]).unwrap();
    let hello = |shares: &[&KeyExchange], groups: &[u16]| {
        let shares: Vec<_> = shares
            .iter()
            .map(|kx| (kx.group(), kx.public_bytes()))
            .collect();
        let mut hello = build_client_hello(&insecure_test_client("localhost"), &[], None, None);
        for extension in &mut hello.extensions {
            match extension.ext_type {
                EXT_KEY_SHARE => *extension = Extension::key_share_client(&shares),
                EXT_SUPPORTED_GROUPS => *extension = Extension::supported_groups(groups),
                _ => {}
            }
        }
        hello.to_handshake().encode()
    };
    // Whether the answer asks for a retry, and the group it names.
    let answer = |cfg: &ServerConfig, hello: Vec<u8>| {
        first_server_hello(cfg, hello).map(|reply| {
            let share = reply.ext(EXT_KEY_SHARE);
            if reply.random == crate::msg::HRR_RANDOM {
                (true, share.and_then(Extension::as_key_share_hrr))
            } else {
                (
                    false,
                    share
                        .and_then(Extension::as_key_share_server)
                        .map(|(group, _)| group),
                )
            }
        })
    };

    let classical_share = || hello(&[&x25519], &[X25519MLKEM768, X25519]);
    assert_eq!(
        answer(&prefer, classical_share()),
        Some((false, Some(X25519)))
    );
    assert_eq!(
        answer(&require, classical_share()),
        Some((true, Some(X25519MLKEM768))),
        "하이브리드를 지원하는 클라이언트에는 하이브리드 키 공유를 다시 요청해야 한다"
    );
    assert_eq!(
        answer(&require, hello(&[&x25519], &[SECP384R1MLKEM1024, X25519])),
        Some((true, Some(SECP384R1MLKEM1024))),
        "다른 하이브리드만 지원하는 클라이언트에는 그 하이브리드를 다시 요청해야 한다"
    );
    let classical_only = || hello(&[&x25519], &[X25519, SECP256R1]);
    assert!(answer(&prefer, classical_only()).is_some());
    assert_eq!(
        answer(&require, classical_only()),
        None,
        "고전 그룹만 지원하는 클라이언트에는 답하지 않아야 한다"
    );
    assert_eq!(
        answer(
            &require,
            hello(&[&hybrid, &x25519], &[X25519MLKEM768, X25519])
        ),
        Some((false, Some(X25519MLKEM768)))
    );

    let (_, mut tls12_hello, _) = valid_tls12_hellos();
    tls12_hello
        .extensions
        .push(Extension::supported_groups(&[X25519]));
    let tls12_hello = || tls12_hello.to_handshake().encode();
    assert!(answer(&prefer, tls12_hello()).is_some());
    assert_eq!(
        answer(&require, tls12_hello()),
        None,
        "TLS 1.2 ClientHello 에는 답하지 않아야 한다"
    );
}

#[test]
/// Before the ServerHello neither side has handshake keys.
fn rejected_client_hello_is_answered_with_a_plaintext_alert() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cfg = ServerConfig {
        alpn: vec![b"dot".to_vec()],
        ..ServerConfig::from_pkcs8(
            ck.cert.der().as_ref().to_vec(),
            &ck.key_pair.serialize_der(),
        )
        .unwrap()
    };
    let kx = KeyExchange::from_seed(X25519, &[0x31; 32]).unwrap();
    let hello = build_client_hello(
        &insecure_test_client("localhost"),
        std::slice::from_ref(&kx),
        None,
        None,
    );

    let mut broken = hello.clone();
    broken
        .extensions
        .iter_mut()
        .find(|extension| extension.ext_type == EXT_KEY_SHARE)
        .unwrap()
        .data
        .push(0);
    let other_protocol = build_client_hello(
        &ClientConfig {
            alpn: vec![b"h2".to_vec()],
            ..insecure_test_client("localhost")
        },
        std::slice::from_ref(&kx),
        None,
        None,
    );
    let mut no_common_group = hello;
    for extension in &mut no_common_group.extensions {
        match extension.ext_type {
            EXT_SUPPORTED_GROUPS => *extension = Extension::supported_groups(&[SECP384R1]),
            EXT_KEY_SHARE => *extension = Extension::key_share_client(&[]),
            _ => {}
        }
    }

    for (hello, expected) in [
        (broken, TlsError::Decode),
        (other_protocol, TlsError::NoApplicationProtocol),
        (no_common_group, TlsError::HandshakeFailure),
    ] {
        let mut stream = Scripted {
            input: std::io::Cursor::new(
                TlsRecord::new(ContentType::Handshake, hello.to_handshake().encode()).encode(),
            ),
            output: Vec::new(),
        };
        assert_eq!(
            server_handshake(&mut stream, &cfg).err(),
            Some(expected.clone())
        );
        let description = expected.alert().unwrap();
        assert_eq!(stream.output, [21, 3, 3, 0, 2, 2, description]);
    }
}

#[test]
/// A ChangeCipherSpec before the first ClientHello and an empty handshake record are
/// unexpected_message, plaintext over 2^14 bytes is record_overflow, and leftover bytes after
/// the ClientHello are unexpected_message because keys change there.
fn server_reads_plaintext_handshake_records_within_rfc_8446_limits() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap();
    let kx = KeyExchange::from_seed(X25519, &[0x31; 32]).unwrap();
    let hello = build_client_hello(
        &insecure_test_client("localhost"),
        std::slice::from_ref(&kx),
        None,
        None,
    )
    .to_handshake()
    .encode();
    let handshake = |fragment: Vec<u8>| TlsRecord::new(ContentType::Handshake, fragment).encode();
    for (case, input, expected) in [
        (
            "ClientHello 앞의 ChangeCipherSpec",
            [ccs_record().encode(), handshake(hello.clone())].concat(),
            TlsError::UnexpectedMessage,
        ),
        (
            "빈 핸드셰이크 레코드",
            handshake(Vec::new()),
            TlsError::UnexpectedMessage,
        ),
        (
            "2^14 바이트를 넘는 평문",
            handshake(vec![0; MAX_FRAGMENT + 1]),
            TlsError::RecordOverflow,
        ),
        (
            "ClientHello 뒤에 남은 바이트",
            handshake([hello.clone(), vec![1, 0]].concat()),
            TlsError::UnexpectedMessage,
        ),
    ] {
        let mut stream = Scripted {
            input: std::io::Cursor::new(input),
            output: Vec::new(),
        };
        assert_eq!(
            server_handshake(&mut stream, &cfg).err(),
            Some(expected.clone()),
            "{case}"
        );
        let description = expected.alert().unwrap();
        assert_eq!(stream.output, [21, 3, 3, 0, 2, 2, description], "{case}");
    }
}
