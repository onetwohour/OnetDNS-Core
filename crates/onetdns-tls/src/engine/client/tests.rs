use super::*;
use std::sync::Arc;

use crate::config::ServerConfig;
use crate::engine::server::encrypted_extensions;
use crate::engine::testing::{
    make_server_cfg, resumable_pair, resuming_client, rewrite_messages, run_handshake, test_client,
};
use crate::engine::ServerHandshake;
use crate::testing::insecure_test_client;
use crate::wire::Writer;

#[test]
fn encrypted_extensions_are_canonical_and_first() {
    let valid = encrypted_extensions(Some(b"doq"), b"tp", false);
    assert!(Extension::parse_vector(&valid).is_ok());
    let mut trailing = valid;
    trailing.push(0);
    assert!(Extension::parse_vector(&trailing).is_err());

    let mut server = ServerHandshake::new(
        Arc::new(make_server_cfg(vec![b"doq".to_vec()])),
        b"stp".to_vec(),
    );
    let client_cfg = ClientConfig {
        alpn: vec![b"doq".to_vec()],
        ..insecure_test_client("localhost")
    };
    let mut client = ClientHandshake::new(client_cfg, b"ctp".to_vec()).unwrap();
    for (level, data) in client.take_crypto() {
        server.provide(level, &data).unwrap();
    }
    let flight = server.take_crypto();
    client.provide(flight[0].0, &flight[0].1).unwrap();
    let mut reader = HandshakeReader::new();
    reader.feed(&flight[1].1);
    let mut certificate_message = None;
    while let Some(message) = reader.next_message().unwrap() {
        if message.msg_type == HandshakeType::Certificate {
            certificate_message = Some(message);
            break;
        }
    }
    let certificate_message = certificate_message.unwrap().encode();
    assert_eq!(
        client.provide(Level::Handshake, &certificate_message),
        Err(TlsError::UnexpectedMessage),
        "암호화된 확장보다 먼저 온 인증서는 unexpected_message 다"
    );
}

#[test]
/// No SNI is sent when connecting by address, and RFC 8446 requires aborting on a reply to an
/// extension that was not sent.
fn server_name_reply_requires_an_offered_name() {
    for (server_name, offered) in [("localhost", true), ("127.0.0.1", false)] {
        let mut server = ServerHandshake::new(
            Arc::new(make_server_cfg(vec![b"doq".to_vec()])),
            b"stp".to_vec(),
        );
        let client_cfg = ClientConfig {
            alpn: vec![b"doq".to_vec()],
            ..insecure_test_client(server_name)
        };
        let mut client = ClientHandshake::new(client_cfg, b"ctp".to_vec()).unwrap();
        let initial = client.take_crypto();
        let mut reader = HandshakeReader::new();
        reader.feed(&initial[0].1);
        let hello = ClientHello::parse(&reader.next_message().unwrap().unwrap().body).unwrap();
        assert_eq!(
            hello.ext(EXT_SERVER_NAME).is_some(),
            offered,
            "{server_name}"
        );
        for (level, data) in initial {
            server.provide(level, &data).unwrap();
        }
        let flight = server.take_crypto();
        client.provide(flight[0].0, &flight[0].1).unwrap();

        let mut reader = HandshakeReader::new();
        reader.feed(&flight[1].1);
        let ee = reader.next_message().unwrap().unwrap();
        assert_eq!(ee.msg_type, HandshakeType::EncryptedExtensions);
        let mut extensions = Extension::parse_vector(&ee.body).unwrap();
        extensions.push(Extension::new(EXT_SERVER_NAME, Vec::new()));
        let mut body = Writer::new();
        body.vec16(|w| {
            extensions
                .iter()
                .for_each(|extension| extension.encode_into(w))
        });
        let reply = HandshakeMsg::new(HandshakeType::EncryptedExtensions, body.buf).encode();
        assert_eq!(
            client.provide(Level::Handshake, &reply),
            if offered {
                Ok(())
            } else {
                Err(TlsError::UnsupportedExtension)
            },
            "{server_name}"
        );
    }
}

#[test]
/// illegal_parameter when an offered extension appears where it cannot, unsupported_extension
/// when it was not offered, missing_extension when transport parameters are absent.
fn encrypted_extensions_rejections_name_the_matching_alert() {
    let cfg = Arc::new(make_server_cfg(vec![b"doq".to_vec()]));
    let reply = |edit: &dyn Fn(&mut Vec<Extension>)| {
        let mut server = ServerHandshake::new(Arc::clone(&cfg), b"stp".to_vec());
        let client_cfg = ClientConfig {
            alpn: vec![b"doq".to_vec()],
            ..insecure_test_client("localhost")
        };
        let mut client = ClientHandshake::new(client_cfg, b"ctp".to_vec()).unwrap();
        for (level, data) in client.take_crypto() {
            server.provide(level, &data).unwrap();
        }
        let flight = server.take_crypto();
        client.provide(flight[0].0, &flight[0].1).unwrap();
        let mut reader = HandshakeReader::new();
        reader.feed(&flight[1].1);
        let ee = reader.next_message().unwrap().unwrap();
        let mut extensions = Extension::parse_vector(&ee.body).unwrap();
        edit(&mut extensions);
        let mut body = Writer::new();
        body.vec16(|w| {
            extensions
                .iter()
                .for_each(|extension| extension.encode_into(w))
        });
        let ee = HandshakeMsg::new(HandshakeType::EncryptedExtensions, body.buf);
        client.provide(Level::Handshake, &ee.encode())
    };

    assert_eq!(reply(&|_| {}), Ok(()), "고치지 않은 확장은 받아들여야 한다");
    assert_eq!(
        reply(&|extensions| {
            extensions.retain(|extension| extension.ext_type != EXT_QUIC_TRANSPORT_PARAMETERS)
        }),
        Err(TlsError::MissingExtension),
        "전송 매개변수가 빠지면 missing_extension 이다"
    );
    assert_eq!(
        reply(&|extensions| extensions.push(Extension::early_data())),
        Err(TlsError::UnsupportedExtension),
        "제안하지 않은 조기 데이터 수락은 unsupported_extension 이다"
    );
    assert_eq!(
        reply(&|extensions| extensions.push(Extension::key_share_server(X25519, &[7; 32]))),
        Err(TlsError::IllegalParameter),
        "ClientHello 에 보낸 키 공유가 EncryptedExtensions 에 오면 illegal_parameter 다"
    );
    assert_eq!(
        reply(&|extensions| extensions.push(Extension::new(0x1234, Vec::new()))),
        Err(TlsError::UnsupportedExtension),
        "제안하지 않은 확장은 unsupported_extension 이다"
    );
    assert_eq!(
        reply(&|extensions| extensions.push(Extension::new(EXT_SUPPORTED_GROUPS, vec![0, 1]))),
        Err(TlsError::Decode),
        "형식이 깨진 지원 곡선은 decode_error 다"
    );
    assert_eq!(
        reply(&|extensions| {
            for extension in extensions.iter_mut() {
                if extension.ext_type == EXT_ALPN {
                    *extension = Extension::alpn(&[b"h3".as_slice()]);
                }
            }
        }),
        Err(TlsError::IllegalParameter),
        "제안하지 않은 프로토콜을 고르면 illegal_parameter 다"
    );
}

fn test_hrr(suite: u16) -> HandshakeMsg {
    ServerHello {
        legacy_version: TLS12,
        random: crate::msg::HRR_RANDOM,
        session_id_echo: Vec::new(),
        cipher_suite: suite,
        extensions: vec![
            Extension::supported_versions_server(TLS13),
            Extension::key_share_hrr(X25519),
        ],
    }
    .to_handshake()
}

#[test]
/// Each with the alert RFC 8446 sets.
fn quic_client_rejects_redundant_hrr_and_suite_change() {
    let mut normal =
        ClientHandshake::new(insecure_test_client("localhost"), b"tp".to_vec()).unwrap();
    assert_eq!(
        normal.provide(Level::Initial, &test_hrr(TLS_AES_128_GCM_SHA256).encode()),
        Err(TlsError::IllegalParameter),
        "이미 키 공유를 보낸 곡선을 고른 HelloRetryRequest 는 illegal_parameter 다"
    );

    let retried = || {
        let retry_cfg = ClientConfig {
            send_key_share: false,
            ..insecure_test_client("localhost")
        };
        let mut retry = ClientHandshake::new(retry_cfg, b"tp".to_vec()).unwrap();
        retry
            .provide(Level::Initial, &test_hrr(TLS_AES_128_GCM_SHA256).encode())
            .unwrap();
        let _ = retry.take_crypto();
        retry
    };
    assert_eq!(
        retried().provide(Level::Initial, &test_hrr(TLS_AES_128_GCM_SHA256).encode()),
        Err(TlsError::UnexpectedMessage),
        "두 번째 HelloRetryRequest 는 unexpected_message 다"
    );

    let mut retry = retried();
    let changed = ServerHello {
        legacy_version: TLS12,
        random: [9; 32],
        session_id_echo: Vec::new(),
        cipher_suite: TLS_AES_256_GCM_SHA384,
        extensions: vec![
            Extension::supported_versions_server(TLS13),
            Extension::key_share_server(X25519, &[7; 32]),
        ],
    }
    .to_handshake();
    assert_eq!(
        retry.provide(Level::Initial, &changed.encode()),
        Err(TlsError::IllegalParameter),
        "HelloRetryRequest 와 다른 스위트를 고른 ServerHello 는 illegal_parameter 다"
    );
}

#[test]
fn quic_engine_rejects_wrong_hostname() {
    let mut server = ServerHandshake::new(Arc::new(make_server_cfg(vec![])), b"tp".to_vec());
    let client_cfg = ClientConfig {
        server_name: "evil.example".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(
            crate::config::InsecureVerifier::dangerously_disable_certificate_verification(),
        ),
        alpn: vec![],
        ..Default::default()
    };
    let mut client = ClientHandshake::new(client_cfg, b"tp".to_vec()).unwrap();

    let mut c_out = client.take_crypto();
    for (lvl, d) in c_out.drain(..) {
        server.provide(lvl, &d).unwrap();
    }

    let mut s_out = server.take_crypto();
    let mut err = None;
    for (lvl, d) in s_out.drain(..) {
        if let Err(e) = client.provide(lvl, &d) {
            err = Some(e);
        }
    }
    assert_eq!(err, Some(TlsError::BadCert));
    assert!(!client.is_complete());
}

#[test]
/// Even when the peer appends a fake root with the same name after a leaf the root issued
/// directly.
fn quic_engine_verified_chain_ends_at_the_stored_root() {
    use crate::trust::TrustStore;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let impostor_key = KeyPair::generate().unwrap();
    let mut impostor_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    impostor_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let impostor_der = impostor_params
        .self_signed(&impostor_key)
        .unwrap()
        .der()
        .to_vec();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec!["dns.example".to_string()]).unwrap();
    let leaf_der = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .unwrap()
        .der()
        .to_vec();

    let (sign_scheme, sign) =
        crate::config::signer_from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
    let scfg = ServerConfig {
        cert_chain: vec![leaf_der.clone(), impostor_der],
        sign_scheme,
        sign,
        alpn: vec![b"doq".to_vec()],
        client_ca: None,
        resumption: None,
        key_exchange: Default::default(),
    };
    let mut server = ServerHandshake::new(Arc::new(scfg), b"stp".to_vec());
    let client_cfg = ClientConfig {
        server_name: "dns.example".to_string(),
        verify_name: true,
        roots: Some(TrustStore::from_ders([ca_cert.der().as_ref()])),
        alpn: vec![b"doq".to_vec()],
        ..Default::default()
    };
    let mut client = ClientHandshake::new(client_cfg, b"ctp".to_vec()).unwrap();
    run_handshake(&mut server, &mut client);
    assert!(
        client.is_complete(),
        "리프가 진짜 루트에 바로 닿으므로 완료해야 한다"
    );

    let path: Vec<[u8; 32]> = client
        .verified_chain()
        .iter()
        .map(|cert| cert.cert_sha256)
        .collect();
    let expected = vec![
        X509::parse(&leaf_der).unwrap().cert_sha256,
        X509::parse(ca_cert.der()).unwrap().cert_sha256,
    ];
    assert_eq!(
        path, expected,
        "발급자 자리에는 이쪽 저장소의 루트가 와야 한다"
    );
}

#[test]
fn quic_engine_client_handles_cookie_only_and_unoffered_group_retries() {
    let retry = |extension: Extension| {
        ServerHello {
            legacy_version: TLS12,
            random: crate::msg::HRR_RANDOM,
            session_id_echo: Vec::new(),
            cipher_suite: TLS_AES_128_GCM_SHA256,
            extensions: vec![Extension::supported_versions_server(TLS13), extension],
        }
        .to_handshake()
        .encode()
    };
    let hello_in = |flight: Vec<(Level, Vec<u8>)>| {
        assert_eq!(flight.len(), 1);
        assert_eq!(flight[0].0, Level::Initial);
        let message = HandshakeMsg::parse(&flight[0].1).unwrap().unwrap().0;
        ClientHello::from_handshake(&message).unwrap()
    };

    let mut client = test_client(&[b"doq"]);
    let first = hello_in(client.take_crypto());
    client
        .provide(Level::Initial, &retry(Extension::cookie(b"retry-cookie")))
        .unwrap();
    let second = hello_in(client.take_crypto());
    assert!(second.is_valid_retry_of(&first));
    assert_eq!(
        second.ext(EXT_KEY_SHARE),
        first.ext(EXT_KEY_SHARE),
        "쿠키만 담은 요청에는 첫 키 공유를 그대로 보낸다"
    );
    assert_eq!(
        second.ext(EXT_COOKIE).and_then(Extension::as_cookie),
        Some(b"retry-cookie".to_vec())
    );
    assert_eq!(client.receive_level(), Level::Initial);

    assert_eq!(
        test_client(&[b"doq"]).provide(Level::Initial, &retry(Extension::key_share_hrr(SECP384R1))),
        Err(TlsError::IllegalParameter),
        "제안하지 않은 그룹을 요구하는 재요청은 거부한다"
    );
}

#[test]
/// Either one makes the client close with illegal_parameter.
fn quic_engine_client_checks_resumed_alpn_and_early_data_suite() {
    let reply = |ticket_suite: u16, known: bool, edit: &dyn Fn(&mut Vec<Extension>)| {
        let (server_cfg, session) = resumable_pair(ticket_suite, known);
        let mut server = ServerHandshake::new(Arc::new(server_cfg), b"stp".to_vec());
        let mut client = resuming_client(session, &[b"doq", b"h3"]);
        for (level, data) in client.take_crypto() {
            server.provide(level, &data).unwrap();
        }
        let flight = server.take_crypto();
        client.provide(flight[0].0, &flight[0].1).unwrap();
        let edited = rewrite_messages(&flight[1].1, &|message| {
            if message.msg_type == HandshakeType::EncryptedExtensions {
                let mut extensions = Extension::parse_vector(&message.body).unwrap();
                edit(&mut extensions);
                let mut body = Writer::new();
                body.vec16(|w| {
                    extensions
                        .iter()
                        .for_each(|extension| extension.encode_into(w))
                });
                message.body = body.buf;
            }
        });
        client.provide(Level::Handshake, &edited)
    };
    let other_protocol = |extensions: &mut Vec<Extension>| {
        for extension in extensions.iter_mut() {
            if extension.ext_type == EXT_ALPN {
                *extension = Extension::alpn(&[b"h3".as_slice()]);
            }
        }
    };
    let accept_early_data = |extensions: &mut Vec<Extension>| {
        extensions.push(Extension::early_data());
    };

    assert_eq!(
        reply(TLS_AES_128_GCM_SHA256, true, &|_| {}),
        Ok(()),
        "고치지 않은 응답은 받아들여야 한다"
    );
    assert_eq!(
        reply(TLS_AES_128_GCM_SHA256, true, &other_protocol),
        Err(TlsError::IllegalParameter),
        "재개하면서 티켓과 다른 응용 프로토콜을 골랐다"
    );
    assert_eq!(
        reply(TLS_CHACHA20_POLY1305_SHA256, true, &accept_early_data),
        Err(TlsError::IllegalParameter),
        "티켓과 다른 스위트로 재개하면서 조기 데이터를 받았다고 했다"
    );
    assert_eq!(
        reply(TLS_AES_128_GCM_SHA256, false, &accept_early_data),
        Err(TlsError::IllegalParameter),
        "재개하지 않으면서 조기 데이터를 받았다고 했다"
    );
}

#[test]
/// The signatures are all valid and the key types fit, so only the scheme check rejects them.
/// The engine client offers only SHA-256 among RSA PSS schemes.
fn quic_engine_client_accepts_only_certificate_verify_schemes_rfc_8446_allows() {
    let (certificate, key) = crate::cert::rsa_test_certificate("localhost");
    for (scheme, expected) in [
        (RSA_PSS_RSAE_SHA256, Ok(())),
        (RSA_PKCS1_SHA256, Err(TlsError::IllegalParameter)),
        (RSA_PSS_RSAE_SHA384, Ok(())),
        (RSA_PSS_RSAE_SHA512, Err(TlsError::IllegalParameter)),
    ] {
        let cfg = ServerConfig {
            cert_chain: vec![certificate.clone()],
            sign_scheme: scheme,
            sign: crate::cert::rsa_test_signer(key.clone(), scheme),
            alpn: vec![b"doq".to_vec()],
            client_ca: None,
            resumption: None,
            key_exchange: Default::default(),
        };
        let mut server = ServerHandshake::new(Arc::new(cfg), b"stp".to_vec());
        let mut client = test_client(&[b"doq"]);
        for (level, data) in client.take_crypto() {
            server.provide(level, &data).unwrap();
        }
        let result = server
            .take_crypto()
            .into_iter()
            .try_for_each(|(level, data)| client.provide(level, &data));
        assert_eq!(result, expected, "서명 방식 {scheme:#06x}");
        assert_eq!(
            client.is_complete(),
            expected.is_ok(),
            "서명 방식 {scheme:#06x}"
        );
    }
}
