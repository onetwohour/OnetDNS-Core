use super::*;
use std::sync::Arc;

use crate::config::{ClientCert, ServerConfig};
use crate::engine::testing::{
    client_config, is_retry, quic_client, quic_server, remove_extension, resumable_pair, resuming,
    run_handshake, server_config,
};
use crate::engine::Handshake;
use crate::kx::SEED_LEN;
use crate::testing::{
    handshake_messages, insecure_test_client, issued_certificate, replace_extension,
    rsa_certificate, rsa_signer,
};
use crate::trust::TrustStore;
use crate::wire::Writer;

/// The flight of `server` behind its ServerHello, which `client` has taken.
fn server_flight(client: &mut Handshake, server: &mut Handshake) -> Vec<HandshakeMsg> {
    client.send_to(server).unwrap();
    let flight = server.take_crypto();
    client.provide(flight[0].0, &flight[0].1).unwrap();
    assert_eq!(flight[1].0, Level::Handshake);
    handshake_messages(&flight[1].1)
}

/// What `client` makes of the EncryptedExtensions of `server` with `edit` applied.
fn takes_extensions(
    mut client: Handshake,
    mut server: Handshake,
    edit: impl Fn(&mut Vec<Extension>),
) -> Result<(), TlsError> {
    let mut message = server_flight(&mut client, &mut server).remove(0);
    assert_eq!(message.msg_type, HandshakeType::EncryptedExtensions);
    let mut extensions = Extension::parse_vector(&message.body).unwrap();
    edit(&mut extensions);
    let mut body = Writer::new();
    body.vec16(|w| {
        for extension in &extensions {
            extension.encode_into(w);
        }
    });
    message.body = body.buf;
    client.provide(Level::Handshake, &message.encode())
}

fn retry_request(extension: Extension) -> ServerHello {
    ServerHello {
        legacy_version: TLS12,
        random: HRR_RANDOM,
        session_id_echo: Vec::new(),
        cipher_suite: TLS_AES_128_GCM_SHA256,
        extensions: vec![Extension::supported_versions_server(TLS13), extension],
    }
}

#[test]
/// Servers that enforce RFC 6066 strictly drop the handshake on an address in SNI.
fn client_hello_names_only_host_names() {
    let sni = |server_name: &str| {
        first_hello(&insecure_test_client(server_name), None, &[], None)
            .ext(EXT_SERVER_NAME)
            .and_then(Extension::as_server_name)
    };
    assert_eq!(sni("192.0.2.1"), None);
    assert_eq!(sni("2001:db8::1"), None);
    assert_eq!(sni("[2001:db8::1]"), None);
    assert_eq!(sni("dns.example"), Some("dns.example".to_string()));
    assert_eq!(sni("dns.example."), Some("dns.example".to_string()));
}

#[test]
fn tls12_suites_are_offered_only_where_tls12_is() {
    for (transport_params, offered) in [(None, true), (Some(Vec::new()), false)] {
        let config = insecure_test_client("dns.example");
        let hello = first_hello(&config, transport_params, &[], None);
        for suite in tls12::SUITES {
            assert_eq!(
                hello.cipher_suites.contains(&suite),
                offered,
                "{suite:#06x}"
            );
        }
    }
}

#[test]
fn client_takes_the_server_flight_in_order() {
    for missing in [
        HandshakeType::EncryptedExtensions,
        HandshakeType::Certificate,
        HandshakeType::CertificateVerify,
    ] {
        let mut client = quic_client(client_config());
        let flight = server_flight(&mut client, &mut quic_server(server_config()));
        let mut rest = flight.iter().filter(|message| message.msg_type != missing);
        assert_eq!(
            rest.try_for_each(|message| client.provide(Level::Handshake, &message.encode())),
            Err(TlsError::UnexpectedMessage),
            "{missing:?} 없음"
        );
    }
}

#[test]
/// illegal_parameter when an offered extension appears where it cannot, unsupported_extension
/// when it was not offered, missing_extension when transport parameters are absent.
fn encrypted_extensions_rejections_name_the_matching_alert() {
    let server_cfg = Arc::new(server_config());
    let reply = |edit: &dyn Fn(&mut Vec<Extension>)| {
        let server = quic_server(Arc::clone(&server_cfg));
        takes_extensions(quic_client(client_config()), server, edit)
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
        reply(&|extensions| replace_extension(extensions, Extension::alpn(&[b"h3"]))),
        Err(TlsError::IllegalParameter),
        "제안하지 않은 프로토콜을 고르면 illegal_parameter 다"
    );
}

#[test]
/// No SNI is sent when connecting by address, and RFC 8446 requires aborting on a reply to an
/// extension that was not sent.
fn server_name_reply_requires_an_offered_name() {
    let server_cfg = Arc::new(server_config());
    for (server_name, expected) in [
        ("localhost", Ok(())),
        ("127.0.0.1", Err(TlsError::UnsupportedExtension)),
    ] {
        let client = quic_client(ClientConfig {
            server_name: server_name.to_string(),
            ..client_config()
        });
        let server = quic_server(Arc::clone(&server_cfg));
        let result = takes_extensions(client, server, |extensions| {
            extensions.push(Extension::new(EXT_SERVER_NAME, Vec::new()));
        });
        assert_eq!(result, expected, "{server_name}");
    }
}

#[test]
/// Either one makes the client close with illegal_parameter.
fn quic_engine_client_checks_resumed_alpn_and_early_data_suite() {
    let reply = |suite, known: bool, edit: &dyn Fn(&mut Vec<Extension>)| {
        let (mut server_cfg, session) = resumable_pair(|state| state.suite = suite);
        if !known {
            server_cfg.resumption = None;
        }
        takes_extensions(
            quic_client(resuming(session)),
            quic_server(server_cfg),
            edit,
        )
    };
    let other_protocol =
        |extensions: &mut Vec<Extension>| replace_extension(extensions, Extension::alpn(&[b"h3"]));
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
fn a_client_answers_retries_for_another_group_or_a_cookie() {
    let retried = |extension: Extension| {
        let mut client = quic_client(client_config());
        let first = client.take_hello();
        let request = retry_request(extension).to_handshake();
        client.provide(Level::Initial, &request.encode()).unwrap();
        assert_eq!(client.receive_level(), Level::Initial);
        let second = client.take_hello();
        let kept = |hello: &ClientHello| {
            let mut hello = hello.clone();
            remove_extension(&mut hello, EXT_KEY_SHARE);
            remove_extension(&mut hello, EXT_COOKIE);
            hello
        };
        assert_eq!(kept(&second), kept(&first));
        (first, second)
    };
    let cookie = |hello: &ClientHello| hello.ext(EXT_COOKIE).and_then(Extension::as_cookie);

    let (_, second) = retried(Extension::key_share_hrr(SECP256R1));
    let shares = second.ext(EXT_KEY_SHARE);
    let shares = shares.and_then(Extension::as_key_share_client).unwrap();
    let shares: Vec<_> = shares
        .iter()
        .map(|(group, public)| (*group, public.len(), public[0]))
        .collect();
    assert_eq!(
        shares,
        [(SECP256R1, 65, 4)],
        "압축하지 않은 P-256 점 하나를 보내야 한다"
    );
    assert_eq!(cookie(&second), None);

    let (first, second) = retried(Extension::cookie(b"retry-cookie"));
    assert_eq!(
        second.ext(EXT_KEY_SHARE),
        first.ext(EXT_KEY_SHARE),
        "쿠키만 담은 요청에는 첫 키 공유를 그대로 보낸다"
    );
    assert_eq!(cookie(&second), Some(b"retry-cookie".to_vec()));
}

#[test]
/// Each with the alert RFC 8446 sets.
fn a_client_refuses_retries_that_change_nothing_or_too_much() {
    let answer = |client: &mut Handshake, hello: ServerHello| {
        client.provide(Level::Initial, &hello.to_handshake().encode())
    };
    for (case, group) in [
        ("이미 키 공유를 보낸 그룹", X25519),
        ("지원하지 않는 그룹", SECP384R1),
    ] {
        assert_eq!(
            answer(
                &mut quic_client(client_config()),
                retry_request(Extension::key_share_hrr(group))
            ),
            Err(TlsError::IllegalParameter),
            "{case}"
        );
    }

    let share = KeyExchange::from_seed(SECP256R1, &[0x32; SEED_LEN]).unwrap();
    let another_suite = ServerHello {
        random: [9; 32],
        cipher_suite: TLS_AES_256_GCM_SHA384,
        ..retry_request(Extension::key_share_server(
            SECP256R1,
            &share.public_bytes(),
        ))
    };
    for (case, hello, expected) in [
        (
            "두 번째 HelloRetryRequest",
            retry_request(Extension::cookie(b"again")),
            TlsError::UnexpectedMessage,
        ),
        (
            "HelloRetryRequest 와 다른 스위트",
            another_suite,
            TlsError::IllegalParameter,
        ),
    ] {
        let mut client = quic_client(client_config());
        let request = retry_request(Extension::key_share_hrr(SECP256R1));
        answer(&mut client, request).unwrap();
        assert_eq!(answer(&mut client, hello), Err(expected), "{case}");
    }
}

#[test]
fn a_client_offers_a_session_until_it_expires() {
    for (age_secs, offered) in [(60, true), (120, false)] {
        let (_, mut session) = resumable_pair(|_| {});
        session.obtained_at_ms -= age_secs * 1000;
        let hello = quic_client(resuming(session)).take_hello();
        let offer = hello.ext(EXT_PRE_SHARED_KEY);
        assert_eq!(offer.is_some(), offered, "{age_secs}초 전에 받은 티켓");
    }
}

#[test]
/// RFC 8446 has the second hello leave out early data and a PSK the suite chosen cannot use.
fn a_retried_hello_offers_a_session_of_the_same_hash() {
    for (suite, offered) in [
        (TLS_AES_128_GCM_SHA256, true),
        (TLS_CHACHA20_POLY1305_SHA256, true),
        (TLS_AES_256_GCM_SHA384, false),
    ] {
        let (_, session) = resumable_pair(|state| state.suite = suite);
        let mut client = quic_client(resuming(session));
        client.take_hello();
        let request = retry_request(Extension::key_share_hrr(SECP256R1)).to_handshake();
        client.provide(Level::Initial, &request.encode()).unwrap();
        let hello = client.take_hello();
        let offer = hello.ext(EXT_PRE_SHARED_KEY);
        assert_eq!(offer.is_some(), offered, "티켓의 스위트 {suite:#06x}");
        assert_eq!(hello.ext(EXT_EARLY_DATA), None);
        assert_eq!(client.take_early_secret(), None);
    }
}

#[test]
/// Even when the peer appends a fake root with the same name after a leaf the root issued
/// directly.
fn quic_engine_verified_chain_ends_at_the_stored_root() {
    let (ca, leaf, key) = issued_certificate("dns.example");
    let (impostor, _, _) = issued_certificate("dns.example");
    let server_cfg = ServerConfig::from_chain_pkcs8(vec![leaf.clone(), impostor], &key).unwrap();
    let mut client = quic_client(ClientConfig {
        server_name: "dns.example".to_string(),
        roots: Some(Arc::new(TrustStore::from_ders([ca.as_slice()]))),
        ..Default::default()
    });
    run_handshake(&mut client, &mut quic_server(server_cfg));

    let path: Vec<[u8; 32]> = client
        .verified_chain()
        .iter()
        .map(|certificate| certificate.cert_sha256)
        .collect();
    let expected = [&leaf, &ca].map(|der| X509::parse(der).unwrap().cert_sha256);
    assert_eq!(
        path, expected,
        "발급자 자리에는 이쪽 저장소의 루트가 와야 한다"
    );
}

#[test]
/// The signatures are all valid and the key types fit, so only the scheme check rejects them.
fn quic_engine_client_accepts_only_certificate_verify_schemes_rfc_8446_allows() {
    let (certificate, key) = rsa_certificate("localhost");
    for (scheme, expected) in [
        (RSA_PSS_RSAE_SHA256, Ok(())),
        (RSA_PSS_RSAE_SHA384, Ok(())),
        (RSA_PSS_RSAE_SHA512, Err(TlsError::IllegalParameter)),
        (RSA_PKCS1_SHA256, Err(TlsError::IllegalParameter)),
    ] {
        let mut server = quic_server(ServerConfig {
            cert_chain: vec![certificate.clone()],
            sign_scheme: scheme,
            sign: rsa_signer(key.clone(), scheme),
            ..server_config()
        });
        let mut client = quic_client(client_config());
        client.send_to(&mut server).unwrap();
        let result = server.send_to(&mut client);
        assert_eq!(client.is_complete(), result.is_ok());
        assert_eq!(result, expected, "서명 방식 {scheme:#06x}");
    }
}

#[test]
/// RFC 8446 has a client without a fitting certificate say so, and the server decide.
fn a_client_signs_only_with_a_scheme_the_server_asked_for() {
    let (ca, leaf, _) = issued_certificate("client.example");
    let store = TrustStore::from_ders([ca.as_slice()]);
    let mut server = quic_server(server_config().with_client_ca(store));
    let mut client = quic_client(ClientConfig {
        client_cert: Some(ClientCert {
            chain: vec![leaf],
            sign_scheme: RSA_PKCS1_SHA256,
            sign: Arc::new(|_: &[u8]| unreachable!("TLS 1.3 에서 쓸 수 없는 방식으로 서명했다")),
        }),
        ..client_config()
    });
    client.send_to(&mut server).unwrap();
    server.send_to(&mut client).unwrap();
    let flight = client.take_crypto().remove(0).1;
    let [certificate, finished] = &handshake_messages(&flight)[..] else {
        panic!("Certificate 와 Finished 만 보내야 한다");
    };
    assert_eq!(certificate.msg_type, HandshakeType::Certificate);
    let certificates = CertificateList::tls13(&certificate.body).unwrap();
    assert!(certificates.is_empty());
    assert_eq!(finished.msg_type, HandshakeType::Finished);
    assert_eq!(
        server.provide(Level::Handshake, &flight),
        Err(TlsError::CertificateRequired)
    );
}

#[test]
fn a_certificate_request_in_the_handshake_has_no_context() {
    let (ca, _, _) = issued_certificate("client.example");
    let store = TrustStore::from_ders([ca.as_slice()]);
    let mut server = quic_server(server_config().with_client_ca(store));
    let mut client = quic_client(client_config());
    let mut flight = server_flight(&mut client, &mut server);
    assert_eq!(flight[1].msg_type, HandshakeType::CertificateRequest);
    let mut request = CertificateRequestMsg::parse(&flight[1].body).unwrap();
    request.context = vec![1];
    flight[1].body = request.encode();
    client
        .provide(Level::Handshake, &flight[0].encode())
        .unwrap();
    assert_eq!(
        client.provide(Level::Handshake, &flight[1].encode()),
        Err(TlsError::IllegalParameter)
    );
}

#[test]
/// A resumption does not sign with the certificate, so RFC 8446 lets the hello leave out the
/// schemes. An empty key share can still finish as a resumption, so a retry must be requested.
fn resumption_does_not_need_the_certificate_signature_scheme() {
    let (server_cfg, session) = resumable_pair(|_| {});
    let forgetful = ServerConfig {
        resumption: None,
        ..server_cfg.clone()
    };
    let offered = OfferedSession::new(session).unwrap();
    let shares = [KeyExchange::from_seed(X25519, &[0x32; SEED_LEN]).unwrap()];
    for (case, server_cfg, shares, expected) in [
        ("아는 티켓", server_cfg.clone(), &shares[..], Ok(false)),
        ("아는 티켓, 키 공유 없음", server_cfg, &[], Ok(true)),
        (
            "모르는 티켓",
            forgetful,
            &shares,
            Err(TlsError::MissingExtension),
        ),
    ] {
        let params = Some(b"ctp".to_vec());
        let mut hello = first_hello(&client_config(), params, shares, Some(&offered.session));
        remove_extension(&mut hello, EXT_SIGNATURE_ALGORITHMS);
        let message = hello_message(&mut hello, Some(&offered), None).unwrap();
        let hello = ClientHello::from_handshake(&message).unwrap();
        let reply = quic_server(server_cfg).answer(&hello);
        assert_eq!(reply.map(is_retry), expected, "{case}");
    }
}
