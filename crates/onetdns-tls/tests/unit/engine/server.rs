use super::*;

use crate::config::{ClientCert, ClientConfig};
use crate::engine::testing::{
    client_config, is_retry, quic_client, quic_server, remove_extension, resumable_pair, resuming,
    run_handshake, server_config,
};
use crate::engine::{Handshake, Side};
use crate::kx::{KeyExchange, SEED_LEN};
use crate::msg::ServerHello;
use crate::negotiate::KeyExchangePolicy::{PreferHybrid, RequireHybrid};
use crate::session::ResumptionState;
use crate::testing::{
    handshake_messages, insecure_test_client, issued_certificate, replace_extension,
    rsa_certificate, rsa_signer, self_signed_server,
};
use crate::trust::TrustStore;

fn key_share(group: u16) -> KeyExchange {
    KeyExchange::from_seed(group, &[0x31; SEED_LEN]).unwrap()
}

fn key_shares(groups: &[u16]) -> Extension {
    let shares: Vec<_> = groups
        .iter()
        .map(|group| (*group, key_share(*group).public_bytes()))
        .collect();
    Extension::key_share_client(&shares)
}

#[test]
/// From kdig over GnuTLS.
fn kdig_gnutls_client_hello_produces_server_hello() {
    let hello = onetdns_core::from_hex("01000152030373c67427c6b2c1c098088176799beb520c0fe6eacadb08e91a61293356a5cdd90000081302130313011304010001210039003c0f1401fe406eefb89ce19ac3f4e60e199bf31a56fed90508ffffffffffffffff0408ffffffffffffffff0b0243e80102538811080000000100000001002d000302010000170000000500050100000000002b0003020304ff01000100001c00024001000b00020100000a000a0008001d001700180019000d00220020040108090804040308070501080a0805050308080601080b08060603020102030033006b0069001d0020715352b8da70c372eaad650b085d39b492052afcc8cd1210fb700d301e73110c0017004104f94eccac641524772d8d098b30afda56d38a6a7d043824537d906b3c5ccdd66895c057ce35c1016cce7f6351714017c375b8a93e0a90f9cb2c9b8eedc53431f0002300000016000000100006000403646f71").unwrap();
    let mut server = quic_server(server_config());
    server.provide(Level::Initial, &hello).unwrap();
    let (level, reply) = &server.take_crypto()[0];
    assert_eq!(*level, Level::Initial);
    let reply = ServerHello::from_handshake(&handshake_messages(reply)[0]);
    assert_eq!(reply.map(is_retry), Ok(false));
}

#[test]
/// The hello is one for records, which carries more extensions than one for QUIC.
fn server_answers_only_acceptable_client_hellos() {
    let cfg = Arc::new(server_config());
    let original = Handshake::client(client_config(), None)
        .unwrap()
        .take_hello();
    let answer = |edit: &dyn Fn(&mut ClientHello)| {
        let mut hello = original.clone();
        edit(&mut hello);
        let mut server = Handshake::server(Arc::clone(&cfg), None).unwrap();
        server.answer(&hello).map(is_retry)
    };
    assert_eq!(answer(&|_| {}), Ok(false));
    assert_eq!(
        quic_server(Arc::clone(&cfg))
            .answer(&original)
            .map(is_retry),
        Err(TlsError::MissingExtension),
        "QUIC 으로 온 ClientHello 에는 전송 매개변수가 있어야 한다"
    );
    let unknown = Extension::new(0xfe0d, vec![0xff; 5]);
    assert_eq!(
        answer(&|hello| hello.extensions.push(unknown.clone())),
        Ok(false),
        "해석하지 않는 확장은 내용을 보지 않아야 한다"
    );
    let other_schemes = Extension::signature_algorithms(&[ED25519]);
    assert_eq!(
        answer(&|hello| replace_extension(&mut hello.extensions, other_schemes.clone())),
        Ok(false),
        "이쪽 서명 방식이 목록에 없어도 RFC 8446 대로 가진 인증서로 답해야 한다"
    );
    assert_eq!(
        answer(&|hello| replace_extension(&mut hello.extensions, key_shares(&[]))),
        Ok(true),
        "키 공유가 비었으면 다시 시도를 요청해야 한다"
    );

    for extension in &original.extensions {
        if extension.client_hello_syntax_ok().is_none() {
            continue;
        }
        let mut broken = extension.clone();
        broken.data.push(0);
        assert_eq!(
            answer(&|hello| replace_extension(&mut hello.extensions, broken.clone())),
            Err(TlsError::Decode),
            "형식이 깨진 확장 {}",
            extension.ext_type
        );
    }
    for ext_type in [
        EXT_SIGNATURE_ALGORITHMS,
        EXT_SUPPORTED_GROUPS,
        EXT_KEY_SHARE,
    ] {
        assert_eq!(
            answer(&|hello| remove_extension(hello, ext_type)),
            Err(TlsError::MissingExtension),
            "빠진 확장 {ext_type}"
        );
    }
    assert_eq!(
        answer(&|hello| {
            remove_extension(hello, EXT_PSK_KEY_EXCHANGE_MODES);
            let offer = Extension::pre_shared_key_client(b"ticket", 0, 32);
            hello.extensions.push(offer);
        }),
        Err(TlsError::MissingExtension),
        "재개 방식 없이 재개를 제안하면 답하지 않아야 한다"
    );
}

#[test]
/// RFC 8446 makes every implementation take secp256r1.
fn server_takes_the_key_share_it_prefers_or_asks_for_one() {
    const TAKES: bool = false;
    const ASKS: bool = true;
    let none = Err(TlsError::HandshakeFailure);
    let cfg = self_signed_server("localhost");
    let original = Handshake::client(insecure_test_client("localhost"), None)
        .unwrap()
        .take_hello();
    for (policy, shared, supported, expected) in [
        (
            PreferHybrid,
            &[SECP256R1][..],
            &[SECP256R1][..],
            Ok((TAKES, SECP256R1)),
        ),
        (
            PreferHybrid,
            &[SECP256R1, X25519],
            &[SECP256R1, X25519],
            Ok((TAKES, X25519)),
        ),
        (
            PreferHybrid,
            &[X25519, X25519MLKEM768],
            &[X25519, X25519MLKEM768],
            Ok((TAKES, X25519MLKEM768)),
        ),
        (
            PreferHybrid,
            &[X25519, SECP256R1MLKEM768],
            &[X25519, SECP256R1MLKEM768],
            Ok((TAKES, SECP256R1MLKEM768)),
        ),
        (
            PreferHybrid,
            &[X25519, SECP384R1MLKEM1024],
            &[X25519, SECP384R1MLKEM1024],
            Ok((TAKES, SECP384R1MLKEM1024)),
        ),
        (
            PreferHybrid,
            &[X25519],
            &[X25519MLKEM768, X25519],
            Ok((TAKES, X25519)),
        ),
        (PreferHybrid, &[], &[SECP256R1], Ok((ASKS, SECP256R1))),
        (PreferHybrid, &[], &[SECP384R1], none.clone()),
        (
            RequireHybrid,
            &[X25519, X25519MLKEM768],
            &[X25519, X25519MLKEM768],
            Ok((TAKES, X25519MLKEM768)),
        ),
        (
            RequireHybrid,
            &[X25519],
            &[X25519, X25519MLKEM768],
            Ok((ASKS, X25519MLKEM768)),
        ),
        (
            RequireHybrid,
            &[X25519],
            &[X25519, SECP384R1MLKEM1024],
            Ok((ASKS, SECP384R1MLKEM1024)),
        ),
        (RequireHybrid, &[X25519], &[X25519, SECP256R1], none),
    ] {
        let mut hello = original.clone();
        replace_extension(&mut hello.extensions, key_shares(shared));
        replace_extension(
            &mut hello.extensions,
            Extension::supported_groups(supported),
        );
        let cfg = Arc::new(cfg.clone().with_key_exchange(policy));
        let reply = Handshake::server(cfg, None).unwrap().answer(&hello);
        let chosen = reply.map(|reply| {
            let share = reply.ext(EXT_KEY_SHARE).unwrap().clone();
            if is_retry(reply) {
                (ASKS, share.as_key_share_hrr().unwrap())
            } else {
                let (group, public) = share.as_key_share_server().unwrap();
                assert!(key_share(group).shared_secret(&public).is_some());
                (TAKES, group)
            }
        });
        assert_eq!(
            chosen, expected,
            "{policy:?}, 키 공유 {shared:04x?}, 지원 그룹 {supported:04x?}"
        );
    }
}

#[test]
/// It may change what this side does not read, such as padding, and settles the rest alone.
fn quic_engine_server_checks_the_retried_client_hello() {
    const PADDING: u16 = 21;
    const REFUSED: Result<bool, TlsError> = Err(TlsError::IllegalParameter);
    let cfg = Arc::new(server_config());
    let mut first = quic_client(client_config()).take_hello();
    replace_extension(&mut first.extensions, key_shares(&[]));
    replace_extension(
        &mut first.extensions,
        Extension::supported_groups(&[SECP256R1, X25519]),
    );
    let retried = |edit: &dyn Fn(&mut ClientHello)| {
        let mut server = quic_server(Arc::clone(&cfg));
        assert_eq!(server.answer(&first).map(is_retry), Ok(true));
        assert_eq!(
            (server.alpn(), server.peer_transport_params()),
            (None, None)
        );
        let mut second = first.clone();
        replace_extension(&mut second.extensions, key_shares(&[X25519]));
        edit(&mut second);
        let reply = server.answer(&second).map(is_retry);
        if reply.is_ok() {
            let params = second.ext(EXT_QUIC_TRANSPORT_PARAMETERS).unwrap();
            assert_eq!(server.peer_transport_params(), Some(&params.data[..]));
            assert!(server.alpn().is_some());
        }
        reply
    };
    let add = |extension: Extension| {
        move |hello: &mut ClientHello| hello.extensions.push(extension.clone())
    };
    let replace = |extension: Extension| {
        move |hello: &mut ClientHello| {
            replace_extension(&mut hello.extensions, extension.clone());
        }
    };
    let other_params = Extension::new(EXT_QUIC_TRANSPORT_PARAMETERS, vec![7; 4]);
    let another_suite = |hello: &mut ClientHello| {
        hello.cipher_suites = vec![TLS_AES_256_GCM_SHA384];
    };
    let cases: [(&str, &dyn Fn(&mut ClientHello), Result<bool, TlsError>); 9] = [
        ("그대로", &|_| {}, Ok(false)),
        (
            "padding",
            &add(Extension::new(PADDING, vec![0; 64])),
            Ok(false),
        ),
        ("다른 전송 파라미터", &replace(other_params), Ok(false)),
        ("쿠키", &add(Extension::cookie(&[7; 32])), REFUSED),
        ("조기 데이터", &add(Extension::early_data()), REFUSED),
        ("다른 스위트", &another_suite, REFUSED),
        (
            "다른 그룹의 키 공유",
            &replace(key_shares(&[SECP256R1])),
            REFUSED,
        ),
        (
            "키 공유 둘",
            &replace(key_shares(&[X25519, SECP256R1])),
            REFUSED,
        ),
        ("빈 키 공유", &replace(key_shares(&[])), REFUSED),
    ];
    for (case, edit, expected) in cases {
        assert_eq!(retried(edit), expected, "{case}");
    }

    first.extensions.push(Extension::cookie(&[7; 32]));
    assert_eq!(
        quic_server(cfg).answer(&first).map(is_retry),
        REFUSED,
        "HelloRetryRequest 전의 쿠키"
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
        let mut server = quic_server(server_config());
        quic_client(client_config()).send_to(&mut server).unwrap();
        assert_eq!(
            server.provide(Level::Handshake, &header),
            Err(expected),
            "{header:?}"
        );
    }
}

#[test]
fn server_handshake_shares_its_configuration() {
    let config = Arc::new(server_config());
    let handshake = quic_server(Arc::clone(&config));
    assert_eq!(Arc::strong_count(&config), 2);
    drop(handshake);
}

#[test]
/// Otherwise mimicking a ticket would resume.
fn quic_engine_psk_forged_binder_rejected() {
    let (server_cfg, mut session) = resumable_pair(|_| {});
    session.psk[0] ^= 0xff;
    assert_eq!(
        quic_client(resuming(session)).send_to(&mut quic_server(server_cfg)),
        Err(TlsError::BadSignature)
    );
}

#[test]
/// RFC 8446 lets a ticket resume with another suite of the same hash, and early data only with the
/// suite of the ticket. The server prefers AES-128. Its clock alone says how old the ticket is.
fn a_ticket_resumes_where_it_was_issued_until_it_expires() {
    let cases: [(&str, &dyn Fn(&mut ResumptionState), bool, bool); 7] = [
        ("고치지 않은 티켓", &|_| {}, true, true),
        (
            "해시가 같은 스위트",
            &|state| state.suite = TLS_CHACHA20_POLY1305_SHA256,
            true,
            false,
        ),
        (
            "해시가 다른 스위트",
            &|state| state.suite = TLS_AES_256_GCM_SHA384,
            false,
            false,
        ),
        (
            "다른 이름",
            &|state| state.server_name = Some("other.example".to_string()),
            false,
            false,
        ),
        (
            "다른 프로토콜",
            &|state| state.alpn = Some(b"h3".to_vec()),
            false,
            false,
        ),
        (
            "수명 안에서 60초 전에 발급",
            &|state| state.issued_ms -= 60_000,
            true,
            true,
        ),
        (
            "수명이 지남",
            &|state| state.issued_ms -= 121_000,
            false,
            false,
        ),
    ];
    for (case, edit, resumed, early) in cases {
        let (server_cfg, session) = resumable_pair(edit);
        let mut client = quic_client(resuming(session));
        let mut server = quic_server(server_cfg);
        let secrets = run_handshake(&mut client, &mut server);
        assert_eq!(secrets[1].client.suite, TLS_AES_128_GCM_SHA256, "{case}");
        for side in [client, server] {
            let taken = (side.is_resumed(), side.early_data_accepted());
            assert_eq!(taken, (resumed, early), "{case}");
        }
    }
}

#[test]
/// A ticket does not say which certificate the client proved.
fn a_server_that_asks_for_a_certificate_does_not_resume() {
    let (server_cfg, session) = resumable_pair(|_| {});
    let (ca, leaf, key) = issued_certificate("client.example");
    let store = TrustStore::from_ders([ca.as_slice()]);
    let mut server = quic_server(server_cfg.with_client_ca(store));
    let mut client = quic_client(ClientConfig {
        client_cert: ClientCert::from_pkcs8(vec![leaf], &key),
        ..resuming(session)
    });
    run_handshake(&mut client, &mut server);
    assert!(!client.is_resumed() && !server.is_resumed());
    assert_eq!(server.take_output(), []);
}

#[test]
fn a_ticket_goes_to_a_client_that_can_resume_with_it() {
    const PSK_KE: u8 = 0;
    let (cfg, _) = resumable_pair(|_| {});
    let original = quic_client(client_config()).take_hello();
    for (mode, tickets) in [(Some(PSK_DHE_KE), 1), (Some(PSK_KE), 0), (None, 0)] {
        let mut hello = original.clone();
        remove_extension(&mut hello, EXT_PSK_KEY_EXCHANGE_MODES);
        let modes = mode.map(|mode| Extension::psk_key_exchange_modes(&[mode]));
        hello.extensions.extend(modes);
        let mut server = quic_server(cfg.clone());
        server.answer(&hello).unwrap();

        let Side::Server(side) = &server.side else {
            unreachable!()
        };
        let State::Finished(Answered { keys, .. }, _) = &side.state else {
            panic!("클라이언트의 Finished 를 기다려야 한다")
        };
        let finished = keys.verify_data(&keys.handshake.client);
        let finished = HandshakeMsg::new(HandshakeType::Finished, finished);
        server
            .provide(Level::Handshake, &finished.encode())
            .unwrap();
        assert_eq!(server.take_crypto().len(), tickets, "재개 방식 {mode:?}");
    }
}

#[test]
/// The signatures are valid and only the scheme label changes, so the scheme check rejects them,
/// not the key type check.
fn server_takes_only_client_signature_schemes_it_asked_for() {
    let (certificate, key) = rsa_certificate("client.example");
    for (scheme, expected) in [
        (RSA_PSS_RSAE_SHA256, Ok(())),
        (RSA_PKCS1_SHA256, Err(TlsError::IllegalParameter)),
        (RSA_PSS_RSAE_SHA384, Err(TlsError::IllegalParameter)),
    ] {
        let store = TrustStore::from_ders([certificate.as_slice()]);
        let mut server = quic_server(server_config().with_client_ca(store));
        let mut client = quic_client(ClientConfig {
            client_cert: Some(ClientCert {
                chain: vec![certificate.clone()],
                sign_scheme: RSA_PSS_RSAE_SHA256,
                sign: rsa_signer(key.clone(), scheme),
            }),
            ..client_config()
        });
        client.send_to(&mut server).unwrap();
        server.send_to(&mut client).unwrap();
        let mut flight = Vec::new();
        for mut message in handshake_messages(&client.take_crypto()[0].1) {
            if message.msg_type == HandshakeType::CertificateVerify {
                let mut verify = CertificateVerify::parse(&message.body).unwrap();
                verify.algorithm = scheme;
                message.body = verify.encode();
            }
            message.encode_into(&mut flight);
        }
        let result = server.provide(Level::Handshake, &flight);
        assert_eq!(server.is_complete(), result.is_ok());
        assert_eq!(result, expected, "서명 방식 {scheme:#06x}");
    }
}
