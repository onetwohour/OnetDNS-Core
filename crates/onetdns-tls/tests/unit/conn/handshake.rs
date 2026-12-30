use super::*;

use crate::config::{ClientCert, ServerResumption};
use crate::conn::testing::{
    answer, converse, first_hello, records, talk, test_peer_crypto, valid_tls12_hellos, Party,
};
use crate::handshake::HandshakeType;
use crate::msg::consts::*;
use crate::negotiate::KeyExchangePolicy::{PreferHybrid, RequireHybrid};
use crate::negotiate::TLS13_SUITES;
use crate::record::MAX_FRAGMENT;
use crate::testing::{
    insecure_test_client, issued_certificate, replace_extension, self_signed_server,
};
use crate::tls12;
use crate::trust::TrustStore;
use crate::x509::X509;

fn plain(message: Vec<u8>) -> Vec<u8> {
    TlsRecord::new(ContentType::Handshake, message).encode()
}

#[test]
/// The client has handshake keys after the ServerHello, so its alert is protected with them.
fn wrong_hostname_rejected() {
    let (client, server) = converse(
        Party::client(insecure_test_client("evil.example")),
        Party::server(self_signed_server("localhost")),
    );
    assert_eq!(client.error(), Some(TlsError::BadCert));
    assert_eq!(
        server.error(),
        Some(TlsError::PeerAlert {
            level: 2,
            description: 42,
        })
    );
    assert_eq!(
        records(&client.sent).pop().unwrap().content_type,
        ContentType::ApplicationData,
        "ServerHello 를 처리한 뒤의 경고를 평문으로 보냈습니다"
    );
}

#[test]
fn handshake_verifies_chain_to_trust_store() {
    let (ca, leaf, key) = issued_certificate("dns.example");
    let (other_ca, _, _) = issued_certificate("other.example");
    let server = ServerConfig::from_pkcs8(leaf, &key)
        .unwrap()
        .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let client = |root: &[u8]| {
        Party::client(ClientConfig {
            server_name: "dns.example".to_string(),
            roots: Some(Arc::new(TrustStore::from_ders([root]))),
            alpn: vec![b"h2".to_vec()],
            ..Default::default()
        })
    };

    let (trusting, _) = talk(client(&ca), Party::server(server.clone()));
    assert_eq!(trusting.alpn(), Some(b"h2".as_slice()));

    let (doubting, _) = converse(client(&other_ca), Party::server(server));
    assert_eq!(
        doubting.error(),
        Some(TlsError::UnknownCa),
        "모르는 CA 가 발급한 체인은 unknown_ca 로 거부해야 한다"
    );
}

#[test]
/// A leaf issued by the root, followed by a fake root with the same name, still yields a verified
/// path ending at the stored root, in 1.3 and 1.2. Without verification there is no such path.
fn verified_chain_ends_at_the_stored_root_not_a_presented_impostor() {
    let (ca, leaf, key) = issued_certificate("dns.example");
    let (impostor, _, _) = issued_certificate("dns.example");
    let [root, fake, end] = [&ca, &impostor, &leaf].map(|der| X509::parse(der).unwrap());
    assert_eq!(
        fake.subject_raw, root.subject_raw,
        "가짜 루트는 진짜 루트와 이름이 같아야 시험이 성립한다"
    );
    let server = ServerConfig::from_chain_pkcs8(vec![leaf, impostor], &key).unwrap();
    let trusting = ClientConfig {
        server_name: "dns.example".to_string(),
        roots: Some(Arc::new(TrustStore::from_ders([ca.as_slice()]))),
        ..Default::default()
    };
    for (cfg, expected) in [
        (trusting, vec![end.cert_sha256, root.cert_sha256]),
        (insecure_test_client("dns.example"), Vec::new()),
    ] {
        for client in [Party::client(cfg.clone()), Party::tls12_client(cfg)] {
            let (client, _) = talk(client, Party::server(server.clone()));
            let path: Vec<[u8; 32]> = client
                .verified_chain()
                .iter()
                .map(|certificate| certificate.cert_sha256)
                .collect();
            assert_eq!(
                path,
                expected,
                "버전 {:#06x}: 발급자 자리에는 이쪽 저장소의 루트가 와야 한다",
                client.version()
            );
        }
    }
}

#[test]
fn handshake_by_address_completes_without_sni() {
    let client = Party::client(insecure_test_client("127.0.0.1"));
    assert_eq!(first_hello(&client).ext(EXT_SERVER_NAME), None);
    talk(client, Party::server(self_signed_server("127.0.0.1")));
}

#[test]
fn mtls_takes_only_a_certificate_the_client_ca_issued() {
    let (ca, leaf, key) = issued_certificate("client.example");
    let (_, other_leaf, other_key) = issued_certificate("other.example");
    let both = |client_cert| {
        let server = self_signed_server("localhost");
        let store = TrustStore::from_ders([ca.as_slice()]);
        let client = ClientConfig {
            client_cert,
            ..insecure_test_client("localhost")
        };
        (
            Party::client(client),
            Party::server(server.with_client_ca(store)),
        )
    };

    let (client, server) = both(ClientCert::from_pkcs8(vec![leaf], &key));
    let (_, server) = talk(client, server);
    assert!(server.client_auth_identity().is_some());

    for (case, client_cert, error, description) in [
        ("인증서 없음", None, TlsError::CertificateRequired, 116),
        (
            "다른 CA 의 인증서",
            ClientCert::from_pkcs8(vec![other_leaf], &other_key),
            TlsError::UnknownCa,
            48,
        ),
    ] {
        let (client, server) = both(client_cert);
        let (client, server) = converse(client, server);
        assert_eq!(server.error(), Some(error), "{case}");
        // The client was done by then, so the alert reaches it as part of the connection.
        let mut alert = client.unread(&server);
        assert_eq!(
            client.connection().read_app(&mut alert),
            Err(TlsError::PeerAlert {
                level: 2,
                description,
            }),
            "{case}"
        );
    }
}

#[test]
/// RFC 8446 has the handshake look like TLS 1.2 to middleboxes: a ChangeCipherSpec follows the
/// first message of a server whose client sent a session ID, and leads the client's second flight.
fn one_change_cipher_spec_goes_each_way_for_middleboxes() {
    const HELLO: ContentType = ContentType::Handshake;
    const CCS: ContentType = ContentType::ChangeCipherSpec;
    const PROTECTED: ContentType = ContentType::ApplicationData;
    let kinds = |sent: &[u8]| -> Vec<ContentType> {
        let records = records(sent);
        records.iter().map(|record| record.content_type).collect()
    };
    let server = self_signed_server("localhost");
    for (send_key_share, expected) in [
        (true, vec![HELLO, CCS, PROTECTED]),
        (false, vec![HELLO, CCS, HELLO, PROTECTED]),
    ] {
        let client = ClientConfig {
            send_key_share,
            ..insecure_test_client("localhost")
        };
        let (client, server) = converse(Party::client(client), Party::server(server.clone()));
        let case = format!("첫 hello 의 키 공유 {send_key_share}");
        assert_eq!(kinds(&client.sent), expected, "클라이언트, {case}");
        assert_eq!(kinds(&server.sent), expected, "서버, {case}");
        talk(client, server);
    }

    let mut hello = first_hello(&Party::client(insecure_test_client("localhost")));
    hello.session_id.clear();
    let (sent, error) = answer(&server, &hello);
    assert_eq!((kinds(&sent), error), (vec![HELLO, PROTECTED], None));
}

#[test]
/// Early data goes over QUIC alone: a server here offers none, and a client takes none up.
fn a_ticket_resumes_the_next_handshake_without_early_data() {
    for key_exchange in [PreferHybrid, RequireHybrid] {
        let server = self_signed_server("localhost")
            .with_key_exchange(key_exchange)
            .with_resumption(ServerResumption {
                max_early_data: u32::MAX,
                ..ServerResumption::secure_default()
            });
        let mut session = None;
        for resumed in [false, true] {
            let client = Party::client(ClientConfig {
                session,
                key_exchange,
                enable_early_data: true,
                ..insecure_test_client("localhost")
            });
            assert_eq!(first_hello(&client).ext(EXT_EARLY_DATA), None);
            let (mut client, server) = talk(client, Party::server(server.clone()));
            assert_eq!(client.is_resumed(), resumed, "클라이언트, {key_exchange:?}");
            assert_eq!(server.is_resumed(), resumed, "서버, {key_exchange:?}");
            session = client.take_session();
            let early_data = session.as_mut().map(|session| &mut session.max_early_data);
            let early_data = early_data.expect("티켓을 받지 못했다");
            assert_eq!(std::mem::replace(early_data, u32::MAX), 0);
        }
    }
}

#[test]
fn handshake_messages_before_a_key_change_end_at_a_record_boundary() {
    let hello = |client: &Party, random, key_share, behind: &[u8]| {
        let reply = ServerHello {
            legacy_version: TLS12,
            random,
            session_id_echo: first_hello(client).session_id,
            cipher_suite: TLS_AES_128_GCM_SHA256,
            extensions: vec![Extension::supported_versions_server(TLS13), key_share],
        };
        plain([&reply.to_handshake().encode()[..], behind].concat())
    };
    let flight = |client: &Party, behind: &[u8]| {
        let cfg = Arc::new(self_signed_server("localhost"));
        let mut server = engine::Handshake::server(cfg, None).unwrap();
        let hello = first_hello(client).to_handshake().encode();
        server.provide(Level::Initial, &hello).unwrap();
        let mut write = None;
        let mut wire = Vec::new();
        for output in server.take_output() {
            match output {
                Output::Secrets(secrets) => {
                    let crypto = record_crypto(&secrets.server).unwrap();
                    write = Some(RecordLayer::Tls13(crypto));
                }
                Output::Send(level, mut data) => {
                    if level == Level::Handshake {
                        data.extend_from_slice(behind);
                    }
                    seal(&mut write, ContentType::Handshake, &data, &mut wire).unwrap();
                }
            }
        }
        wire
    };
    let cases: [(&str, &dyn Fn(&Party, &[u8]) -> Vec<u8>); 3] = [
        ("ServerHello", &|client, behind| {
            let share = Extension::key_share_server(X25519, &[9; 32]);
            hello(client, [5; 32], share, behind)
        }),
        ("HelloRetryRequest", &|client, behind| {
            let share = Extension::key_share_hrr(SECP256R1);
            hello(client, HRR_RANDOM, share, behind)
        }),
        ("Finished", &flight),
    ];
    for (case, wire) in cases {
        for (behind, expected) in [
            (&[][..], None),
            (&[20, 0], Some(TlsError::UnexpectedMessage)),
        ] {
            let mut client = Party::client(insecure_test_client("localhost"));
            let wire = wire(&client, behind);
            client.take(&wire);
            assert_eq!(client.error(), expected, "{case} 뒤의 {behind:?}");
        }
    }
}

#[test]
fn a_client_requiring_a_hybrid_offers_and_takes_nothing_else() {
    let client = |key_exchange| {
        Party::client(ClientConfig {
            alpn: vec![b"dot".to_vec()],
            key_exchange,
            ..insecure_test_client("localhost")
        })
    };
    let first = first_hello(&client(RequireHybrid));
    assert_eq!(
        first
            .ext(EXT_SUPPORTED_VERSIONS)
            .and_then(Extension::as_supported_versions_client),
        Some(vec![TLS13])
    );
    assert_eq!(
        first
            .ext(EXT_SUPPORTED_GROUPS)
            .and_then(Extension::as_supported_groups),
        Some(vec![X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024])
    );
    let shared: Vec<u16> = first
        .ext(EXT_KEY_SHARE)
        .and_then(Extension::as_key_share_client)
        .unwrap()
        .into_iter()
        .map(|(group, _)| group)
        .collect();
    assert_eq!(shared, [X25519MLKEM768]);
    assert!(
        first
            .cipher_suites
            .iter()
            .all(|suite| TLS13_SUITES.contains(suite)),
        "TLS 1.2 suite 는 보내지 않는다"
    );
    assert_eq!(first.ext(tls12::EXT_EXTENDED_MASTER_SECRET), None);

    let retry = |hello: &ClientHello| {
        ServerHello {
            legacy_version: TLS12,
            random: HRR_RANDOM,
            session_id_echo: hello.session_id.clone(),
            cipher_suite: TLS_AES_128_GCM_SHA256,
            extensions: vec![
                Extension::supported_versions_server(TLS13),
                Extension::key_share_hrr(SECP256R1),
            ],
        }
        .validate_retry_request(hello)
    };
    assert_eq!(
        retry(&first_hello(&client(PreferHybrid))),
        Ok(Some(SECP256R1))
    );
    assert_eq!(
        retry(&first),
        Err(TlsError::IllegalParameter),
        "고전 그룹을 요청하는 HelloRetryRequest 는 받지 않는다"
    );

    let (_, _, reply) = valid_tls12_hellos();
    let reply = plain(reply.to_handshake().encode());
    for (policy, expected) in [
        (PreferHybrid, None),
        (RequireHybrid, Some(TlsError::ProtocolVersion)),
    ] {
        let mut client = client(policy);
        client.take(&reply);
        assert_eq!(
            client.error(),
            expected,
            "{policy:?} 클라이언트가 받은 TLS 1.2 ServerHello"
        );
    }
}

#[test]
/// TLS 1.2 has no hybrid group, and this side asks for no certificate in it.
fn a_server_that_needs_tls13_takes_no_tls12() {
    let (_, mut hello, _) = valid_tls12_hellos();
    let groups = Extension::supported_groups(&[X25519]);
    hello.extensions.push(groups);
    let (ca, _, _) = issued_certificate("client.example");
    let store = TrustStore::from_ders([ca.as_slice()]);
    let server = self_signed_server("localhost");
    let refused = Some(TlsError::ProtocolVersion);
    for (case, server, expected) in [
        ("요구 없음", server.clone(), None),
        (
            "하이브리드 키 교환",
            server.clone().with_key_exchange(RequireHybrid),
            refused.clone(),
        ),
        ("클라이언트 인증서", server.with_client_ca(store), refused),
    ] {
        assert_eq!(answer(&server, &hello).1, expected, "{case}");
    }
}

#[test]
/// RFC 8446 has a server that could have chosen TLS 1.3 say so at the end of its random, so a
/// stripped offer shows. The random of a HelloRetryRequest stands for one whatever else it holds.
fn a_client_refuses_tls12_from_a_server_with_tls13() {
    let (_, _, reply) = valid_tls12_hellos();
    let refused = Some(TlsError::IllegalParameter);
    for (mark, expected) in [
        (&b"DOWNGRD\x01"[..], refused.clone()),
        (b"DOWNGRD\x00", refused.clone()),
        (&HRR_RANDOM, refused),
        (b"DOWNGRD\x02", None),
    ] {
        let mut reply = reply.clone();
        reply.random[32 - mark.len()..].copy_from_slice(mark);
        let mut client = Party::client(ClientConfig {
            alpn: vec![b"dot".to_vec()],
            ..insecure_test_client("localhost")
        });
        client.take(&plain(reply.to_handshake().encode()));
        assert_eq!(client.error(), expected, "{mark:?}");
    }
}

#[test]
/// Before the ServerHello neither side has handshake keys. RFC 9001 has QUIC transport parameters
/// refused outside QUIC.
fn rejected_client_hello_is_answered_with_a_plaintext_alert() {
    let cfg = self_signed_server("localhost").with_alpn(vec![b"dot".to_vec()]);
    let hello = first_hello(&Party::client(insecure_test_client("localhost")));

    let mut broken = hello.clone();
    let mut other_protocol = hello.clone();
    let mut no_common_group = hello.clone();
    let mut quic = hello;
    replace_extension(
        &mut broken.extensions,
        Extension::new(EXT_KEY_SHARE, vec![0]),
    );
    other_protocol.extensions.push(Extension::alpn(&[b"h2"]));
    for extension in [
        Extension::supported_groups(&[SECP384R1]),
        Extension::key_share_client(&[]),
    ] {
        replace_extension(&mut no_common_group.extensions, extension);
    }
    quic.extensions.push(Extension::new(
        engine::EXT_QUIC_TRANSPORT_PARAMETERS,
        Vec::new(),
    ));

    for (hello, expected) in [
        (broken, TlsError::Decode),
        (other_protocol, TlsError::NoApplicationProtocol),
        (no_common_group, TlsError::HandshakeFailure),
        (quic, TlsError::UnsupportedExtension),
    ] {
        let alert = vec![21, 3, 3, 0, 2, 2, expected.alert().unwrap()];
        assert_eq!(answer(&cfg, &hello), (alert, Some(expected)));
    }
}

#[test]
/// A ChangeCipherSpec before the first ClientHello and an empty handshake record are
/// unexpected_message, plaintext over 2^14 bytes is record_overflow, and leftover bytes after
/// the ClientHello are unexpected_message because keys change there.
fn server_reads_plaintext_handshake_records_within_rfc_8446_limits() {
    let hello = first_hello(&Party::client(insecure_test_client("localhost")));
    let hello = hello.to_handshake().encode();
    for (case, input, expected) in [
        (
            "ClientHello 앞의 ChangeCipherSpec",
            [CHANGE_CIPHER_SPEC.to_vec(), plain(hello.clone())].concat(),
            TlsError::UnexpectedMessage,
        ),
        (
            "빈 핸드셰이크 레코드",
            plain(Vec::new()),
            TlsError::UnexpectedMessage,
        ),
        (
            "2^14 바이트를 넘는 평문",
            plain(vec![0; MAX_FRAGMENT + 1]),
            TlsError::RecordOverflow,
        ),
        (
            "ClientHello 뒤에 남은 바이트",
            plain([hello.clone(), vec![1, 0]].concat()),
            TlsError::UnexpectedMessage,
        ),
    ] {
        let mut server = Party::server(self_signed_server("localhost"));
        server.take(&input);
        let alert = [21, 3, 3, 0, 2, 2, expected.alert().unwrap()];
        assert_eq!(server.error(), Some(expected), "{case}");
        assert_eq!(server.sent, alert, "{case}");
    }

    let bytes = hello.iter().map(|byte| plain(vec![*byte]));
    let mut server = Party::server(self_signed_server("localhost"));
    server.take(&bytes.collect::<Vec<_>>().concat());
    assert_eq!(server.error(), None, "한 바이트씩 나눈 ClientHello");
    assert!(!server.sent.is_empty(), "한 바이트씩 나눈 ClientHello");
}

#[test]
/// The peer could go on without end in the body of a message this side does not take.
fn a_refused_header_ends_the_read_before_the_next_record() {
    for (header, expected) in [
        (
            [HandshakeType::Certificate.0, 0x10, 0, 0],
            TlsError::UnexpectedMessage,
        ),
        ([HandshakeType::ClientHello.0, 0x10, 0, 0], TlsError::Decode),
    ] {
        let mut server = Party::server(self_signed_server("localhost"));
        server.take(&plain(header.to_vec()));
        assert_eq!(server.error(), Some(expected), "{header:?}");
    }
}

#[test]
/// I/O failures and peer alerts get no reply.
fn handshake_failure_alert_follows_the_write_protection() {
    let mut handshake = TlsHandshake::server(Arc::new(self_signed_server("localhost"))).unwrap();
    let mut plaintext = Vec::new();
    handshake.fail(&TlsError::Decode, &mut plaintext);
    assert_eq!(plaintext, [21, 3, 3, 0, 2, 2, 50]);

    for error in [
        TlsError::Io(std::io::ErrorKind::TimedOut),
        TlsError::Eof,
        TlsError::PeerAlert {
            level: 2,
            description: 40,
        },
    ] {
        let mut quiet = Vec::new();
        handshake.fail(&error, &mut quiet);
        assert!(quiet.is_empty(), "{error:?} 에 경고로 답했습니다");
    }

    handshake.write = Some(RecordLayer::Tls13(test_peer_crypto()));
    let mut sealed = Vec::new();
    handshake.fail(&TlsError::BadCert, &mut sealed);
    assert_eq!(
        test_peer_crypto().open(TlsRecord::from_wire(&sealed)),
        Ok((ContentType::Alert, vec![2, 42])),
        "키를 바꾼 뒤의 경고를 평문으로 보냈습니다"
    );
}
