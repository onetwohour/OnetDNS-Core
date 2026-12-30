use super::*;
use std::sync::{Arc, Mutex};

use ed25519_dalek::Signer;
use onetdns_core::ml_dsa::MlDsa44;

use crate::config::ClientCert;
use crate::conn::testing::{
    answer, first_hello, first_server_hello, records, talk, valid_tls12_hellos, OwnedRecord, Party,
};
use crate::testing::{
    handshake_messages, insecure_test_client, issued_certificate, ml_dsa_cert, record,
    rsa_certificate, rsa_signer, self_signed_server,
};
use crate::trust::TrustStore;

#[test]
/// A point format list containing uncompressed is accepted in any order and count; no alert
/// fits refusing a well-formed list.
fn tls12_server_hello_rejections_name_the_matching_alert() {
    let (cfg, ch, sh) = valid_tls12_hellos();
    let with = |ext_type: u16, data: Vec<u8>| {
        let mut changed = sh.clone();
        changed
            .extensions
            .retain(|extension| extension.ext_type != ext_type);
        changed.extensions.push(Extension::new(ext_type, data));
        validate_server_hello(&cfg, &ch, &changed)
    };
    assert!(
        with(tls12::EXT_EC_POINT_FORMATS, vec![3, 2, 0, 1]).is_ok(),
        "압축하지 않은 형식이 든 목록은 받아들여야 한다"
    );
    assert_eq!(
        with(tls12::EXT_EC_POINT_FORMATS, vec![2, 1, 2]),
        Err(TlsError::IllegalParameter)
    );
    assert_eq!(
        with(tls12::EXT_EC_POINT_FORMATS, vec![2, 0]),
        Err(TlsError::Decode)
    );
    assert_eq!(
        with(tls12::EXT_RENEGOTIATION_INFO, vec![1, 7]),
        Err(TlsError::HandshakeFailure)
    );
    assert_eq!(
        with(tls12::EXT_RENEGOTIATION_INFO, vec![2, 7]),
        Err(TlsError::Decode)
    );
    assert_eq!(
        with(tls12::EXT_EXTENDED_MASTER_SECRET, vec![0]),
        Err(TlsError::Decode)
    );
    assert_eq!(
        with(EXT_SIGNATURE_ALGORITHMS, Vec::new()),
        Err(TlsError::IllegalParameter),
        "제안했어도 ServerHello 에 올 수 없는 확장은 IllegalParameter 여야 한다"
    );

    let mut old_version = sh.clone();
    old_version.legacy_version = 0x0301;
    assert_eq!(
        validate_server_hello(&cfg, &ch, &old_version),
        Err(TlsError::ProtocolVersion)
    );
    let mut unoffered_suite = sh;
    unoffered_suite.cipher_suite = TLS_AES_128_GCM_SHA256;
    assert_eq!(
        validate_server_hello(&cfg, &ch, &unoffered_suite),
        Err(TlsError::IllegalParameter)
    );
}

#[test]
fn tls12_hello_validation_rejects_downgrade_and_unsolicited_values() {
    let (cfg, mut ch, mut sh) = valid_tls12_hellos();
    assert!(validate_client_hello(&ch, ECDSA_SECP256R1_SHA256).is_ok());
    assert_eq!(
        validate_server_hello(&cfg, &ch, &sh).unwrap(),
        Some(b"dot".to_vec())
    );

    sh.extensions
        .retain(|extension| extension.ext_type != tls12::EXT_EXTENDED_MASTER_SECRET);
    assert_eq!(
        validate_server_hello(&cfg, &ch, &sh),
        Err(TlsError::HandshakeFailure)
    );
    sh.extensions.push(tls12::ext_extended_master_secret());
    sh.extensions.push(Extension::new(0x1234, Vec::new()));
    assert_eq!(
        validate_server_hello(&cfg, &ch, &sh),
        Err(TlsError::UnsupportedExtension)
    );
    sh.extensions.pop();
    ch.extensions.push(Extension::server_name("dns.example"));
    sh.extensions
        .push(Extension::new(EXT_SERVER_NAME, Vec::new()));
    assert!(
        validate_server_hello(&cfg, &ch, &sh).is_ok(),
        "보낸 서버 이름을 썼다는 빈 응답은 받아들인다"
    );
    ch.extensions
        .retain(|extension| extension.ext_type != EXT_SERVER_NAME);
    assert_eq!(
        validate_server_hello(&cfg, &ch, &sh),
        Err(TlsError::UnsupportedExtension),
        "보내지 않은 서버 이름에 대한 응답은 거부한다"
    );
    sh.extensions.pop();
    *sh.extensions
        .iter_mut()
        .find(|extension| extension.ext_type == EXT_ALPN)
        .unwrap() = Extension::alpn(&[b"h2"]);
    assert_eq!(
        validate_server_hello(&cfg, &ch, &sh),
        Err(TlsError::IllegalParameter)
    );

    ch.compression_methods = vec![1];
    assert_eq!(
        validate_client_hello(&ch, ECDSA_SECP256R1_SHA256),
        Err(TlsError::IllegalParameter)
    );
}

/// The first flight of a server without TLS 1.3 in answer to `client`, each message in a record of
/// its own. It chooses ALPN `dot`.
fn answer_in_tls12(client: &Party, cfg: &ServerConfig, suite: u16) -> Vec<OwnedRecord> {
    let (_, _, reply) = valid_tls12_hellos();
    let reply = ServerHello {
        cipher_suite: suite,
        ..reply
    };
    let share = KeyExchange::from_seed(X25519, &[0x31; 32]).unwrap();
    let params = tls12::ecdh_params(X25519, &share.public_bytes());
    let signed = tls12::ske_signed_content(&first_hello(client).random, &reply.random, &params);
    let exchange = tls12::server_key_exchange(&params, cfg.sign_scheme, &(cfg.sign)(&signed));
    let chain = tls12::certificate(&cfg.cert_chain);
    [
        reply.to_handshake(),
        HandshakeMsg::new(HandshakeType::Certificate, chain),
        HandshakeMsg::new(HandshakeType::ServerKeyExchange, exchange),
        HandshakeMsg::new(HandshakeType::ServerHelloDone, Vec::new()),
    ]
    .map(|message| OwnedRecord::new(ContentType::Handshake, message.encode()))
    .into()
}

fn dot_client(server_name: &str) -> Party {
    Party::client(ClientConfig {
        alpn: vec![b"dot".to_vec()],
        ..insecure_test_client(server_name)
    })
}

fn wire(records: &[OwnedRecord]) -> Vec<u8> {
    records.iter().flat_map(OwnedRecord::encode).collect()
}

#[test]
fn tls12_client_takes_the_server_flight_in_order() {
    let cfg = self_signed_server("dns.example");
    let refusal = |edit: &dyn Fn(&mut Vec<OwnedRecord>)| {
        let mut client = dot_client("dns.example");
        let suite = tls12::suites::ECDHE_ECDSA_AES128_GCM_SHA256;
        let mut flight = answer_in_tls12(&client, &cfg, suite);
        edit(&mut flight);
        client.take(&wire(&flight));
        client.error()
    };
    let unexpected = Some(TlsError::UnexpectedMessage);
    assert_eq!(refusal(&|_| {}), None);
    assert_eq!(
        refusal(&|flight| drop(flight.remove(1))),
        unexpected,
        "Certificate 없음"
    );
    assert_eq!(
        refusal(&|flight| drop(flight.remove(2))),
        unexpected,
        "ServerKeyExchange 없음"
    );
    assert_eq!(
        refusal(&|flight| flight[3].fragment.extend([20, 0])),
        unexpected,
        "ServerHelloDone 뒤에 남은 바이트"
    );
}

#[test]
fn a_tls12_client_signs_every_message_so_far() {
    let cfg = self_signed_server("dns.example");
    let signed = Arc::new(Mutex::new(Vec::new()));
    let sign = {
        let signed = signed.clone();
        move |content: &[u8]| {
            signed.lock().unwrap().extend_from_slice(content);
            vec![0; 64]
        }
    };
    let mut client = Party::client(ClientConfig {
        alpn: vec![b"dot".to_vec()],
        client_cert: Some(ClientCert {
            chain: cfg.cert_chain.clone(),
            sign_scheme: ECDSA_SECP256R1_SHA256,
            sign: Arc::new(sign),
        }),
        ..insecure_test_client("dns.example")
    });
    let suite = tls12::suites::ECDHE_ECDSA_AES128_GCM_SHA256;
    let mut flight = answer_in_tls12(&client, &cfg, suite);
    // For an ECDSA certificate, `ECDSA_SECP256R1_SHA256` and any authority.
    let asked = HandshakeMsg::new(
        HandshakeType::CertificateRequest,
        vec![1, 64, 0, 2, 4, 3, 0, 0],
    );
    let asked = OwnedRecord::new(ContentType::Handshake, asked.encode());
    flight.insert(3, asked);
    client.take(&wire(&flight));

    let sent = records(&client.sent);
    let own = handshake_messages(&sent[1].fragment);
    assert_eq!(
        own.last().map(|message| message.msg_type),
        Some(HandshakeType::CertificateVerify)
    );
    let mut messages = sent[0].fragment.clone();
    messages.extend(flight.iter().flat_map(|record| record.fragment.clone()));
    messages.extend(own[..own.len() - 1].iter().flat_map(HandshakeMsg::encode));
    assert_eq!(*signed.lock().unwrap(), messages);
}

#[test]
/// The client's keys start behind a ChangeCipherSpec of its own.
fn tls12_server_takes_the_client_flight_in_order() {
    let refusal = |edit: &dyn Fn(&mut Vec<OwnedRecord>)| {
        let mut client = Party::tls12_client(insecure_test_client("localhost"));
        let mut server = Party::server(self_signed_server("localhost"));
        server.take(&client.sent);
        client.take(&server.sent);
        let mut flight = records(&client.sent);
        edit(&mut flight);
        server.take(&wire(&flight));
        server.error()
    };
    let unexpected = Some(TlsError::UnexpectedMessage);
    assert_eq!(refusal(&|_| {}), None);
    assert_eq!(
        refusal(&|flight| flight[1].fragment.extend([20, 0])),
        unexpected,
        "ClientKeyExchange 뒤에 남은 바이트"
    );
    assert_eq!(
        refusal(&|flight| drop(flight.remove(2))),
        unexpected,
        "ChangeCipherSpec 없음"
    );
    assert_eq!(
        refusal(&|flight| flight[2].fragment.push(0)),
        unexpected,
        "ChangeCipherSpec 이 한 바이트보다 김"
    );
    assert_eq!(
        refusal(&|flight| flight[2] = OwnedRecord::new(ContentType::Alert, vec![2, 40])),
        Some(TlsError::PeerAlert {
            level: 2,
            description: 40,
        })
    );
}

#[test]
/// A 1.2 suite names the key its ServerKeyExchange is signed with; RFC 8422 counts Ed25519 as
/// ECDSA, and TLS 1.2 defines no ML-DSA.
fn tls12_server_key_exchange_is_signed_with_the_key_its_suite_names() {
    let p256 = self_signed_server("dns.example");
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["dns.example".to_string()]).unwrap();
    let certificate = certificate.self_signed(&key).unwrap().der().to_vec();
    let seed: [u8; 32] = key.serialize_der()[16..48].try_into().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let ed25519 = ServerConfig {
        cert_chain: vec![certificate],
        sign_scheme: ED25519,
        sign: Arc::new(move |content| key.sign(content).to_bytes().to_vec()),
        ..p256.clone()
    };
    let (certificate, key) = rsa_certificate("dns.example");
    let rsa = ServerConfig {
        cert_chain: vec![certificate],
        sign_scheme: RSA_PSS_RSAE_SHA256,
        sign: rsa_signer(key, RSA_PSS_RSAE_SHA256),
        ..p256.clone()
    };
    let (certificate, key) = ml_dsa_cert::<MlDsa44>([7; 32], "dns.example", false, None);
    let ml_dsa = ServerConfig::from_pkcs8(certificate, &key).unwrap();

    let ecdsa_suite = tls12::suites::ECDHE_ECDSA_AES128_GCM_SHA256;
    let rsa_suite = tls12::suites::ECDHE_RSA_AES128_GCM_SHA256;
    for (server, fitting) in [
        (p256, Some(ecdsa_suite)),
        (ed25519, Some(ecdsa_suite)),
        (rsa, Some(rsa_suite)),
        (ml_dsa, None),
    ] {
        for (suite, forged) in [
            (ecdsa_suite, false),
            (ecdsa_suite, true),
            (rsa_suite, false),
            (rsa_suite, true),
        ] {
            let mut client = dot_client("dns.example");
            let mut flight = answer_in_tls12(&client, &server, suite);
            if forged {
                *flight[2].fragment.last_mut().unwrap() ^= 1;
            }
            client.take(&wire(&flight));
            let expected = if fitting != Some(suite) {
                Some(TlsError::IllegalParameter)
            } else if forged {
                Some(TlsError::BadSignature)
            } else {
                None
            };
            let case = format!(
                "스위트 {suite:#06x}, 서명 방식 {:#06x}, 위조 {forged}",
                server.sign_scheme
            );
            let answered = records(&client.sent).len() == 4;
            assert_eq!(answered, expected.is_none(), "{case}");
            assert_eq!(client.error(), expected, "{case}");
        }
    }
}

#[test]
/// The keys come from the messages before them, so hellos that differ fail to decrypt instead.
fn tls12_finished_must_match_the_transcript() {
    let mut client = Party::tls12_client(insecure_test_client("localhost"));
    let hello = first_hello(&client);
    let mut out = Vec::new();
    let cfg = self_signed_server("localhost");
    let mut server = Tls12::server(&cfg, &hello.to_handshake(), &hello, &mut out).unwrap();
    client.take(&out);
    let mut write = None;
    for (at, record) in records(&client.sent).iter().enumerate().skip(1) {
        let expected = if at < 3 {
            Ok(false)
        } else {
            server.transcript.update(&[0]);
            Err(TlsError::BadSignature)
        };
        let mut wire = record.encode();
        let record = TlsRecord::from_wire(&mut wire);
        assert_eq!(server.read(record, &mut write, &mut out), expected);
    }
}

#[test]
/// The client sends plaintext until its ChangeCipherSpec; a protected alert would be unreadable
/// to the server.
fn tls12_wrong_hostname_rejected() {
    let mut client = dot_client("evil.example");
    let suite = tls12::suites::ECDHE_ECDSA_AES128_GCM_SHA256;
    let flight = answer_in_tls12(&client, &self_signed_server("localhost"), suite);
    client.take(&wire(&flight));
    assert_eq!(client.error(), Some(TlsError::BadCert));
    let alert = record(ContentType::Alert, &[2, 42]);
    assert!(client.sent.ends_with(&alert));
}

#[test]
fn tls12_chain_verification_and_alpn() {
    let (ca, leaf, key) = issued_certificate("dns.example");
    let server = ServerConfig::from_pkcs8(leaf, &key)
        .unwrap()
        .with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let client = ClientConfig {
        server_name: "dns.example".to_string(),
        roots: Some(Arc::new(TrustStore::from_ders([ca.as_slice()]))),
        alpn: vec![b"h2".to_vec()],
        ..Default::default()
    };
    let (client, server) = talk(Party::tls12_client(client), Party::server(server));
    for side in [client, server] {
        assert_eq!(side.version(), TLS12);
        assert_eq!(side.alpn(), Some(b"h2".as_slice()));
    }
}

#[test]
fn tls12_server_answers_point_formats_only_when_offered() {
    let cfg = self_signed_server("localhost");
    let (_, mut hello, _) = valid_tls12_hellos();
    hello
        .extensions
        .push(Extension::supported_groups(&[X25519]));

    let reply = first_server_hello(&cfg, &hello).expect("정상 1.2 ClientHello 에는 답해야 한다");
    assert_eq!(
        reply.ext(tls12::EXT_EC_POINT_FORMATS),
        Some(&tls12::ext_ec_point_formats()),
        "보낸 점 형식 확장에는 압축하지 않은 형식으로 답해야 한다"
    );

    let mut omitted = hello.clone();
    omitted
        .extensions
        .retain(|extension| extension.ext_type != tls12::EXT_EC_POINT_FORMATS);
    let reply = first_server_hello(&cfg, &omitted).expect("점 형식 확장이 없어도 답해야 한다");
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
    assert_eq!(
        answer(&cfg, &compressed_only).1,
        Some(TlsError::IllegalParameter),
        "압축하지 않은 형식이 빠진 목록은 거부해야 한다"
    );
}

#[test]
/// supported_versions absent with legacy_version above 1.2 negotiates 1.2. legacy_version of
/// SSL 3.0 or lower is refused with protocol_version whatever else is offered.
fn tls12_server_marks_downgrade_and_accepts_rfc_variants() {
    let cfg = self_signed_server("localhost");
    let (_, mut hello, _) = valid_tls12_hellos();
    hello
        .extensions
        .push(Extension::supported_groups(&[X25519]));

    let reply = first_server_hello(&cfg, &hello).expect("정상 1.2 ClientHello 에는 답해야 한다");
    assert_eq!(
        reply.random[24..],
        DOWNGRADE_TLS12,
        "1.2 로 답하면 다운그레이드 표식을 넣어야 한다"
    );

    let mut newer_legacy = hello.clone();
    newer_legacy.legacy_version = TLS13;
    let mut compression = hello.clone();
    compression.compression_methods = vec![1, 0];
    let mut scsv = hello.clone();
    scsv.extensions
        .retain(|extension| extension.ext_type != tls12::EXT_RENEGOTIATION_INFO);
    let no_renegotiation_info = scsv.clone();
    scsv.cipher_suites
        .push(tls12::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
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
    for (case, hello, expected) in [
        (
            "supported_versions 없이 1.2 보다 높은 legacy_version",
            newer_legacy,
            None,
        ),
        ("무압축이 든 압축 방식 목록", compression, None),
        ("확장 대신 SCSV 로 온 재협상 정보", scsv, None),
        (
            "재협상 정보 없음",
            no_renegotiation_info,
            Some(TlsError::HandshakeFailure),
        ),
        (
            "재협상 요청",
            renegotiating,
            Some(TlsError::HandshakeFailure),
        ),
        (
            "1.2 를 제안해도 legacy_version 이 SSL 3.0",
            ssl3,
            Some(TlsError::ProtocolVersion),
        ),
        ("1.1 만 제안", tls11_only, Some(TlsError::ProtocolVersion)),
    ] {
        assert_eq!(answer(&cfg, &hello).1, expected, "{case}");
    }
}
