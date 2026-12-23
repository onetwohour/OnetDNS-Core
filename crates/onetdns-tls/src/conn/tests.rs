use super::*;
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;

use onetdns_core::ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ParameterSet};
use onetdns_core::test_sockets::{deadline_accept, deadline_connect};
use p256::pkcs8::DecodePrivateKey;

use crate::config::{ClientCert, ClientConfig, InsecureVerifier, ServerConfig};
use crate::conn::io::{EncReader, PlainHsReader, ALERT_USER_CANCELED};
use crate::conn::testing::{
    client_handshake_force_tls12, encrypted_records, test_peer_crypto, test_tls13_connection, NoIo,
};
use crate::testing::{insecure_test_client, ml_dsa_cert};

#[test]
fn user_canceled_does_not_end_the_read() {
    let canceled = (ContentType::Alert, &[1, ALERT_USER_CANCELED][..]);
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[
            canceled,
            (ContentType::Alert, &[1, 0]),
        ])),
        Err(TlsError::CloseNotify)
    );
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[
            canceled,
            (ContentType::ApplicationData, b"dns"),
        ])),
        Ok(b"dns".to_vec())
    );

    let finished = HandshakeMsg::new(HandshakeType::Finished, vec![1; 32]).encode();
    assert_eq!(
        EncReader::new()
            .next(
                &mut encrypted_records(&[canceled, (ContentType::Handshake, &finished)]),
                &mut test_peer_crypto(),
                &[HandshakeType::Finished],
            )
            .map(|message| message.msg_type == HandshakeType::Finished),
        Ok(true)
    );

    let plaintext = [
        TlsRecord::new(ContentType::Alert, vec![1, ALERT_USER_CANCELED]).encode(),
        TlsRecord::new(ContentType::Alert, vec![1, 0]).encode(),
    ]
    .concat();
    assert_eq!(
        PlainHsReader::new(false)
            .next(
                &mut std::io::Cursor::new(plaintext),
                &[HandshakeType::ClientHello]
            )
            .err(),
        Some(TlsError::CloseNotify)
    );
}

#[test]
/// Records that carry nothing upward are dropped however many come: RFC 8446 has a receiver drop
/// compatibility ChangeCipherSpec and allows zero-length application data as padding.
fn records_without_data_are_dropped_however_many_come() {
    let canceled = (ContentType::Alert, &[1, ALERT_USER_CANCELED][..]);
    let empty = (ContentType::ApplicationData, &[][..]);
    for nothing in [canceled, empty] {
        let mut records = vec![nothing; 1000];
        records.push((ContentType::ApplicationData, b"dns"));
        assert_eq!(
            test_tls13_connection().read_app(&mut encrypted_records(&records)),
            Ok(b"dns".to_vec())
        );
    }

    let finished = HandshakeMsg::new(HandshakeType::Finished, vec![1; 32]).encode();
    let mut wire = TlsRecord::new(ContentType::ChangeCipherSpec, vec![1])
        .encode()
        .repeat(1000);
    wire.extend_from_slice(&TlsRecord::new(ContentType::Handshake, finished).encode());
    assert!(PlainHsReader::new(true)
        .next(&mut std::io::Cursor::new(wire), &[HandshakeType::Finished])
        .is_ok());
}

#[test]
/// A client keeps only the newest ticket, and derives a PSK only for the one taken.
fn a_newer_ticket_replaces_the_one_before() {
    let mut conn = TlsConnection {
        resumption: Some(ClientResumption {
            server_name: "example.test".to_string(),
            hash: Hash::Sha256,
            suite: TLS_AES_128_GCM_SHA256,
            master: vec![7; 32],
        }),
        ..test_tls13_connection()
    };
    let ticket = |id: u8| {
        let body = crate::msg::NewSessionTicket {
            lifetime_secs: 60,
            age_add: 7,
            nonce: vec![id],
            ticket: vec![id],
            extensions: vec![],
        };
        HandshakeMsg::new(HandshakeType::NewSessionTicket, body.encode()).encode()
    };
    let tickets = [ticket(1), ticket(2)].concat();
    assert_eq!(
        conn.read_app(&mut encrypted_records(&[
            (ContentType::Handshake, &tickets),
            (ContentType::ApplicationData, b"dns"),
        ])),
        Ok(b"dns".to_vec())
    );
    let session = conn
        .take_session()
        .expect("티켓으로 세션을 만들지 않았습니다");
    assert_eq!(
        session.ticket,
        [2],
        "새 티켓이 앞 티켓을 대신하지 않았습니다"
    );
    assert_eq!(
        session.psk,
        crate::keyschedule::resumption_psk(Hash::Sha256, &[7; 32], &[2])
    );
    assert!(conn.take_session().is_none(), "꺼낸 세션이 남아 있습니다");
}

#[test]
fn invalid_protected_content_types_fail_closed() {
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(ContentType(0xff), b"x")])),
        Err(TlsError::UnexpectedMessage)
    );
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(ContentType::Handshake, b"")])),
        Err(TlsError::UnexpectedMessage)
    );
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(
            ContentType::Alert,
            &[1, 0, 1, 0]
        )])),
        Err(TlsError::Decode)
    );
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(ContentType::Alert, &[])])),
        Err(TlsError::UnexpectedMessage)
    );
}

#[test]
fn post_handshake_ticket_is_validated_across_records() {
    let ticket = crate::msg::NewSessionTicket {
        lifetime_secs: 60,
        age_add: 7,
        nonce: vec![1],
        ticket: vec![2, 3],
        extensions: vec![],
    };
    let encoded = HandshakeMsg::new(HandshakeType::NewSessionTicket, ticket.encode()).encode();
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[
            (ContentType::Handshake, &encoded[..3]),
            (ContentType::Handshake, &encoded[3..]),
            (ContentType::ApplicationData, b"dns"),
        ])),
        Ok(b"dns".to_vec())
    );

    let key_update = HandshakeMsg::new(HandshakeType::KeyUpdate, vec![2]).encode();
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(
            ContentType::Handshake,
            &key_update
        )])),
        Err(TlsError::IllegalParameter)
    );
    let long_key_update = HandshakeMsg::new(HandshakeType::KeyUpdate, vec![0, 0]).encode();
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(
            ContentType::Handshake,
            &long_key_update
        )])),
        Err(TlsError::Decode)
    );

    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[
            (
                ContentType::Handshake,
                &[HandshakeType::NewSessionTicket.0, 0, 0]
            ),
            (ContentType::ApplicationData, b"dns"),
        ])),
        Err(TlsError::UnexpectedMessage)
    );

    let valid_key_update = HandshakeMsg::new(HandshakeType::KeyUpdate, vec![0]).encode();
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[
            (ContentType::Handshake, &valid_key_update[..2]),
            (ContentType::Handshake, &valid_key_update[2..]),
        ])),
        Err(TlsError::UnexpectedMessage)
    );
    let mut coalesced = valid_key_update.clone();
    coalesced.extend_from_slice(&valid_key_update);
    assert_eq!(
        test_tls13_connection().read_app(&mut encrypted_records(&[(
            ContentType::Handshake,
            &coalesced
        )])),
        Err(TlsError::UnexpectedMessage)
    );
}

#[test]
/// After the handshake a server takes only KeyUpdate, and a client also NewSessionTicket. The
/// header of another message, or of a longer one, ends the read before the next record.
fn post_handshake_messages_are_refused_on_their_header() {
    let server = TlsConnection {
        is_client: false,
        ..test_tls13_connection()
    };
    for (mut conn, header, expected) in [
        (
            server,
            [HandshakeType::NewSessionTicket.0, 0, 0, 8],
            TlsError::UnexpectedMessage,
        ),
        (
            test_tls13_connection(),
            [HandshakeType::Certificate.0, 0x10, 0, 0],
            TlsError::UnexpectedMessage,
        ),
        (
            test_tls13_connection(),
            [HandshakeType::NewSessionTicket.0, 0x10, 0, 0],
            TlsError::Decode,
        ),
    ] {
        assert_eq!(
            conn.read_app(&mut encrypted_records(&[(ContentType::Handshake, &header)])),
            Err(expected),
            "클라이언트={}, 헤더={header:?}",
            conn.is_client
        );
    }
}

#[test]
/// A fatal alert from the peer gets no reply, and a dropped connection is not marked failed.
fn fatal_alert_ends_the_connection() {
    let mut conn = test_tls13_connection();
    let mut wire = encrypted_records(&[(ContentType(0xff), b"x")]);
    let received = wire.get_ref().len();
    assert_eq!(conn.read_app(&mut wire), Err(TlsError::UnexpectedMessage));
    let alert = read_record(&mut &wire.get_ref()[received..]).unwrap();
    assert_eq!(
        test_peer_crypto().open(alert),
        Ok((ContentType::Alert, vec![2, 10]))
    );
    assert_eq!(
        conn.write_app(&mut NoIo, b"dns"),
        Err(TlsError::UnexpectedMessage)
    );
    assert_eq!(
        conn.send_close_notify(&mut NoIo),
        Err(TlsError::UnexpectedMessage)
    );
    assert_eq!(conn.read_app(&mut NoIo), Err(TlsError::UnexpectedMessage));

    let mut conn = test_tls13_connection();
    let mut wire = encrypted_records(&[(ContentType::Alert, &[2, 40])]);
    let received = wire.get_ref().len();
    let peer_alert = TlsError::PeerAlert {
        level: 2,
        description: 40,
    };
    assert_eq!(conn.read_app(&mut wire), Err(peer_alert.clone()));
    assert_eq!(
        wire.get_ref().len(),
        received,
        "받은 치명 경고에 경고로 답했습니다"
    );
    assert_eq!(conn.write_app(&mut NoIo, b"dns"), Err(peer_alert));

    let mut conn = test_tls13_connection();
    assert_eq!(
        conn.read_app(&mut std::io::Cursor::new(Vec::new())),
        Err(TlsError::Eof)
    );
    let mut after = Vec::new();
    assert_eq!(conn.send_close_notify(&mut after), Ok(()));
    assert!(!after.is_empty(), "끊긴 연결을 실패 상태로 두었습니다");
}

#[test]
fn rejected_peer_certificate_sends_certificate_unknown() {
    let mut conn = test_tls13_connection();
    let mut wire = Vec::new();
    conn.reject_peer_certificate(&mut wire);
    let alert = read_record(&mut wire.as_slice()).unwrap();
    assert_eq!(
        test_peer_crypto().open(alert),
        Ok((ContentType::Alert, vec![2, 46]))
    );
    assert_eq!(
        conn.write_app(&mut NoIo, b"dns"),
        Err(TlsError::CertificateUnknown)
    );
    let mut again = Vec::new();
    conn.reject_peer_certificate(&mut again);
    assert!(again.is_empty(), "끝난 연결에 경고를 다시 보냈습니다");
}

#[test]
/// After a partial record, the peer would read the next record as its rest; a trailing
/// close_notify would show up as an authentication failure instead of a clean close.
fn unfinished_record_write_stops_later_writes() {
    /// Accepts a fixed number of bytes, then blocks.
    struct SendBuffer(usize);

    impl Write for SendBuffer {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            let taken = data.len().min(self.0);
            self.0 -= taken;
            Ok(taken)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut conn = test_tls13_connection();
    assert_eq!(
        conn.write_app(&mut SendBuffer(10), b"dns answer"),
        Err(TlsError::Io)
    );
    assert_eq!(conn.send_close_notify(&mut NoIo), Err(TlsError::Io));
    assert_eq!(conn.write_app(&mut NoIo, b"dns"), Err(TlsError::Io));

    let mut conn = test_tls13_connection();
    assert_eq!(
        conn.send_close_notify(&mut SendBuffer(3)),
        Err(TlsError::Io)
    );
    assert_eq!(conn.write_app(&mut NoIo, b"dns"), Err(TlsError::Io));
}

#[test]
fn application_writes_are_fragmented_to_tls_plaintext_limits() {
    let key = vec![0x33; 16];
    let iv = [0x44; 12];
    let mut connection = TlsConnection {
        read: RecordLayer::Tls13(RecordCrypto::new(crate::Aead::Aes128Gcm, key.clone(), iv)),
        write: RecordLayer::Tls13(RecordCrypto::new(crate::Aead::Aes128Gcm, key.clone(), iv)),
        version: TLS13,
        alpn: None,
        client_auth_identity: None,
        verified_chain: Vec::new(),
        is_client: false,
        post_handshake: HandshakeReader::new(),
        traffic: None,
        resumed: false,
        resumption: None,
        ticket: None,
        failed: None,
        answered_key_update: false,
    };
    let plaintext = vec![0x5a; MAX_FRAGMENT * 2 + 17];
    let mut wire = Vec::new();
    connection.write_app(&mut wire, &plaintext).unwrap();

    let mut receiver = RecordCrypto::new(crate::Aead::Aes128Gcm, key, iv);
    let mut decoded = Vec::new();
    let mut records = 0;
    while !wire.is_empty() {
        let (record, consumed) = TlsRecord::parse(&wire).unwrap().unwrap();
        let (content_type, fragment) = receiver.open(record).unwrap();
        assert_eq!(content_type, ContentType::ApplicationData);
        assert!(fragment.len() <= MAX_FRAGMENT);
        decoded.extend_from_slice(&fragment);
        wire.drain(..consumed);
        records += 1;
    }
    assert_eq!(decoded, plaintext);
    assert_eq!(records, 3);
}

#[test]
fn full_tls13_handshake_over_tcp() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = ck.cert.der().as_ref().to_vec();
    let key_der = ck.key_pair.serialize_der();
    let secret = p256::SecretKey::from_pkcs8_der(&key_der).unwrap();
    let signing = p256::ecdsa::SigningKey::from(secret);

    let server_cfg = ServerConfig {
        cert_chain: vec![cert_der],
        sign_scheme: ECDSA_SECP256R1_SHA256,
        sign: Arc::new(move |content| {
            use p256::ecdsa::{signature::Signer, Signature};
            let sig: Signature = signing.sign(content);
            sig.to_der().as_bytes().to_vec()
        }),
        alpn: vec![],
        client_ca: None,
        resumption: None,
        key_exchange: Default::default(),
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        let mut conn = server_handshake(&mut s, &server_cfg).expect("서버 핸드셰이크");
        let req = conn.read_app(&mut s).expect("요청 수신");
        assert_eq!(req, b"ping");
        conn.write_app(&mut s, b"pong").expect("응답 송신");
    });

    let mut c = deadline_connect(addr);
    let client_cfg = ClientConfig {
        server_name: "localhost".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        alpn: vec![],
        ..Default::default()
    };
    let mut conn = client_handshake(&mut c, &client_cfg).expect("클라 핸드셰이크");
    conn.write_app(&mut c, b"ping").unwrap();
    let resp = conn.read_app(&mut c).unwrap();
    assert_eq!(resp, b"pong");

    server.join().unwrap();
}

#[test]
fn tls13_key_update_rotates_both_directions() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let server_cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let mut socket = deadline_accept(&listener);
        let mut conn = server_handshake(&mut socket, &server_cfg).unwrap();
        conn.send_key_update(&mut socket, true).unwrap();
        conn.write_app(&mut socket, b"generation-one").unwrap();
        assert_eq!(conn.read_app(&mut socket).unwrap(), b"client-new-key");

        match &mut conn.write {
            RecordLayer::Tls13(crypto) => crypto.move_to_last_encryption_for_test(),
            RecordLayer::Tls12(_) => panic!("TLS 1.3을 협상해야 합니다"),
        }
        conn.write_app(&mut socket, b"generation-two").unwrap();
    });

    let mut socket = deadline_connect(addr);
    let client_cfg = ClientConfig {
        server_name: "localhost".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        ..Default::default()
    };
    let mut conn = client_handshake(&mut socket, &client_cfg).unwrap();
    assert_eq!(conn.read_app(&mut socket).unwrap(), b"generation-one");
    conn.write_app(&mut socket, b"client-new-key").unwrap();
    match &mut conn.read {
        RecordLayer::Tls13(crypto) => crypto.move_to_last_encryption_for_test(),
        RecordLayer::Tls12(_) => panic!("TLS 1.3을 협상해야 합니다"),
    }
    assert_eq!(conn.read_app(&mut socket).unwrap(), b"generation-two");
    server.join().unwrap();
}

#[test]
fn large_certificate_handshake_spans_tls13_records() {
    use rcgen::{CertificateParams, CustomExtension, KeyPair};

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 55_555, 1],
            vec![0xa5; MAX_FRAGMENT],
        ));
    let cert = params.self_signed(&key).unwrap();
    let cert_der = cert.der().to_vec();
    assert!(cert_der.len() > MAX_FRAGMENT);
    let server_cfg = ServerConfig::from_pkcs8(cert_der, &key.serialize_der()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut socket = deadline_accept(&listener);
        server_handshake(&mut socket, &server_cfg).expect("큰 인증서 서버 핸드셰이크");
    });

    let mut socket = deadline_connect(addr);
    let client_cfg = ClientConfig {
        server_name: "localhost".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        ..Default::default()
    };
    client_handshake(&mut socket, &client_cfg).expect("큰 인증서 클라이언트 핸드셰이크");
    server.join().unwrap();
}

#[test]
/// ML-DSA signs the certificates and CertificateVerify of both sides, and each side checks the
/// other's chain against an ML-DSA root of the same parameter set. TLS 1.2 defines no ML-DSA, so a
/// client offering only 1.2 is refused.
fn ml_dsa_certificates_serve_only_tls13() {
    fn handshakes<P: ParameterSet>(scheme: u16) {
        let ca_seed = [0x41; 32];
        let issuer = Some((ca_seed, "ca.test"));
        let (ca_der, _) = ml_dsa_cert::<P>(ca_seed, "ca.test", true, None);
        let (leaf_der, leaf_key) = ml_dsa_cert::<P>([0x42; 32], "dns.test", false, issuer);
        let (client_der, client_key) = ml_dsa_cert::<P>([0x43; 32], "client.test", false, issuer);
        let ca = || crate::trust::TrustStore::from_ders([ca_der.as_slice()]);
        let leaf = X509::parse(&leaf_der).unwrap();
        assert!(leaf
            .verify_signed_by(&X509::parse(&ca_der).unwrap())
            .is_ok());
        assert_eq!(
            leaf.verify_signed_by(&leaf),
            Err(TlsError::BadSignature),
            "다른 키로는 서명이 맞지 않아야 합니다"
        );

        let server_cfg = ServerConfig::from_pkcs8(leaf_der, &leaf_key).expect("ML-DSA 키");
        assert_eq!(server_cfg.sign_scheme, scheme);
        let mtls_cfg = ServerConfig::clone(&server_cfg).with_client_ca(ca());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            let mut conn = server_handshake(&mut s, &mtls_cfg).unwrap();
            assert!(
                conn.client_auth_identity().is_some(),
                "클라이언트 인증서를 확인해야 합니다"
            );
            assert_eq!(conn.read_app(&mut s).unwrap(), b"hi");
            conn.write_app(&mut s, b"ok").unwrap();
            server_handshake(&mut deadline_accept(&listener), &server_cfg).err()
        });
        let cfg = ClientConfig {
            server_name: "dns.test".into(),
            verify_name: true,
            roots: Some(ca()),
            client_cert: ClientCert::from_pkcs8(vec![client_der], &client_key),
            ..Default::default()
        };
        assert!(
            cfg.client_cert.is_some(),
            "ML-DSA 클라이언트 키를 읽어야 합니다"
        );
        let mut c = deadline_connect(addr);
        let mut conn = client_handshake(&mut c, &cfg).expect("ML-DSA 체인을 받아들여야 합니다");
        conn.write_app(&mut c, b"hi").unwrap();
        assert_eq!(conn.read_app(&mut c).unwrap(), b"ok");
        assert_eq!(
            client_handshake_force_tls12(&mut deadline_connect(addr), &cfg).err(),
            Some(TlsError::PeerAlert {
                level: 2,
                description: 40,
            }),
            "1.2 만 제안한 클라이언트는 거부해야 합니다"
        );
        assert_eq!(server.join().unwrap(), Some(TlsError::HandshakeFailure));
    }
    handshakes::<MlDsa44>(MLDSA44);
    handshakes::<MlDsa65>(MLDSA65);
    handshakes::<MlDsa87>(MLDSA87);
}

#[test]
fn full_tls12_handshake_over_tcp() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let server_cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);

        let mut conn = server_handshake(&mut s, &server_cfg).expect("서버 1.2 핸드셰이크");
        assert_eq!(conn.version(), TLS12);
        let req = conn.read_app(&mut s).expect("요청");
        assert_eq!(req, b"tls12-ping");
        conn.write_app(&mut s, b"tls12-pong").unwrap();
    });

    let mut c = deadline_connect(addr);
    let cfg = insecure_test_client("localhost");
    let mut conn = client_handshake_force_tls12(&mut c, &cfg).expect("클라 1.2 핸드셰이크");
    assert_eq!(conn.version(), TLS12);
    conn.write_app(&mut c, b"tls12-ping").unwrap();
    assert_eq!(conn.read_app(&mut c).unwrap(), b"tls12-pong");
    server.join().unwrap();
}
