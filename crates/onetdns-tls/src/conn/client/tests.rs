use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;

use onetdns_core::test_sockets::{deadline_accept, deadline_connect};
use p256::pkcs8::DecodePrivateKey;

use crate::aead::Aead;
use crate::config::{signer_from_pkcs8_der, InsecureVerifier, ServerConfig};
use crate::conn::io::{parse_exact_handshake, read_record};
use crate::conn::server::server_handshake;
use crate::conn::testing::{
    client_handshake_force_tls12, encrypted_records, valid_tls12_hellos, Scripted,
};
use crate::keyschedule::Hash;
use crate::record::{ContentType, TlsRecord};
use crate::testing::insecure_test_client;
use crate::tls12;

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
        validate_tls12_server_hello(&cfg, &ch, &changed)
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
        validate_tls12_server_hello(&cfg, &ch, &old_version),
        Err(TlsError::ProtocolVersion)
    );
    let mut unoffered_suite = sh;
    unoffered_suite.cipher_suite = TLS_AES_128_GCM_SHA256;
    assert_eq!(
        validate_tls12_server_hello(&cfg, &ch, &unoffered_suite),
        Err(TlsError::IllegalParameter)
    );
}

#[test]
fn tls12_rejects_noncanonical_ccs_finished_and_server_flight_order() {
    let valid_finished = HandshakeMsg::new(HandshakeType::Finished, vec![1; 12]).encode();
    assert!(parse_exact_handshake(&valid_finished).is_ok());
    assert_eq!(
        parse_exact_handshake(&valid_finished[..valid_finished.len() - 1]),
        Err(TlsError::Decode)
    );
    let mut trailing = valid_finished;
    trailing.push(0);
    assert_eq!(
        parse_exact_handshake(&trailing),
        Err(TlsError::UnexpectedMessage)
    );

    let valid_ccs = TlsRecord::new(ContentType::ChangeCipherSpec, vec![1]).encode();
    assert!(expect_ccs(&mut std::io::Cursor::new(valid_ccs)).is_ok());
    let invalid_ccs = TlsRecord::new(ContentType::ChangeCipherSpec, vec![1, 0]).encode();
    assert_eq!(
        expect_ccs(&mut std::io::Cursor::new(invalid_ccs)),
        Err(TlsError::UnexpectedMessage)
    );
    let alert_instead = TlsRecord::new(ContentType::Alert, vec![2, 40]).encode();
    assert_eq!(
        expect_ccs(&mut std::io::Cursor::new(alert_instead)),
        Err(TlsError::PeerAlert {
            level: 2,
            description: 40,
        })
    );

    let (cfg, ch, sh) = valid_tls12_hellos();
    let ch_bytes = ch.to_handshake().encode();
    let sh_msg = sh.to_handshake();
    let wrong_first = HandshakeMsg::new(
        HandshakeType::ServerKeyExchange,
        tls12::server_key_exchange(
            &tls12::ecdh_params(X25519, &[1; 32]),
            ECDSA_SECP256R1_SHA256,
            &[1],
        ),
    );
    let input = TlsRecord::new(ContentType::Handshake, wrong_first.encode()).encode();
    assert_eq!(
        client_handshake_tls12(
            &mut std::io::Cursor::new(input),
            &cfg,
            ch,
            ch_bytes,
            sh,
            sh_msg,
            PlainHsReader::new(false),
            &mut HandshakeWrite::Plain,
        )
        .map(|_| ()),
        Err(TlsError::UnexpectedMessage)
    );
}

#[test]
/// A 1.2 suite names the key its ServerKeyExchange is signed with; RFC 8422 counts Ed25519 as
/// ECDSA, and TLS 1.2 defines no ML-DSA. A scheme that fits goes on to the certificate, which no
/// root here signed.
fn tls12_server_key_exchange_is_signed_with_the_key_its_suite_names() {
    let leaf = rcgen::generate_simple_self_signed(vec!["dns.example".to_string()])
        .unwrap()
        .cert
        .der()
        .to_vec();
    let ecdsa = tls12::suites::ECDHE_ECDSA_AES128_GCM_SHA256;
    let rsa = tls12::suites::ECDHE_RSA_AES128_GCM_SHA256;
    for (suite, scheme, fits) in [
        (ecdsa, ECDSA_SECP256R1_SHA256, true),
        (ecdsa, ED25519, true),
        (ecdsa, RSA_PSS_RSAE_SHA256, false),
        (ecdsa, MLDSA44, false),
        (rsa, RSA_PSS_RSAE_SHA256, true),
        (rsa, ED25519, false),
        (rsa, MLDSA87, false),
    ] {
        let expected = if fits {
            TlsError::UnknownCa
        } else {
            TlsError::IllegalParameter
        };
        let (cfg, mut ch, mut sh) = valid_tls12_hellos();
        ch.extensions
            .retain(|e| e.ext_type != EXT_SIGNATURE_ALGORITHMS);
        ch.extensions.extend([
            Extension::signature_algorithms(&[scheme]),
            Extension::supported_groups(&[X25519]),
        ]);
        sh.cipher_suite = suite;
        let params = tls12::ecdh_params(X25519, &[1; 32]);
        let flight = [
            (
                HandshakeType::Certificate,
                tls12::certificate(&[leaf.clone()]),
            ),
            (
                HandshakeType::ServerKeyExchange,
                tls12::server_key_exchange(&params, scheme, &[1]),
            ),
            (HandshakeType::ServerHelloDone, Vec::new()),
        ]
        .map(|(msg_type, body)| HandshakeMsg::new(msg_type, body).encode())
        .concat();
        let ch_bytes = ch.to_handshake().encode();
        let sh_msg = sh.to_handshake();
        assert_eq!(
            client_handshake_tls12(
                &mut std::io::Cursor::new(TlsRecord::new(ContentType::Handshake, flight).encode()),
                &cfg,
                ch,
                ch_bytes,
                sh,
                sh_msg,
                PlainHsReader::new(false),
                &mut HandshakeWrite::Plain,
            )
            .err(),
            Some(expected),
            "스위트 {suite:#06x}, 서명 방식 {scheme:#06x}"
        );
    }
}

#[test]
/// The client has handshake keys after the ServerHello, so its alert is protected with them and
/// the server must decrypt it to read bad_certificate.
fn wrong_hostname_rejected() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = ck.cert.der().as_ref().to_vec();
    let key_der = ck.key_pair.serialize_der();
    let signing = p256::ecdsa::SigningKey::from(p256::SecretKey::from_pkcs8_der(&key_der).unwrap());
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
        server_handshake(&mut s, &server_cfg).err()
    });
    let mut c = Recorded {
        inner: deadline_connect(addr),
        written: Vec::new(),
    };
    let client_cfg = ClientConfig {
        server_name: "evil.example".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        alpn: vec![],
        ..Default::default()
    };

    assert_eq!(
        client_handshake(&mut c, &client_cfg).err(),
        Some(TlsError::BadCert)
    );
    assert_eq!(
        last_written_record(&c.written).content_type,
        ContentType::ApplicationData,
        "ServerHello 를 처리한 뒤의 경고를 평문으로 보냈습니다"
    );
    // Closing with unread server data sends RST, which can drop the connection before the
    // server reads the alert; close after the server ends.
    assert_eq!(
        server.join().unwrap(),
        Some(TlsError::PeerAlert {
            level: 2,
            description: 42,
        })
    );
    drop(c);
}

#[test]
fn handshake_verifies_chain_to_trust_store() {
    use crate::trust::TrustStore;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = ca_cert.der().to_vec();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec!["dns.example".to_string()]).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    let leaf_der = leaf_cert.der().to_vec();
    let leaf_key_der = leaf_key.serialize_der();

    let make_server = || {
        let (scheme, sign) = signer_from_pkcs8_der(&leaf_key_der).unwrap();
        ServerConfig {
            cert_chain: vec![leaf_der.clone()],
            sign_scheme: scheme,
            sign,
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            client_ca: None,
            resumption: None,
            key_exchange: Default::default(),
        }
    };

    {
        let server_cfg = make_server();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            if let Ok(mut conn) = server_handshake(&mut s, &server_cfg) {
                if let Ok(req) = conn.read_app(&mut s) {
                    assert_eq!(req, b"hi");
                    let _ = conn.write_app(&mut s, b"ok");
                }
            }
        });
        let mut c = deadline_connect(addr);
        let cfg = ClientConfig {
            server_name: "dns.example".into(),
            verify_name: true,
            roots: Some(TrustStore::from_ders([ca_der.as_slice()])),
            alpn: vec![b"h2".to_vec()],
            ..Default::default()
        };
        let mut conn = client_handshake(&mut c, &cfg).expect("체인 검증 성공해야");

        assert_eq!(conn.alpn(), Some(b"h2".as_slice()));
        conn.write_app(&mut c, b"hi").unwrap();
        assert_eq!(conn.read_app(&mut c).unwrap(), b"ok");
        server.join().unwrap();
    }

    {
        let server_cfg = make_server();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            let _ = server_handshake(&mut s, &server_cfg);
        });

        let other_key = KeyPair::generate().unwrap();
        let mut other_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        other_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        other_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Other Test Root");
        let other_ca = other_params.self_signed(&other_key).unwrap();

        let mut c = deadline_connect(addr);
        let cfg = ClientConfig {
            server_name: "dns.example".into(),
            verify_name: true,
            roots: Some(TrustStore::from_ders([other_ca.der().as_ref()])),
            alpn: vec![],
            ..Default::default()
        };
        assert_eq!(
            client_handshake(&mut c, &cfg).err(),
            Some(TlsError::UnknownCa),
            "모르는 CA 가 발급한 체인은 unknown_ca 로 거부해야 한다"
        );
        drop(c);
        let _ = server.join();
    }
}

#[test]
/// A leaf issued by the root, followed by a fake root with the same name, still yields a
/// verified path ending at the stored root, in 1.3 and 1.2.
fn verified_chain_ends_at_the_stored_root_not_a_presented_impostor() {
    use crate::trust::TrustStore;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = ca_cert.der().to_vec();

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
    let leaf_key_der = leaf_key.serialize_der();

    let ca = X509::parse(&ca_der).unwrap();
    let impostor = X509::parse(&impostor_der).unwrap();
    assert_eq!(
        impostor.subject_raw, ca.subject_raw,
        "가짜 루트는 진짜 루트와 이름이 같아야 시험이 성립한다"
    );
    let expected = vec![X509::parse(&leaf_der).unwrap().cert_sha256, ca.cert_sha256];

    for force_tls12 in [false, true] {
        let (scheme, sign) = signer_from_pkcs8_der(&leaf_key_der).unwrap();
        let server_cfg = ServerConfig {
            cert_chain: vec![leaf_der.clone(), impostor_der.clone()],
            sign_scheme: scheme,
            sign,
            alpn: vec![],
            client_ca: None,
            resumption: None,
            key_exchange: Default::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            let _ = server_handshake(&mut s, &server_cfg);
        });
        let mut c = deadline_connect(addr);
        let cfg = ClientConfig {
            server_name: "dns.example".into(),
            verify_name: true,
            roots: Some(TrustStore::from_ders([ca_der.as_slice()])),
            alpn: vec![],
            ..Default::default()
        };
        let conn = if force_tls12 {
            client_handshake_force_tls12(&mut c, &cfg)
        } else {
            client_handshake(&mut c, &cfg)
        }
        .expect("리프가 진짜 루트에 바로 닿으므로 핸드셰이크는 성공해야 한다");

        let path: Vec<[u8; 32]> = conn
            .verified_chain()
            .iter()
            .map(|cert| cert.cert_sha256)
            .collect();
        assert_eq!(
            path, expected,
            "1.2 강제 여부 {force_tls12}: 발급자 자리에는 이쪽 저장소의 루트가 와야 한다"
        );
        drop(c);
        let _ = server.join();
    }
}

/// Keeps the bytes this side wrote.
struct Recorded<S> {
    inner: S,
    written: Vec<u8>,
}

impl<S: Read> Read for Recorded<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<S: Write> Write for Recorded<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn last_written_record(mut wire: &[u8]) -> TlsRecord {
    let mut last = None;
    while !wire.is_empty() {
        last = Some(read_record(&mut wire).unwrap());
    }
    last.expect("쓴 레코드가 없습니다")
}

#[test]
/// Servers that enforce RFC 6066 strictly drop the handshake on an address in SNI.
fn client_hello_names_only_host_names() {
    let kx = KeyExchange::from_seed(X25519, &[0x31; 32]).unwrap();
    let sni = |server_name: &str| {
        build_client_hello(
            &insecure_test_client(server_name),
            std::slice::from_ref(&kx),
            None,
            None,
        )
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
/// The client checks after ServerHello and HelloRetryRequest, both sides after the peer's
/// Finished.
fn handshake_messages_before_a_key_change_end_at_a_record_boundary() {
    let finished = HandshakeMsg::new(HandshakeType::Finished, vec![7; 32]).encode();
    let secret = vec![0x42; Hash::Sha256.len()];
    let (key, iv) = traffic_keys(Hash::Sha256, &secret, 16);
    let read = |wire: &mut std::io::Cursor<Vec<u8>>| {
        let mut crypto = RecordCrypto::new(Aead::Aes128Gcm, key.clone(), iv12(iv.clone()));
        EncReader::new()
            .next_at_boundary(wire, &mut crypto, &[HandshakeType::Finished])
            .map(|message| message.msg_type)
    };
    assert_eq!(
        read(&mut encrypted_records(&[(
            ContentType::Handshake,
            &finished
        )])),
        Ok(HandshakeType::Finished)
    );
    let trailing = [finished.as_slice(), &[20, 0]].concat();
    assert_eq!(
        read(&mut encrypted_records(&[(
            ContentType::Handshake,
            &trailing
        )])),
        Err(TlsError::UnexpectedMessage),
        "Finished 뒤에 남은 바이트"
    );

    let server_hello = |random: [u8; 32], key_share: Extension| ServerHello {
        legacy_version: TLS12,
        random,
        session_id_echo: Vec::new(),
        cipher_suite: TLS_AES_128_GCM_SHA256,
        extensions: vec![Extension::supported_versions_server(TLS13), key_share],
    };
    for (case, reply) in [
        (
            "ServerHello",
            server_hello([5; 32], Extension::key_share_server(X25519, &[9; 32])),
        ),
        (
            "HelloRetryRequest",
            server_hello(crate::msg::HRR_RANDOM, Extension::key_share_hrr(SECP256R1)),
        ),
    ] {
        let fragment = [reply.to_handshake().encode(), vec![20, 0]].concat();
        let mut stream = Scripted {
            input: std::io::Cursor::new(TlsRecord::new(ContentType::Handshake, fragment).encode()),
            output: Vec::new(),
        };
        assert_eq!(
            client_handshake(&mut stream, &insecure_test_client("localhost")).err(),
            Some(TlsError::UnexpectedMessage),
            "{case} 뒤에 남은 바이트"
        );
    }
}

#[test]
/// A dropped connection has nowhere to send, and nothing more goes out after a fatal alert.
fn handshake_does_not_answer_eof_io_or_peer_alerts() {
    let cfg = insecure_test_client("localhost");
    for (input, expected) in [
        (Vec::new(), TlsError::Eof),
        (
            vec![22, 3, 3, 0, 10, 2],
            TlsError::Io(std::io::ErrorKind::UnexpectedEof),
        ),
        (
            vec![21, 3, 3, 0, 2, 2, 40],
            TlsError::PeerAlert {
                level: 2,
                description: 40,
            },
        ),
    ] {
        let mut stream = Scripted {
            input: std::io::Cursor::new(input),
            output: Vec::new(),
        };
        assert_eq!(
            client_handshake(&mut stream, &cfg).err(),
            Some(expected.clone())
        );
        let mut written = stream.output.as_slice();
        assert!(!written.is_empty(), "ClientHello 를 보내지 않았습니다");
        while !written.is_empty() {
            let record = read_record(&mut written).unwrap();
            assert_eq!(
                record.content_type,
                ContentType::Handshake,
                "{expected:?} 에 경고로 답했습니다"
            );
        }
    }
}

#[test]
/// Every signature is valid and the key type matches, so only the scheme check refuses them.
fn tcp_client_accepts_only_certificate_verify_schemes_rfc_8446_allows() {
    let (certificate, key) = crate::cert::rsa_test_certificate("localhost");
    for (scheme, expected) in [
        (RSA_PSS_RSAE_SHA256, None),
        (RSA_PKCS1_SHA256, Some(TlsError::IllegalParameter)),
        (RSA_PSS_RSAE_SHA512, Some(TlsError::IllegalParameter)),
    ] {
        let server_cfg = ServerConfig {
            cert_chain: vec![certificate.clone()],
            sign_scheme: scheme,
            sign: crate::cert::rsa_test_signer(key.clone(), scheme),
            alpn: Vec::new(),
            client_ca: None,
            resumption: None,
            key_exchange: Default::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            server_handshake(&mut s, &server_cfg).err()
        });
        let mut c = deadline_connect(addr);
        assert_eq!(
            client_handshake(&mut c, &insecure_test_client("localhost")).err(),
            expected,
            "서명 방식 {scheme:#06x}"
        );
        let peer_alert = expected.map(|_| TlsError::PeerAlert {
            level: 2,
            description: 47,
        });
        // The client fails before reading the server Finished; closing now would send RST
        // before the server reads the alert, so close after the server ends.
        assert_eq!(
            server.join().unwrap(),
            peer_alert,
            "서명 방식 {scheme:#06x}"
        );
        drop(c);
    }
}

#[test]
/// Another group means one share for that group; a cookie alone keeps the first share and adds
/// the cookie. The server closes after the second hello.
fn tcp_client_follows_retry_requests_for_another_group_or_a_cookie() {
    for retry in [
        Extension::key_share_hrr(SECP256R1),
        Extension::cookie(b"retry-cookie"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let request = retry.clone();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            let hello = [HandshakeType::ClientHello];
            let first = PlainHsReader::new(false)
                .next_at_boundary(&mut s, &hello)
                .unwrap();
            let first = ClientHello::from_handshake(&first).unwrap();
            let hrr = ServerHello {
                legacy_version: TLS12,
                random: crate::msg::HRR_RANDOM,
                session_id_echo: first.session_id.clone(),
                cipher_suite: TLS_AES_128_GCM_SHA256,
                extensions: vec![Extension::supported_versions_server(TLS13), request],
            };
            write_record(
                &mut s,
                &TlsRecord::new(ContentType::Handshake, hrr.to_handshake().encode()),
            )
            .unwrap();
            let second = PlainHsReader::new(true)
                .next_at_boundary(&mut s, &hello)
                .unwrap();
            (first, ClientHello::from_handshake(&second).unwrap())
        });
        let mut c = deadline_connect(addr);
        let result = client_handshake(&mut c, &insecure_test_client("localhost"));
        let (first, second) = server.join().unwrap();
        assert!(result.is_err(), "서버가 두 번째 ClientHello 뒤에 닫았다");
        assert!(second.is_valid_retry_of(&first));

        let shares = |hello: &ClientHello| {
            hello
                .ext(EXT_KEY_SHARE)
                .and_then(Extension::as_key_share_client)
                .unwrap()
        };
        let cookie = second.ext(EXT_COOKIE).and_then(Extension::as_cookie);
        if retry.ext_type == EXT_KEY_SHARE {
            let [(group, public)] = shares(&second).try_into().unwrap();
            assert_eq!(group, SECP256R1);
            assert_eq!(
                (public.len(), public[0]),
                (65, 4),
                "P-256 키 공유는 압축하지 않은 점이다"
            );
            assert_eq!(cookie, None);
        } else {
            assert_eq!(
                shares(&second),
                shares(&first),
                "쿠키만 담은 요청에는 첫 키 공유를 그대로 보낸다"
            );
            assert_eq!(cookie, Some(b"retry-cookie".to_vec()));
        }
    }
}

#[test]
fn handshake_by_address_completes_without_sni() {
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let server_cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        let mut conn = server_handshake(&mut s, &server_cfg).unwrap();
        let req = conn.read_app(&mut s).unwrap();
        conn.write_app(&mut s, &req).unwrap();
    });
    let mut c = deadline_connect(addr);
    let mut conn = client_handshake(&mut c, &insecure_test_client("127.0.0.1")).unwrap();
    conn.write_app(&mut c, b"by address").unwrap();
    assert_eq!(conn.read_app(&mut c).unwrap(), b"by address");
    server.join().unwrap();
}

#[test]
fn tls12_chain_verification_and_alpn() {
    use crate::trust::TrustStore;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = ca_cert.der().to_vec();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec!["dns.example".to_string()]).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    let leaf_der = leaf_cert.der().to_vec();
    let leaf_key_der = leaf_key.serialize_der();

    let (scheme, sign) = signer_from_pkcs8_der(&leaf_key_der).unwrap();
    let server_cfg = ServerConfig {
        cert_chain: vec![leaf_der],
        sign_scheme: scheme,
        sign,
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        client_ca: None,
        resumption: None,
        key_exchange: Default::default(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        let mut conn = server_handshake(&mut s, &server_cfg).expect("서버 1.2");
        let req = conn.read_app(&mut s).unwrap();
        conn.write_app(&mut s, &req).unwrap();
    });
    let mut c = deadline_connect(addr);
    let cfg = ClientConfig {
        server_name: "dns.example".into(),
        verify_name: true,
        roots: Some(TrustStore::from_ders([ca_der.as_slice()])),
        alpn: vec![b"h2".to_vec()],
        ..Default::default()
    };
    let mut conn = client_handshake_force_tls12(&mut c, &cfg).expect("체인 검증 1.2");
    assert_eq!(conn.version(), TLS12);

    assert_eq!(conn.alpn(), Some(b"h2".as_slice()));
    conn.write_app(&mut c, b"hi-1.2").unwrap();
    assert_eq!(conn.read_app(&mut c).unwrap(), b"hi-1.2");
    server.join().unwrap();
}

#[test]
/// A 1.2 client sends plaintext until its ChangeCipherSpec; a protected alert would be
/// unreadable to the server.
fn tls12_wrong_hostname_rejected() {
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
        server_handshake(&mut s, &server_cfg).err()
    });
    let mut c = Recorded {
        inner: deadline_connect(addr),
        written: Vec::new(),
    };
    let cfg = ClientConfig {
        server_name: "evil.example".into(),
        verify_name: true,
        ..Default::default()
    };

    assert_eq!(
        client_handshake_force_tls12(&mut c, &cfg).err(),
        Some(TlsError::BadCert)
    );
    let alert = last_written_record(&c.written);
    assert_eq!(alert.content_type, ContentType::Alert);
    assert_eq!(alert.fragment, [2, 42]);
    // Closing with unread server data sends RST, which can drop the connection before the
    // server reads the alert; close after the server ends.
    assert_eq!(
        server.join().unwrap(),
        Some(TlsError::PeerAlert {
            level: 2,
            description: 42,
        })
    );
    drop(c);
}

#[test]
fn normal_client_still_prefers_tls13() {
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
        let mut conn = server_handshake(&mut s, &server_cfg).unwrap();
        assert_eq!(conn.version(), TLS13);
        let req = conn.read_app(&mut s).unwrap();
        conn.write_app(&mut s, &req).unwrap();
    });
    let mut c = deadline_connect(addr);
    let cfg = insecure_test_client("localhost");
    let mut conn = client_handshake(&mut c, &cfg).unwrap();
    assert_eq!(conn.version(), TLS13);
    conn.write_app(&mut c, b"x").unwrap();
    assert_eq!(conn.read_app(&mut c).unwrap(), b"x");
    server.join().unwrap();
}

#[test]
fn a_client_requiring_a_hybrid_offers_and_takes_nothing_else() {
    let prefer = insecure_test_client("localhost");
    let require = ClientConfig {
        key_exchange: crate::negotiate::KeyExchangePolicy::RequireHybrid,
        ..insecure_test_client("localhost")
    };
    let hello = |cfg: &ClientConfig| {
        let shares = client_key_shares(true, cfg.key_exchange).unwrap();
        build_client_hello(cfg, &shares, None, None)
    };
    let first = hello(&require);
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
            random: crate::msg::HRR_RANDOM,
            session_id_echo: hello.session_id.clone(),
            cipher_suite: TLS_AES_128_GCM_SHA256,
            extensions: vec![
                Extension::supported_versions_server(TLS13),
                Extension::key_share_hrr(SECP256R1),
            ],
        }
        .validate_retry_request(hello)
    };
    assert_eq!(retry(&hello(&prefer)), Ok(Some(SECP256R1)));
    assert_eq!(
        retry(&first),
        Err(TlsError::IllegalParameter),
        "고전 그룹을 요청하는 HelloRetryRequest 는 받지 않는다"
    );

    let (_, _, tls12_reply) = valid_tls12_hellos();
    let answered = |cfg: &ClientConfig| {
        let reply = TlsRecord::new(ContentType::Handshake, tls12_reply.to_handshake().encode());
        let mut stream = Scripted {
            input: std::io::Cursor::new(reply.encode()),
            output: Vec::new(),
        };
        client_handshake(&mut stream, cfg).err()
    };
    assert_ne!(answered(&prefer), Some(TlsError::ProtocolVersion));
    assert_eq!(
        answered(&require),
        Some(TlsError::ProtocolVersion),
        "TLS 1.2 ServerHello 는 받지 않는다"
    );
}
