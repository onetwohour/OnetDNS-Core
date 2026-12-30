use super::*;
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;

use onetdns_core::test_sockets::{deadline_accept, deadline_connect};
use p256::pkcs8::DecodePrivateKey;

use crate::config::{InsecureVerifier, ServerResumption};
use crate::conn::client::{build_client_hello, client_handshake};
use crate::conn::io::parse_exact_handshake;
use crate::conn::server::server_handshake;
use crate::conn::testing::{first_server_hello, withdraw_signature_scheme};
use crate::kx::KeyExchange;
use crate::negotiate::KeyExchangePolicy;
use crate::testing::insecure_test_client;

#[test]
fn blocking_tls13_hrr_resumption_skips_certificate_flight() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key_der = ck.key_pair.serialize_der();
    let signing = p256::ecdsa::SigningKey::from(p256::SecretKey::from_pkcs8_der(&key_der).unwrap());
    let signatures = Arc::new(AtomicUsize::new(0));
    let sign_counter = Arc::clone(&signatures);
    let ticketer = Arc::new(crate::session::Ticketer::from_key([0x5a; 32]));
    let now = onetdns_core::unix_now_ms();
    let psk = vec![0x33; Hash::Sha256.len()];
    let age_add = 0x1020_3040;
    let lifetime_secs = 60;
    let ticket = ticketer
        .seal(&crate::session::ResumptionState {
            server_name: Some("localhost".to_string()),
            suite: TLS_AES_128_GCM_SHA256,
            psk: psk.clone(),
            alpn: None,
            issued_ms: now,
            age_add,
            lifetime_secs,
            max_early_data: 0,
        })
        .unwrap();
    let server_cfg = ServerConfig {
        cert_chain: vec![ck.cert.der().as_ref().to_vec()],
        sign_scheme: ECDSA_SECP256R1_SHA256,
        sign: Arc::new(move |content| {
            use p256::ecdsa::{signature::Signer, Signature};
            sign_counter.fetch_add(1, Ordering::Relaxed);
            let signature: Signature = signing.sign(content);
            signature.to_der().as_bytes().to_vec()
        }),
        alpn: vec![],
        client_ca: None,
        resumption: Some(ServerResumption {
            ticketer,
            lifetime_secs,
            max_early_data: 0,
        }),
        key_exchange: Default::default(),
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut socket = deadline_accept(&listener);
        let mut conn = server_handshake(&mut socket, &server_cfg).unwrap();
        assert_eq!(conn.read_app(&mut socket).unwrap(), b"resume");
        conn.write_app(&mut socket, b"ok").unwrap();
    });

    let mut socket = deadline_connect(addr);
    let client_cfg = ClientConfig {
        server_name: "localhost".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        session: Some(crate::session::TlsSession {
            server_name: "localhost".to_string(),
            suite: TLS_AES_128_GCM_SHA256,
            psk,
            ticket,
            lifetime_secs,
            age_add,
            max_early_data: 0,
            alpn: None,
            server_transport_params: vec![],
            obtained_at_ms: now,
        }),
        send_key_share: false,
        ..Default::default()
    };
    let mut conn = client_handshake(&mut socket, &client_cfg).unwrap();
    conn.write_app(&mut socket, b"resume").unwrap();
    assert_eq!(conn.read_app(&mut socket).unwrap(), b"ok");
    server.join().unwrap();
    assert_eq!(signatures.load(Ordering::Relaxed), 0);
}

#[test]
fn blocking_tls13_ticket_issue_and_resume_roundtrip() {
    resume_roundtrip(KeyExchangePolicy::PreferHybrid);
    resume_roundtrip(KeyExchangePolicy::RequireHybrid);
}

fn resume_roundtrip(policy: KeyExchangePolicy) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let mut server_cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap()
    .with_key_exchange(policy);
    server_cfg.resumption = Some(ServerResumption {
        ticketer: Arc::new(crate::session::Ticketer::from_key([0x6b; 32])),
        lifetime_secs: 120,
        max_early_data: 0,
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for (expected_resumed, request, response) in [
            (false, &b"first"[..], &b"one"[..]),
            (true, &b"second"[..], &b"two"[..]),
        ] {
            let mut socket = deadline_accept(&listener);
            let mut conn = server_handshake(&mut socket, &server_cfg).unwrap();
            assert_eq!(conn.is_resumed(), expected_resumed);
            assert_eq!(conn.read_app(&mut socket).unwrap(), request);
            conn.write_app(&mut socket, response).unwrap();
        }
    });

    let base_client = || ClientConfig {
        server_name: "localhost".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        key_exchange: policy,
        ..Default::default()
    };

    let mut first_socket = deadline_connect(addr);
    let mut first = client_handshake(&mut first_socket, &base_client()).unwrap();
    assert!(!first.is_resumed());
    first.write_app(&mut first_socket, b"first").unwrap();
    assert_eq!(first.read_app(&mut first_socket).unwrap(), b"one");
    let session = first.take_session();
    assert!(session.is_some());

    let mut second_cfg = base_client();
    second_cfg.session = session;
    let mut second_socket = deadline_connect(addr);
    let mut second = client_handshake(&mut second_socket, &second_cfg).unwrap();
    assert!(second.is_resumed());
    second.write_app(&mut second_socket, b"second").unwrap();
    assert_eq!(second.read_app(&mut second_socket).unwrap(), b"two");
    assert!(second.take_session().is_some());
    server.join().unwrap();
}

#[test]
fn blocking_tls13_ticket_is_bound_to_server_name() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let ticketer = Arc::new(crate::session::Ticketer::from_key([0x7c; 32]));
    let now = onetdns_core::unix_now_ms();
    let psk = vec![0x44; Hash::Sha256.len()];
    let ticket = ticketer
        .seal(&crate::session::ResumptionState {
            server_name: Some("other.example".to_string()),
            suite: TLS_AES_128_GCM_SHA256,
            psk: psk.clone(),
            alpn: None,
            issued_ms: now,
            age_add: 9,
            lifetime_secs: 60,
            max_early_data: 0,
        })
        .unwrap();
    let server_cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap()
    .with_resumption(ServerResumption {
        ticketer,
        lifetime_secs: 60,
        max_early_data: 0,
    });
    let client_cfg = ClientConfig {
        server_name: "localhost".to_string(),
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        session: Some(crate::session::TlsSession {
            server_name: "localhost".to_string(),
            suite: TLS_AES_128_GCM_SHA256,
            psk,
            ticket,
            lifetime_secs: 60,
            age_add: 9,
            max_early_data: 0,
            alpn: None,
            server_transport_params: Vec::new(),
            obtained_at_ms: now,
        }),
        ..Default::default()
    };
    let kx = KeyExchange::from_seed(X25519, &[0x21; 32]).unwrap();
    let session = fresh_client_session(&client_cfg);
    let hello = build_client_hello(&client_cfg, std::slice::from_ref(&kx), None, session);
    let wire = encode_client_hello(&hello, session, &[]).unwrap();
    let message = parse_exact_handshake(&wire).unwrap();
    let parsed = ClientHello::from_handshake(&message).unwrap();
    assert!(
        accept_client_psk(&server_cfg, &parsed, &message, Hash::Sha256, &None, &[])
            .unwrap()
            .is_none()
    );

    let correct_psk = vec![0x55; Hash::Sha256.len()];
    let matching_ticket = server_cfg
        .resumption
        .as_ref()
        .unwrap()
        .ticketer
        .seal(&crate::session::ResumptionState {
            server_name: Some("localhost".to_string()),
            suite: TLS_AES_128_GCM_SHA256,
            psk: correct_psk,
            alpn: None,
            issued_ms: now,
            age_add: 10,
            lifetime_secs: 60,
            max_early_data: 0,
        })
        .unwrap();
    let mut forged_cfg = client_cfg;
    forged_cfg.session = Some(crate::session::TlsSession {
        server_name: "localhost".to_string(),
        suite: TLS_AES_128_GCM_SHA256,
        psk: vec![0x56; Hash::Sha256.len()],
        ticket: matching_ticket,
        lifetime_secs: 60,
        age_add: 10,
        max_early_data: 0,
        alpn: None,
        server_transport_params: Vec::new(),
        obtained_at_ms: now,
    });
    let session = fresh_client_session(&forged_cfg);
    let hello = build_client_hello(&forged_cfg, std::slice::from_ref(&kx), None, session);
    let wire = encode_client_hello(&hello, session, &[]).unwrap();
    let message = parse_exact_handshake(&wire).unwrap();
    let parsed = ClientHello::from_handshake(&message).unwrap();
    assert!(matches!(
        accept_client_psk(&server_cfg, &parsed, &message, Hash::Sha256, &None, &[]),
        Err(TlsError::BadSignature)
    ));
}

#[test]
/// A client whose clock puts the ticket a minute younger than the server does still resumes.
fn only_the_lifetime_retires_a_ticket() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let ticketer = Arc::new(crate::session::Ticketer::from_key([0x6b; 32]));
    let server_cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap()
    .with_resumption(ServerResumption {
        ticketer: ticketer.clone(),
        lifetime_secs: 120,
        max_early_data: 0,
    });
    let kx = KeyExchange::from_seed(X25519, &[0x22; 32]).unwrap();
    let now = onetdns_core::unix_now_ms();
    let resumes = |issued_ms: u64| {
        let psk = vec![0x66; Hash::Sha256.len()];
        let ticket = ticketer
            .seal(&crate::session::ResumptionState {
                server_name: Some("localhost".to_string()),
                suite: TLS_AES_128_GCM_SHA256,
                psk: psk.clone(),
                alpn: None,
                issued_ms,
                age_add: 11,
                lifetime_secs: 120,
                max_early_data: 0,
            })
            .unwrap();
        let client_cfg = ClientConfig {
            server_name: "localhost".to_string(),
            roots: None,
            insecure_verifier: Some(
                InsecureVerifier::dangerously_disable_certificate_verification(),
            ),
            session: Some(crate::session::TlsSession {
                server_name: "localhost".to_string(),
                suite: TLS_AES_128_GCM_SHA256,
                psk,
                ticket,
                lifetime_secs: 120,
                age_add: 11,
                max_early_data: 0,
                alpn: None,
                server_transport_params: Vec::new(),
                obtained_at_ms: now,
            }),
            ..Default::default()
        };
        let session = fresh_client_session(&client_cfg);
        let hello = build_client_hello(&client_cfg, std::slice::from_ref(&kx), None, session);
        let wire = encode_client_hello(&hello, session, &[]).unwrap();
        let message = parse_exact_handshake(&wire).unwrap();
        let parsed = ClientHello::from_handshake(&message).unwrap();
        accept_client_psk(&server_cfg, &parsed, &message, Hash::Sha256, &None, &[])
            .unwrap()
            .is_some()
    };
    assert!(
        resumes(now - 60_000),
        "클라이언트 시계가 다르다고 수명 안의 티켓을 거절했습니다"
    );
    assert!(!resumes(now - 121_000), "수명이 지난 티켓으로 재개했습니다");
}

#[test]
/// A resumption does not sign with the certificate. An empty key share can still finish as a
/// resumption, so a retry must be requested.
fn resumption_does_not_need_the_certificate_signature_scheme() {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let ticketer = Arc::new(crate::session::Ticketer::from_key([0x5b; 32]));
    let now = onetdns_core::unix_now_ms();
    let psk = vec![0x33; Hash::Sha256.len()];
    let age_add = 0x1020_3040;
    let lifetime_secs = 60;
    let ticket = ticketer
        .seal(&crate::session::ResumptionState {
            server_name: Some("localhost".to_string()),
            suite: TLS_AES_128_GCM_SHA256,
            psk: psk.clone(),
            alpn: None,
            issued_ms: now,
            age_add,
            lifetime_secs,
            max_early_data: 0,
        })
        .unwrap();
    let mut cfg = ServerConfig::from_pkcs8(
        ck.cert.der().as_ref().to_vec(),
        &ck.key_pair.serialize_der(),
    )
    .unwrap();
    cfg.resumption = Some(ServerResumption {
        ticketer,
        lifetime_secs,
        max_early_data: 0,
    });
    let session = crate::session::TlsSession {
        server_name: "localhost".to_string(),
        suite: TLS_AES_128_GCM_SHA256,
        psk,
        ticket,
        lifetime_secs,
        age_add,
        max_early_data: 0,
        alpn: None,
        server_transport_params: vec![],
        obtained_at_ms: now,
    };
    let kx = KeyExchange::from_seed(X25519, &[0x32; 32]).unwrap();
    let mut hello = build_client_hello(
        &insecure_test_client("localhost"),
        std::slice::from_ref(&kx),
        None,
        Some(&session),
    );
    withdraw_signature_scheme(&mut hello, cfg.sign_scheme);
    let wire = encode_client_hello(&hello, Some(&session), &[]).unwrap();
    let reply =
        first_server_hello(&cfg, wire).expect("세션을 재개하는 ClientHello 에는 답해야 한다");
    assert!(
        reply.ext(EXT_PRE_SHARED_KEY).is_some(),
        "티켓을 받아들여 재개로 답해야 한다"
    );

    hello
        .extensions
        .iter_mut()
        .find(|extension| extension.ext_type == EXT_KEY_SHARE)
        .unwrap()
        .data = vec![0, 0];
    let wire = encode_client_hello(&hello, Some(&session), &[]).unwrap();
    let retry =
        first_server_hello(&cfg, wire).expect("재개를 제안했으면 다시 시도를 요청해야 한다");
    assert_eq!(retry.random, crate::msg::HRR_RANDOM);
}

#[test]
/// The server picks its preferred suite, so a ChaCha20 ticket resumes as AES-128.
fn tcp_resumption_needs_only_the_same_hash() {
    for (ticket_suite, resumed) in [
        (TLS_CHACHA20_POLY1305_SHA256, true),
        (TLS_AES_256_GCM_SHA384, false),
    ] {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let ticketer = Arc::new(crate::session::Ticketer::from_key([0x5b; 32]));
        let now = onetdns_core::unix_now_ms();
        let (hash, _) = suite_params(ticket_suite).unwrap();
        let psk = vec![0x33; hash.len()];
        let age_add = 0x1020_3040;
        let lifetime_secs = 60;
        let ticket = ticketer
            .seal(&crate::session::ResumptionState {
                server_name: Some("localhost".to_string()),
                suite: ticket_suite,
                psk: psk.clone(),
                alpn: None,
                issued_ms: now,
                age_add,
                lifetime_secs,
                max_early_data: 0,
            })
            .unwrap();
        let server_cfg = ServerConfig {
            resumption: Some(ServerResumption {
                ticketer,
                lifetime_secs,
                max_early_data: 0,
            }),
            ..ServerConfig::from_pkcs8(
                ck.cert.der().as_ref().to_vec(),
                &ck.key_pair.serialize_der(),
            )
            .unwrap()
        };
        let client_cfg = ClientConfig {
            session: Some(crate::session::TlsSession {
                server_name: "localhost".to_string(),
                suite: ticket_suite,
                psk,
                ticket,
                lifetime_secs,
                age_add,
                max_early_data: 0,
                alpn: None,
                server_transport_params: vec![],
                obtained_at_ms: now,
            }),
            ..insecure_test_client("localhost")
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            server_handshake(&mut s, &server_cfg).unwrap().is_resumed()
        });
        let mut c = deadline_connect(addr);
        let conn = client_handshake(&mut c, &client_cfg).unwrap();
        assert_eq!(
            conn.is_resumed(),
            resumed,
            "클라이언트, 티켓 {ticket_suite:#06x}"
        );
        assert_eq!(
            server.join().unwrap(),
            resumed,
            "서버, 티켓 {ticket_suite:#06x}"
        );
    }
}
