use super::*;
use std::sync::Arc;

use crate::cert::{CertificateMsg, CertificateVerify};
use crate::config::{ClientConfig, ServerConfig};
use crate::engine::testing::{
    make_server_cfg, resumable_pair, resuming_client, rewrite_messages, run_handshake, test_client,
};
use crate::handshake::{HandshakeMsg, HandshakeType};
use crate::msg::consts::*;
use crate::msg::ClientHello;
use crate::testing::{handshake_messages, insecure_test_client};
use crate::TlsError;

fn pump(from: &mut Vec<(Level, Vec<u8>)>, to_provide: &mut dyn FnMut(Level, &[u8])) {
    for (lvl, data) in from.drain(..) {
        to_provide(lvl, &data);
    }
}

#[test]
fn debug_output_leaves_out_the_secret() {
    let secret = |byte| Secret {
        suite: TLS_AES_128_GCM_SHA256,
        secret: vec![byte; 32],
    };
    let pair = SecretPair {
        level: Level::Application,
        client: secret(0xab),
        server: secret(0xcd),
    };
    assert_eq!(
        format!("{pair:?}"),
        "SecretPair { level: Application, client: Secret { suite: 4865, .. }, \
         server: Secret { suite: 4865, .. } }"
    );
}

#[test]
fn quic_engine_full_handshake_matches_secrets() {
    let server_tp = b"\x01\x02SERVER-TRANSPORT-PARAMS".to_vec();
    let client_tp = b"\x03\x04client-transport-params".to_vec();

    let mut server = ServerHandshake::new(
        Arc::new(make_server_cfg(vec![b"doq".to_vec()])),
        server_tp.clone(),
    );
    let client_cfg = ClientConfig {
        server_name: "localhost".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(
            crate::config::InsecureVerifier::dangerously_disable_certificate_verification(),
        ),
        alpn: vec![b"doq".to_vec()],
        ..Default::default()
    };
    let mut client = ClientHandshake::new(client_cfg, client_tp.clone()).unwrap();

    let mut server_secrets: Vec<SecretPair> = Vec::new();
    let mut client_secrets: Vec<SecretPair> = Vec::new();

    let mut c_out = client.take_crypto();
    assert_eq!(c_out.len(), 1);
    assert_eq!(c_out[0].0, Level::Initial);
    {
        let mut f = |lvl: Level, d: &[u8]| server.provide(lvl, d).expect("server provide CH");
        pump(&mut c_out, &mut f);
    }
    server_secrets.extend(server.take_secrets());

    let mut s_out = server.take_crypto();
    assert_eq!(s_out.len(), 2);
    assert_eq!(s_out[0].0, Level::Initial);
    assert_eq!(s_out[1].0, Level::Handshake);
    {
        let mut f = |lvl: Level, d: &[u8]| client.provide(lvl, d).expect("client provide flight");
        pump(&mut s_out, &mut f);
    }
    client_secrets.extend(client.take_secrets());

    let mut c_out2 = client.take_crypto();
    assert_eq!(c_out2.len(), 1);
    assert_eq!(c_out2[0].0, Level::Handshake);
    {
        let mut f = |lvl: Level, d: &[u8]| server.provide(lvl, d).expect("server provide fin");
        pump(&mut c_out2, &mut f);
    }

    assert!(server.is_complete(), "서버 핸드셰이크 완료");
    assert!(client.is_complete(), "클라 핸드셰이크 완료");

    assert_eq!(server.peer_transport_params(), Some(client_tp.as_slice()));
    assert_eq!(client.peer_transport_params(), Some(server_tp.as_slice()));

    assert_eq!(server.alpn(), Some(b"doq".as_slice()));
    assert_eq!(client.alpn(), Some(b"doq".as_slice()));

    let s_app = server_secrets
        .iter()
        .find(|p| p.level == Level::Application)
        .unwrap();
    let c_app = client_secrets
        .iter()
        .find(|p| p.level == Level::Application)
        .unwrap();
    assert_eq!(s_app, c_app, "application 트래픽 시크릿 일치");

    let s_hs = server_secrets
        .iter()
        .find(|p| p.level == Level::Handshake)
        .unwrap();
    let c_hs = client_secrets
        .iter()
        .find(|p| p.level == Level::Handshake)
        .unwrap();
    assert_eq!(s_hs, c_hs, "handshake 트래픽 시크릿 일치");

    assert_eq!(s_app.client.suite, TLS_AES_128_GCM_SHA256);
}

#[test]
/// RFC 9001 makes ALPN mandatory for QUIC. The server ends it when there is no overlap or the
/// client sent no ALPN; the client ends it when the server picked none.
fn quic_engine_alpn_mismatch_is_no_application_protocol() {
    let client_hello = |alpn: Vec<Vec<u8>>| {
        let cfg = ClientConfig {
            alpn,
            ..insecure_test_client("localhost")
        };
        let mut client = ClientHandshake::new(cfg, b"c".to_vec()).unwrap();
        let (level, hello) = client.take_crypto().remove(0);
        assert_eq!(level, Level::Initial);
        (client, hello)
    };
    let server =
        |alpn: Vec<Vec<u8>>| ServerHandshake::new(Arc::new(make_server_cfg(alpn)), b"s".to_vec());

    let (_, hello) = client_hello(vec![b"doq".to_vec()]);
    assert_eq!(
        server(vec![b"h3".to_vec()]).provide(Level::Initial, &hello),
        Err(TlsError::NoApplicationProtocol),
        "겹치는 프로토콜이 없다"
    );
    let (_, hello) = client_hello(Vec::new());
    assert_eq!(
        server(vec![b"doq".to_vec()]).provide(Level::Initial, &hello),
        Err(TlsError::NoApplicationProtocol),
        "클라이언트가 ALPN 을 보내지 않았다"
    );

    let (mut client, hello) = client_hello(vec![b"doq".to_vec()]);
    let mut silent_server = server(Vec::new());
    silent_server.provide(Level::Initial, &hello).unwrap();
    let result = silent_server
        .take_crypto()
        .into_iter()
        .try_for_each(|(level, data)| client.provide(level, &data));
    assert_eq!(
        result,
        Err(TlsError::NoApplicationProtocol),
        "서버가 프로토콜을 고르지 않았다"
    );
}

#[test]
fn quic_engine_mtls_client_auth() {
    use crate::config::ClientCert;
    use crate::trust::TrustStore;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec!["client.example".to_string()]).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    let mut scfg = make_server_cfg(vec![b"doq".to_vec()]);
    scfg.client_ca = Some(TrustStore::from_ders([ca_cert.der().as_ref()]));
    let mut server = ServerHandshake::new(Arc::new(scfg), b"stp".to_vec());

    let client_cfg = ClientConfig {
        server_name: "localhost".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(
            crate::config::InsecureVerifier::dangerously_disable_certificate_verification(),
        ),
        alpn: vec![b"doq".to_vec()],
        client_cert: Some(
            ClientCert::from_pkcs8(vec![leaf_cert.der().to_vec()], &leaf_key.serialize_der())
                .unwrap(),
        ),
        ..Default::default()
    };
    let mut client = ClientHandshake::new(client_cfg, b"ctp".to_vec()).unwrap();

    for (lvl, d) in client.take_crypto().drain(..) {
        server.provide(lvl, &d).unwrap();
    }
    let server_secrets = server.take_secrets();

    for (lvl, d) in server.take_crypto().drain(..) {
        client.provide(lvl, &d).unwrap();
    }
    let client_secrets = client.take_secrets();

    for (lvl, d) in client.take_crypto().drain(..) {
        assert_eq!(
            d[0], 11,
            "대조군이 무효입니다: 클라이언트의 첫 메시지가 Certificate 여야 합니다"
        );
        let certificate =
            4 + (usize::from(d[1]) << 16 | usize::from(d[2]) << 8 | usize::from(d[3]));
        server.provide(lvl, &d[..certificate]).unwrap();
        assert!(
            server.client_auth_identity().is_none(),
            "CertificateVerify 와 Finished 전에는 신원을 내주지 않아야 합니다"
        );
        server.provide(lvl, &d[certificate..]).unwrap();
    }
    assert!(server.is_complete(), "mTLS 서버 완료");
    assert!(
        server
            .client_auth_identity()
            .is_some_and(|id| id.starts_with("mtls:")),
        "핸드셰이크가 끝나면 인증서의 신원을 내줘야 합니다"
    );
    assert!(client.is_complete(), "mTLS 클라 완료");
    let s_app = server_secrets
        .iter()
        .find(|p| p.level == Level::Application)
        .unwrap();
    let c_app = client_secrets
        .iter()
        .find(|p| p.level == Level::Application)
        .unwrap();
    assert_eq!(s_app, c_app, "mTLS에서도 app 시크릿 일치");
}

#[test]
fn quic_engine_psk_resumption_and_zero_rtt() {
    use crate::config::ServerResumption;

    let mut res = ServerResumption::secure_default();
    res.max_early_data = 0xffff_ffff;
    let make = || make_server_cfg(vec![b"doq".to_vec()]).with_resumption(res.clone());

    let mut server = ServerHandshake::new(Arc::new(make()), b"stp".to_vec());
    let client_cfg = ClientConfig {
        verify_name: true,
        alpn: vec![b"doq".to_vec()],
        ..insecure_test_client("localhost")
    };
    let mut client = ClientHandshake::new(client_cfg, b"ctp".to_vec()).unwrap();
    let (_, _, post) = run_handshake(&mut server, &mut client);
    assert!(server.is_complete() && client.is_complete());
    assert!(!server.is_resumed(), "1차는 전체 핸드셰이크");

    assert!(
        post.iter().any(|(l, _)| *l == Level::Application),
        "서버가 NewSessionTicket을 발급해야"
    );
    for (lvl, d) in post {
        client.provide(lvl, &d).unwrap();
    }
    let session = client
        .take_session()
        .expect("티켓으로 세션을 만들지 않았습니다");
    assert_eq!(session.max_early_data, 0xffff_ffff);
    assert_eq!(session.alpn.as_deref(), Some(b"doq".as_slice()));
    assert_eq!(session.server_transport_params, b"stp");

    let mut server2 = ServerHandshake::new(Arc::new(make()), b"stp".to_vec());
    let client_cfg2 = ClientConfig {
        verify_name: true,
        alpn: vec![b"doq".to_vec()],
        session: Some(session),
        enable_early_data: true,
        ..insecure_test_client("localhost")
    };
    let mut client2 = ClientHandshake::new(client_cfg2, b"ctp".to_vec()).unwrap();

    let c_early = client2.take_early_secret().expect("클라 0-RTT 시크릿");

    let (s_sec, c_sec, _) = run_handshake(&mut server2, &mut client2);
    assert!(server2.is_complete() && client2.is_complete());
    assert!(server2.is_resumed(), "PSK 재개 수락");
    assert!(client2.is_resumed());
    assert!(server2.early_data_accepted(), "0-RTT 수락");
    assert!(client2.early_data_accepted());

    let s_early = server2.take_early_secret().expect("서버 0-RTT 시크릿");
    assert_eq!(c_early, s_early, "0-RTT 트래픽 시크릿 일치");

    let s_app = s_sec
        .iter()
        .find(|p| p.level == Level::Application)
        .unwrap();
    let c_app = c_sec
        .iter()
        .find(|p| p.level == Level::Application)
        .unwrap();
    assert_eq!(s_app, c_app);
}

#[test]
/// A server may send tickets for as long as the connection lasts; the client keeps only the newest.
fn quic_engine_client_keeps_only_the_newest_ticket() {
    let mut server = ServerHandshake::new(
        Arc::new(
            make_server_cfg(vec![b"doq".to_vec()])
                .with_resumption(crate::config::ServerResumption::secure_default()),
        ),
        b"stp".to_vec(),
    );
    let mut client = ClientHandshake::new(
        ClientConfig {
            verify_name: true,
            alpn: vec![b"doq".to_vec()],
            ..insecure_test_client("localhost")
        },
        b"ctp".to_vec(),
    )
    .unwrap();
    run_handshake(&mut server, &mut client);
    for id in 1..=3 {
        let ticket = crate::msg::NewSessionTicket {
            lifetime_secs: 60,
            age_add: 7,
            nonce: vec![id],
            ticket: vec![id],
            extensions: vec![],
        };
        let message = HandshakeMsg::new(HandshakeType::NewSessionTicket, ticket.encode());
        client
            .provide(Level::Application, &message.encode())
            .unwrap();
    }
    let session = client
        .take_session()
        .expect("티켓으로 세션을 만들지 않았습니다");
    assert_eq!(
        session.ticket,
        [3],
        "새 티켓이 앞 티켓을 대신하지 않았습니다"
    );
    assert!(client.take_session().is_none(), "꺼낸 세션이 남아 있습니다");
}

#[test]
/// A client whose clock puts the ticket a minute older than the server does still resumes.
fn quic_engine_resumes_whatever_age_the_client_reports() {
    use crate::config::ServerResumption;

    let resumption = ServerResumption::secure_default();
    let make = || make_server_cfg(vec![b"doq".to_vec()]).with_resumption(resumption.clone());
    let client_cfg = |session| ClientConfig {
        verify_name: true,
        alpn: vec![b"doq".to_vec()],
        session,
        ..insecure_test_client("localhost")
    };

    let mut server = ServerHandshake::new(Arc::new(make()), b"stp".to_vec());
    let mut client = ClientHandshake::new(client_cfg(None), b"ctp".to_vec()).unwrap();
    let (_, _, tickets) = run_handshake(&mut server, &mut client);
    for (level, data) in tickets {
        client.provide(level, &data).unwrap();
    }
    let mut session = client.take_session().unwrap();
    session.obtained_at_ms -= 60_000;

    let mut server = ServerHandshake::new(Arc::new(make()), b"stp".to_vec());
    let mut client = ClientHandshake::new(client_cfg(Some(session)), b"ctp".to_vec()).unwrap();
    run_handshake(&mut server, &mut client);
    assert!(
        server.is_resumed(),
        "클라이언트 시계가 다르다고 수명 안의 티켓을 거절했습니다"
    );
}

#[test]
/// The binder is recomputed after the retry, and a tampered second binder is rejected.
fn quic_engine_psk_resumption_survives_hello_retry_request() {
    use crate::config::ServerResumption;

    let resumption = ServerResumption::secure_default();
    let make = || make_server_cfg(vec![b"doq".to_vec()]).with_resumption(resumption.clone());

    let mut first_server = ServerHandshake::new(Arc::new(make()), b"stp".to_vec());
    let mut first_client = ClientHandshake::new(
        ClientConfig {
            verify_name: true,
            alpn: vec![b"doq".to_vec()],
            ..insecure_test_client("localhost")
        },
        b"ctp".to_vec(),
    )
    .unwrap();
    let (_, _, tickets) = run_handshake(&mut first_server, &mut first_client);
    for (level, data) in tickets {
        first_client.provide(level, &data).unwrap();
    }
    let session = first_client.take_session().unwrap();

    let retry_flight = |session| {
        let mut server = ServerHandshake::new(Arc::new(make()), b"stp".to_vec());
        let mut client = ClientHandshake::new(
            ClientConfig {
                verify_name: true,
                alpn: vec![b"doq".to_vec()],
                session: Some(session),
                send_key_share: false,
                ..insecure_test_client("localhost")
            },
            b"ctp".to_vec(),
        )
        .unwrap();
        for (level, data) in client.take_crypto() {
            server.provide(level, &data).unwrap();
        }
        for (level, data) in server.take_crypto() {
            client.provide(level, &data).unwrap();
        }
        let retry = client.take_crypto();
        (server, client, retry)
    };

    let (mut forged_server, _forged_client, mut forged_retry) = retry_flight(session.clone());
    *forged_retry[0].1.last_mut().unwrap() ^= 1;
    assert_eq!(
        forged_server.provide(forged_retry[0].0, &forged_retry[0].1),
        Err(TlsError::BadSignature),
        "ClientHello2 binder 변조는 HRR transcript 검증에서 걸려야"
    );

    let (mut server, mut client, retry) = retry_flight(session);
    let retry_hello = HandshakeMsg::parse(&retry[0].1).unwrap().unwrap().0;
    let retry_hello = ClientHello::from_handshake(&retry_hello).unwrap();
    assert!(retry_hello.ext(EXT_PRE_SHARED_KEY).is_some());
    assert!(retry_hello.ext(EXT_EARLY_DATA).is_none());
    for (level, data) in retry {
        server.provide(level, &data).unwrap();
    }
    let server_secrets = server.take_secrets();
    for (level, data) in server.take_crypto() {
        client.provide(level, &data).unwrap();
    }
    let client_secrets = client.take_secrets();
    for (level, data) in client.take_crypto() {
        server.provide(level, &data).unwrap();
    }

    assert!(server.is_complete() && client.is_complete());
    assert!(server.is_resumed() && client.is_resumed());
    assert!(!server.early_data_accepted() && !client.early_data_accepted());
    assert_eq!(
        server_secrets
            .iter()
            .find(|pair| pair.level == Level::Application),
        client_secrets
            .iter()
            .find(|pair| pair.level == Level::Application)
    );
}

#[test]
fn quic_engine_unknown_ticket_falls_back_to_full() {
    use crate::config::ServerResumption;

    let res_a = ServerResumption::secure_default();
    let mut server = ServerHandshake::new(
        Arc::new(make_server_cfg(vec![b"doq".to_vec()]).with_resumption(res_a.clone())),
        b"stp".to_vec(),
    );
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
    let session = client.take_session().unwrap();

    let res_b = ServerResumption::secure_default();
    let mut server2 = ServerHandshake::new(
        Arc::new(make_server_cfg(vec![b"doq".to_vec()]).with_resumption(res_b)),
        b"stp".to_vec(),
    );
    let client_cfg2 = ClientConfig {
        verify_name: true,
        alpn: vec![b"doq".to_vec()],
        session: Some(session),
        ..insecure_test_client("localhost")
    };
    let mut client2 = ClientHandshake::new(client_cfg2, b"ctp".to_vec()).unwrap();
    let (_, _, _) = run_handshake(&mut server2, &mut client2);
    assert!(server2.is_complete() && client2.is_complete());
    assert!(
        !server2.is_resumed(),
        "모르는 티켓은 전체 핸드셰이크로 폴백"
    );
    assert!(!client2.is_resumed());
    assert!(!client2.early_data_accepted(), "0-RTT는 거부됨");
}

#[test]
fn quic_engine_hello_retry_request() {
    let mut server = ServerHandshake::new(
        Arc::new(make_server_cfg(vec![b"doq".to_vec()])),
        b"stp".to_vec(),
    );
    let client_cfg = ClientConfig {
        verify_name: true,
        alpn: vec![b"doq".to_vec()],
        send_key_share: false,
        ..insecure_test_client("localhost")
    };
    let mut client = ClientHandshake::new(client_cfg, b"ctp".to_vec()).unwrap();

    let first_flight = client.take_crypto();
    let first_hello = HandshakeMsg::parse(&first_flight[0].1).unwrap().unwrap().0;
    let first_hello = ClientHello::from_handshake(&first_hello).unwrap();
    for (lvl, d) in first_flight {
        server.provide(lvl, &d).unwrap();
    }
    let s1 = server.take_crypto();
    assert!(!server.is_complete(), "HRR 후 서버 미완");

    for (lvl, d) in s1 {
        client.provide(lvl, &d).unwrap();
    }

    let c2 = client.take_crypto();
    assert!(!c2.is_empty(), "클라가 CH2를 재전송");
    let second_hello = HandshakeMsg::parse(&c2[0].1).unwrap().unwrap().0;
    let second_hello = ClientHello::from_handshake(&second_hello).unwrap();
    assert_eq!(second_hello.random, first_hello.random);
    assert_eq!(second_hello.session_id, first_hello.session_id);
    for (lvl, d) in c2 {
        server.provide(lvl, &d).unwrap();
    }
    let server_secrets = server.take_secrets();

    for (lvl, d) in server.take_crypto() {
        client.provide(lvl, &d).unwrap();
    }
    let client_secrets = client.take_secrets();

    for (lvl, d) in client.take_crypto() {
        server.provide(lvl, &d).unwrap();
    }
    assert!(
        server.is_complete() && client.is_complete(),
        "HRR 후 핸드셰이크 완료"
    );

    let s_app = server_secrets
        .iter()
        .find(|p| p.level == Level::Application)
        .unwrap();
    let c_app = client_secrets
        .iter()
        .find(|p| p.level == Level::Application)
        .unwrap();
    assert_eq!(s_app, c_app, "HRR 후에도 app 시크릿 일치");
}

#[test]
/// After a message that changes the receive level, `provide` processes up to that message and
/// reports the rest through `has_unconsumed_input`; closing with PROTOCOL_VIOLATION, as RFC
/// 9001 requires, is the QUIC layer's job.
fn quic_engine_takes_handshake_data_only_at_the_receive_level() {
    let cfg = Arc::new(make_server_cfg(vec![b"doq".to_vec()]));
    let pair = || {
        (
            test_client(&[b"doq"]),
            ServerHandshake::new(Arc::clone(&cfg), b"stp".to_vec()),
        )
    };

    let (mut client, mut server) = pair();
    let hello = client.take_crypto().remove(0).1;
    assert_eq!(server.receive_level(), Level::Initial);
    assert_eq!(
        server.provide(Level::Handshake, &hello),
        Err(TlsError::UnexpectedMessage),
        "Handshake 수준으로 온 ClientHello"
    );
    assert!(server.take_crypto().is_empty());
    server.provide(Level::Initial, &hello).unwrap();
    assert_eq!(server.receive_level(), Level::Handshake);
    let flight = server.take_crypto();
    assert_eq!(client.receive_level(), Level::Initial);
    assert_eq!(
        client.provide(Level::Handshake, &flight[0].1),
        Err(TlsError::UnexpectedMessage),
        "Handshake 수준으로 온 ServerHello"
    );
    client.provide(Level::Initial, &flight[0].1).unwrap();
    assert_eq!(client.receive_level(), Level::Handshake);
    assert_eq!(
        client.provide(Level::Initial, &flight[1].1),
        Err(TlsError::UnexpectedMessage),
        "Initial 수준으로 온 암호화된 확장"
    );
    client.provide(Level::Handshake, &flight[1].1).unwrap();
    assert_eq!(client.receive_level(), Level::Application);
    for (level, data) in client.take_crypto() {
        server.provide(level, &data).unwrap();
    }
    assert!(server.is_complete() && client.is_complete());
    assert_eq!(server.receive_level(), Level::Application);
    assert!(!server.has_unconsumed_input() && !client.has_unconsumed_input());

    let (mut client, mut server) = pair();
    let hello = client.take_crypto().remove(0).1;
    assert_eq!(
        server.provide(Level::Initial, &[hello.as_slice(), &[20, 0]].concat()),
        Ok(())
    );
    assert!(
        server.has_unconsumed_input(),
        "ClientHello 뒤에 남은 바이트를 알려야 한다"
    );
    assert_eq!(
        server.provide(Level::Handshake, &[]),
        Err(TlsError::UnexpectedMessage),
        "앞 수준에 바이트가 남은 뒤에는 더 받지 않는다"
    );

    let (mut client, mut server) = pair();
    for (level, data) in client.take_crypto() {
        server.provide(level, &data).unwrap();
    }
    let flight = server.take_crypto();
    let spanning = [flight[0].1.as_slice(), &flight[1].1[..2]].concat();
    assert_eq!(client.provide(Level::Initial, &spanning), Ok(()));
    assert!(
        client.has_unconsumed_input(),
        "ServerHello 뒤에 남은 바이트를 알려야 한다"
    );
    assert_eq!(
        client.provide(Level::Handshake, &flight[1].1[2..]),
        Err(TlsError::UnexpectedMessage)
    );
}

#[test]
/// The server prefers AES-128, so resuming a ChaCha20 ticket changes the suite. RFC 8446 allows
/// resumption with the same hash, and early data only with the same suite.
fn quic_engine_resumes_across_suites_of_the_same_hash() {
    for (ticket_suite, early) in [
        (TLS_CHACHA20_POLY1305_SHA256, false),
        (TLS_AES_128_GCM_SHA256, true),
    ] {
        let (server_cfg, session) = resumable_pair(ticket_suite, true);
        let mut server = ServerHandshake::new(Arc::new(server_cfg), b"stp".to_vec());
        let mut client = resuming_client(session, &[b"doq"]);
        let (server_secrets, client_secrets, _) = run_handshake(&mut server, &mut client);
        let case = format!("티켓 {ticket_suite:#06x}");
        assert!(server.is_complete() && client.is_complete(), "{case}");
        assert!(server.is_resumed() && client.is_resumed(), "{case}");
        assert_eq!(server.early_data_accepted(), early, "{case}");
        assert_eq!(client.early_data_accepted(), early, "{case}");
        let application = |secrets: &[SecretPair]| {
            secrets
                .iter()
                .find(|pair| pair.level == Level::Application)
                .map(|pair| (pair.client.suite, pair.client.secret.clone()))
        };
        assert_eq!(
            application(&server_secrets),
            application(&client_secrets),
            "{case}"
        );
        assert_eq!(
            application(&server_secrets).map(|(suite, _)| suite),
            Some(TLS_AES_128_GCM_SHA256),
            "{case}"
        );
    }
}

#[test]
/// Resumption still runs a hybrid key exchange; early data, keyed by the ticket alone, does not.
fn quic_engine_requiring_a_hybrid_resumes_without_early_data() {
    use crate::negotiate::KeyExchangePolicy::{PreferHybrid, RequireHybrid};

    for (server_policy, client_policy) in
        [(RequireHybrid, PreferHybrid), (PreferHybrid, RequireHybrid)]
    {
        let (server_cfg, session) = resumable_pair(TLS_AES_128_GCM_SHA256, true);
        let server_cfg = server_cfg.with_key_exchange(server_policy);
        let mut server = ServerHandshake::new(Arc::new(server_cfg), b"stp".to_vec());
        let client_cfg = ClientConfig {
            alpn: vec![b"doq".to_vec()],
            session: Some(session),
            enable_early_data: true,
            key_exchange: client_policy,
            ..insecure_test_client("localhost")
        };
        let mut client = ClientHandshake::new(client_cfg, b"ctp".to_vec()).unwrap();
        let offered = client.take_early_secret().is_some();
        run_handshake(&mut server, &mut client);
        let case = format!("서버 {server_policy:?}, 클라이언트 {client_policy:?}");
        assert!(server.is_complete() && client.is_complete(), "{case}");
        assert!(server.is_resumed() && client.is_resumed(), "{case}");
        assert_eq!(offered, client_policy == PreferHybrid, "{case}");
        assert!(
            !server.early_data_accepted() && !client.early_data_accepted(),
            "{case}: 0-RTT 는 받지 않아야 한다"
        );
    }
}

fn mtls_pair() -> (ServerConfig, crate::config::ClientCert) {
    use crate::trust::TrustStore;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec!["client.example".to_string()]).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    let server = ServerConfig {
        client_ca: Some(TrustStore::from_ders([ca_cert.der().as_ref()])),
        ..make_server_cfg(vec![b"doq".to_vec()])
    };
    let client_cert = crate::config::ClientCert::from_pkcs8(
        vec![leaf_cert.der().to_vec()],
        &leaf_key.serialize_der(),
    )
    .unwrap();
    (server, client_cert)
}

fn mtls_client(client_cert: crate::config::ClientCert) -> ClientHandshake {
    let cfg = ClientConfig {
        alpn: vec![b"doq".to_vec()],
        client_cert: Some(client_cert),
        ..insecure_test_client("localhost")
    };
    ClientHandshake::new(cfg, b"ctp".to_vec()).unwrap()
}

#[test]
/// The server rejects CertificateVerify with RSA PKCS#1 or an unrequested scheme as
/// illegal_parameter; the signatures are valid and only the scheme label changes, so the scheme
/// check rejects them, not the key type check. The client accepts only requests with an empty
/// context, and answers with an empty Certificate when its key cannot sign with a requested
/// scheme.
fn quic_engine_client_certificate_rules() {
    let (rsa_certificate, rsa_key) = crate::cert::rsa_test_certificate("client.example");
    for (scheme, expected) in [
        (RSA_PSS_RSAE_SHA256, Ok(())),
        (RSA_PKCS1_SHA256, Err(TlsError::IllegalParameter)),
        (RSA_PSS_RSAE_SHA384, Err(TlsError::IllegalParameter)),
    ] {
        let server_cfg = ServerConfig {
            client_ca: Some(crate::trust::TrustStore::from_ders([
                rsa_certificate.as_slice()
            ])),
            ..make_server_cfg(vec![b"doq".to_vec()])
        };
        let mut server = ServerHandshake::new(Arc::new(server_cfg), b"stp".to_vec());
        let mut client = mtls_client(crate::config::ClientCert {
            chain: vec![rsa_certificate.clone()],
            sign_scheme: RSA_PSS_RSAE_SHA256,
            sign: crate::cert::rsa_test_signer(rsa_key.clone(), scheme),
        });
        for (level, data) in client.take_crypto() {
            server.provide(level, &data).unwrap();
        }
        for (level, data) in server.take_crypto() {
            client.provide(level, &data).unwrap();
        }
        let flight = client.take_crypto();
        let relabeled = rewrite_messages(&flight[0].1, &|message| {
            if message.msg_type == HandshakeType::CertificateVerify {
                let mut verify = CertificateVerify::parse(&message.body).unwrap();
                verify.algorithm = scheme;
                message.body = verify.encode();
            }
        });
        assert_eq!(
            server.provide(Level::Handshake, &relabeled),
            expected,
            "서명 방식 {scheme:#06x}"
        );
        assert_eq!(
            server.is_complete(),
            expected.is_ok(),
            "서명 방식 {scheme:#06x}"
        );
    }

    let (server_cfg, _) = mtls_pair();
    let mut server = ServerHandshake::new(Arc::new(server_cfg), b"stp".to_vec());
    let mut client = mtls_client(crate::config::ClientCert {
        sign_scheme: RSA_PKCS1_SHA256,
        sign: Arc::new(|_: &[u8]| -> Vec<u8> {
            unreachable!("1.3 에서 쓸 수 없는 방식으로 서명하면 안 된다")
        }),
        ..mtls_pair().1
    });
    for (level, data) in client.take_crypto() {
        server.provide(level, &data).unwrap();
    }
    for (level, data) in server.take_crypto() {
        client.provide(level, &data).unwrap();
    }
    let flight = client.take_crypto();
    let messages = handshake_messages(&flight[0].1);
    assert_eq!(messages[0].msg_type, HandshakeType::Certificate);
    assert!(CertificateMsg::parse(&messages[0].body)
        .unwrap()
        .entries
        .is_empty());
    assert_eq!(
        messages.get(1).map(|message| message.msg_type),
        Some(HandshakeType::Finished),
        "빈 Certificate 뒤에는 CertificateVerify 없이 Finished 가 온다"
    );
    assert_eq!(
        server.provide(Level::Handshake, &flight[0].1),
        Err(TlsError::CertificateRequired)
    );

    let (server_cfg, client_cert) = mtls_pair();
    let mut server = ServerHandshake::new(Arc::new(server_cfg), b"stp".to_vec());
    let mut client = mtls_client(client_cert);
    for (level, data) in client.take_crypto() {
        server.provide(level, &data).unwrap();
    }
    let flight = server.take_crypto();
    client.provide(flight[0].0, &flight[0].1).unwrap();
    let with_context = rewrite_messages(&flight[1].1, &|message| {
        if message.msg_type == HandshakeType::CertificateRequest {
            let mut request = crate::cert::CertificateRequestMsg::parse(&message.body).unwrap();
            request.context = vec![1];
            message.body = request.encode();
        }
    });
    assert_eq!(
        client.provide(Level::Handshake, &with_context),
        Err(TlsError::IllegalParameter),
        "핸드셰이크 중의 요청은 문맥이 비어 있어야 한다"
    );
}
