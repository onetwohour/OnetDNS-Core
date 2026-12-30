use super::*;

use std::collections::VecDeque;

use crate::config::{ClientCert, ServerResumption};
use crate::engine::testing::{
    client_config, quic_client, quic_server, resumable_pair, resuming, run_handshake, server_config,
};
use crate::msg::consts::*;
use crate::testing::{
    handshake_messages, insecure_test_client, issued_certificate, self_signed_server,
};
use crate::trust::TrustStore;

fn message_types(flight: &[u8]) -> Vec<HandshakeType> {
    let messages = handshake_messages(flight);
    messages.iter().map(|message| message.msg_type).collect()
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
/// Each side takes up a secret where it comes in the output, so what it protects comes behind it.
fn a_whole_handshake_agrees_on_secrets_in_the_order_they_apply() {
    const SEND: &str = "send";
    const SECRETS: &str = "secrets";
    let order = |output: &[Output]| -> Vec<(&str, Level)> {
        let order = output.iter().map(|output| match output {
            Output::Send(level, _) => (SEND, *level),
            Output::Secrets(pair) => (SECRETS, pair.level),
        });
        order.collect()
    };
    let deliver = |output: &[Output], peer: &mut Handshake| {
        for output in output {
            if let Output::Send(level, data) = output {
                peer.provide(*level, data).unwrap();
            }
        }
    };
    let secrets = |output: Vec<Output>| -> Vec<Output> {
        let secrets = output.into_iter();
        secrets
            .filter(|output| matches!(output, Output::Secrets(_)))
            .collect()
    };

    let mut client = quic_client(client_config());
    let mut server = quic_server(server_config());
    let hello = client.take_output();
    assert_eq!(order(&hello), [(SEND, Level::Initial)]);
    deliver(&hello, &mut server);
    let answer = server.take_output();
    assert_eq!(
        order(&answer),
        [
            (SEND, Level::Initial),
            (SECRETS, Level::Handshake),
            (SEND, Level::Handshake),
            (SECRETS, Level::Application),
        ]
    );
    deliver(&answer, &mut client);
    assert!(client.is_complete() && !server.is_complete());
    let finish = client.take_output();
    assert_eq!(
        order(&finish),
        [
            (SECRETS, Level::Handshake),
            (SEND, Level::Handshake),
            (SECRETS, Level::Application),
        ]
    );
    deliver(&finish, &mut server);
    assert!(server.is_complete());
    assert_eq!(server.take_output(), []);

    assert_eq!(secrets(answer), secrets(finish));
    assert_eq!(client.peer_transport_params(), Some(b"stp".as_slice()));
    assert_eq!(server.peer_transport_params(), Some(b"ctp".as_slice()));
    assert_eq!(client.alpn(), Some(b"doq".as_slice()));
    assert_eq!(server.alpn(), Some(b"doq".as_slice()));
}

#[test]
/// RFC 7301 refuses two lists with nothing in common. RFC 9001 makes ALPN mandatory over QUIC, so
/// there a side that has a list also refuses a peer without one.
fn alpn_is_agreed_on_or_refused() {
    let refused = Err(TlsError::NoApplicationProtocol);
    for (client_alpn, server_alpn, over_quic, over_records) in [
        ("doq", "doq", Ok(()), Ok(())),
        ("doq", "h3", refused.clone(), refused.clone()),
        ("", "doq", refused.clone(), Ok(())),
        ("doq", "", refused.clone(), Ok(())),
        ("", "", Ok(()), Ok(())),
    ] {
        for (params, expected) in [(Some(Vec::new()), over_quic), (None, over_records)] {
            let list = |alpn: &str| match alpn {
                "" => Vec::new(),
                alpn => vec![alpn.as_bytes().to_vec()],
            };
            let client = ClientConfig {
                alpn: list(client_alpn),
                ..insecure_test_client("localhost")
            };
            let server = self_signed_server("localhost").with_alpn(list(server_alpn));
            let mut client = Handshake::client(client, params.clone()).unwrap();
            let mut server = Handshake::server(Arc::new(server), params.clone()).unwrap();
            let result = client.send_to(&mut server);
            assert_eq!(
                result.and_then(|()| server.send_to(&mut client)),
                expected,
                "클라이언트 {client_alpn:?}, 서버 {server_alpn:?}, QUIC {}",
                params.is_some()
            );
        }
    }
}

fn mtls_pair() -> (ServerConfig, ClientCert) {
    let (ca, leaf, key) = issued_certificate("client.example");
    let store = TrustStore::from_ders([ca.as_slice()]);
    let client_cert = ClientCert::from_pkcs8(vec![leaf], &key).unwrap();
    (server_config().with_client_ca(store), client_cert)
}

#[test]
/// The certificate alone proves nothing: CertificateVerify and Finished must follow it.
fn a_client_identity_is_given_out_once_the_handshake_is_done() {
    let (server_cfg, client_cert) = mtls_pair();
    let flight = |server: &mut Handshake| {
        let mut client = quic_client(ClientConfig {
            client_cert: Some(client_cert.clone()),
            ..client_config()
        });
        client.send_to(server).unwrap();
        server.send_to(&mut client).unwrap();
        let (level, flight) = client.take_crypto().remove(0);
        assert_eq!(level, Level::Handshake);
        handshake_messages(&flight)
    };
    let server_cfg = Arc::new(server_cfg);
    let mut server = quic_server(Arc::clone(&server_cfg));
    for message in flight(&mut server) {
        assert_eq!(server.client_auth_identity(), None);
        server.provide(Level::Handshake, &message.encode()).unwrap();
    }
    assert!(server.is_complete());
    assert!(server
        .client_auth_identity()
        .is_some_and(|identity| identity.starts_with("mtls:")));

    for missing in [HandshakeType::Certificate, HandshakeType::CertificateVerify] {
        let mut server = quic_server(Arc::clone(&server_cfg));
        let messages = flight(&mut server);
        let mut rest = messages
            .iter()
            .filter(|message| message.msg_type != missing);
        assert_eq!(
            rest.try_for_each(|message| server.provide(Level::Handshake, &message.encode())),
            Err(TlsError::UnexpectedMessage),
            "{missing:?} 없음"
        );
    }
}

#[test]
fn quic_engine_psk_resumption_and_zero_rtt() {
    let resumption = ServerResumption {
        max_early_data: u32::MAX,
        ..ServerResumption::secure_default()
    };
    let server_cfg = Arc::new(server_config().with_resumption(resumption));
    let mut client = quic_client(client_config());
    let mut server = quic_server(Arc::clone(&server_cfg));
    run_handshake(&mut client, &mut server);
    assert!(!client.is_resumed() && !server.is_resumed());
    server.send_to(&mut client).unwrap();
    let session = client.take_session().expect("티켓을 받지 못했습니다");
    assert_eq!(session.max_early_data, u32::MAX);
    assert_eq!(session.alpn.as_deref(), Some(b"doq".as_slice()));
    assert_eq!(session.server_transport_params, b"stp");

    let mut client = quic_client(resuming(session));
    let mut server = quic_server(server_cfg);
    let early = client.take_early_secret();
    assert!(early.is_some(), "티켓이 허락한 0-RTT 를 쓰지 않았습니다");
    run_handshake(&mut client, &mut server);
    assert!(client.is_resumed() && server.is_resumed());
    assert!(client.early_data_accepted() && server.early_data_accepted());
    assert_eq!(server.take_early_secret(), early);
}

#[test]
/// A server may send tickets for as long as the connection lasts; the client keeps only the newest.
fn quic_engine_client_keeps_only_the_newest_ticket() {
    let mut client = quic_client(client_config());
    run_handshake(&mut client, &mut quic_server(server_config()));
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
    let session = client.take_session().expect("티켓을 받지 못했습니다");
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
    let (server_cfg, mut session) = resumable_pair(|_| {});
    session.obtained_at_ms -= 60_000;
    let mut server = quic_server(server_cfg);
    run_handshake(&mut quic_client(resuming(session)), &mut server);
    assert!(
        server.is_resumed(),
        "클라이언트 시계가 다르다고 수명 안의 티켓을 거절했습니다"
    );
}

#[test]
/// The binder of the second hello covers the retry. Early data goes only with a first hello.
fn quic_engine_psk_resumption_survives_hello_retry_request() {
    let retried = || {
        let (server_cfg, session) = resumable_pair(|_| {});
        let mut client = quic_client(ClientConfig {
            send_key_share: false,
            ..resuming(session)
        });
        let mut server = quic_server(server_cfg);
        client.send_to(&mut server).unwrap();
        server.send_to(&mut client).unwrap();
        (client, server)
    };

    let (mut client, mut server) = retried();
    let (level, mut forged) = client.take_crypto().remove(0);
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(server.provide(level, &forged), Err(TlsError::BadSignature));

    let (mut client, mut server) = retried();
    let hello = client.take_hello();
    assert!(hello.ext(EXT_PRE_SHARED_KEY).is_some());
    assert!(hello.ext(EXT_EARLY_DATA).is_none());
    server
        .provide(Level::Initial, &hello.to_handshake().encode())
        .unwrap();
    let flight = server.take_crypto();
    assert_eq!(
        message_types(&flight[1].1),
        [HandshakeType::EncryptedExtensions, HandshakeType::Finished],
        "재개할 때는 인증서를 보내지 않는다"
    );
    for (level, data) in flight {
        client.provide(level, &data).unwrap();
    }
    client.send_to(&mut server).unwrap();
    assert!(client.is_complete() && server.is_complete());
    assert!(client.is_resumed() && server.is_resumed());
    assert!(!client.early_data_accepted() && !server.early_data_accepted());
    assert_eq!(client.take_secrets(), server.take_secrets());
}

#[test]
fn quic_engine_unknown_ticket_falls_back_to_full() {
    let (server_cfg, session) = resumable_pair(|_| {});
    let other_key = ServerResumption::secure_default();
    let mut client = quic_client(resuming(session));
    let mut server = quic_server(server_cfg.with_resumption(other_key));
    run_handshake(&mut client, &mut server);
    assert!(!client.is_resumed() && !server.is_resumed());
    assert!(!client.early_data_accepted() && !server.early_data_accepted());
}

#[test]
fn quic_engine_hello_retry_request() {
    let mut client = quic_client(ClientConfig {
        send_key_share: false,
        ..client_config()
    });
    let mut server = quic_server(server_config());
    client.send_to(&mut server).unwrap();
    server.send_to(&mut client).unwrap();
    assert_eq!(client.receive_level(), Level::Initial);
    assert_eq!(server.receive_level(), Level::Initial);
    assert_eq!(server.take_output(), []);
    run_handshake(&mut client, &mut server);
}

#[test]
fn quic_engine_takes_handshake_data_only_at_the_receive_level() {
    let refused = Err(TlsError::UnexpectedMessage);
    let mut client = quic_client(client_config());
    let mut server = quic_server(server_config());
    let hello = client.take_crypto().remove(0).1;
    assert_eq!(server.receive_level(), Level::Initial);
    assert_eq!(
        server.provide(Level::Handshake, &hello),
        refused,
        "Handshake 수준으로 온 ClientHello"
    );
    assert_eq!(server.take_output(), []);
    server.provide(Level::Initial, &hello).unwrap();
    assert_eq!(server.receive_level(), Level::Handshake);
    let flight = server.take_crypto();
    assert_eq!(client.receive_level(), Level::Initial);
    assert_eq!(
        client.provide(Level::Handshake, &flight[0].1),
        refused,
        "Handshake 수준으로 온 ServerHello"
    );
    client.provide(Level::Initial, &flight[0].1).unwrap();
    assert_eq!(client.receive_level(), Level::Handshake);
    assert_eq!(
        client.provide(Level::Initial, &flight[1].1),
        refused,
        "Initial 수준으로 온 EncryptedExtensions"
    );
    client.provide(Level::Handshake, &flight[1].1).unwrap();
    assert_eq!(client.receive_level(), Level::Application);
    client.send_to(&mut server).unwrap();
    assert_eq!(server.receive_level(), Level::Application);
    assert!(!client.has_unconsumed_input() && !server.has_unconsumed_input());
}

/// The side that waits for flight `nth` of a handshake, and that flight: the ClientHello, the
/// ServerHello, the rest of the server's, and the client's last.
fn waiting_for(nth: usize) -> (Handshake, Level, Vec<u8>) {
    let mut client = quic_client(client_config());
    let mut server = quic_server(server_config());
    let mut flights = VecDeque::from(client.take_crypto());
    let to_client = [false, true, true, false];
    for &to_client in &to_client[..nth] {
        let peer = if to_client { &mut client } else { &mut server };
        let (level, data) = flights.pop_front().unwrap();
        peer.provide(level, &data).unwrap();
        flights.extend(peer.take_crypto());
    }
    let peer = if to_client[nth] { client } else { server };
    let (level, data) = flights.pop_front().unwrap();
    (peer, level, data)
}

#[test]
fn bytes_behind_a_message_that_ends_its_flight_stay_unread() {
    for nth in 0..4 {
        let (mut peer, level, mut data) = waiting_for(nth);
        data.extend([20, 0]);
        assert_eq!(peer.provide(level, &data), Ok(()));
        assert!(peer.has_unconsumed_input());
        assert_eq!(
            peer.provide(peer.receive_level(), &[]),
            Err(TlsError::UnexpectedMessage),
            "앞 수준에 바이트가 남은 뒤에는 더 받지 않는다"
        );
    }
}

#[test]
fn a_finished_that_does_not_match_is_refused() {
    for nth in [2, 3] {
        let (mut peer, level, mut data) = waiting_for(nth);
        *data.last_mut().unwrap() ^= 1;
        assert_eq!(peer.provide(level, &data), Err(TlsError::BadSignature));
        assert!(!peer.is_complete());
    }
}

#[test]
/// Peers open the connections a server holds; a client opens its own.
fn only_a_server_counts_what_it_holds() {
    let held = quic_server(server_config()).retained_payload_bytes();
    assert!(held >= size_of::<Server>() + b"stp".len(), "{held}");
    assert_eq!(quic_client(client_config()).retained_payload_bytes(), 0);
}

#[test]
/// Resumption still runs a hybrid key exchange; early data, keyed by the ticket alone, does not.
fn quic_engine_requiring_a_hybrid_resumes_without_early_data() {
    use crate::negotiate::KeyExchangePolicy::{PreferHybrid, RequireHybrid};

    for (server_policy, client_policy) in
        [(RequireHybrid, PreferHybrid), (PreferHybrid, RequireHybrid)]
    {
        let (server_cfg, session) = resumable_pair(|_| {});
        let mut client = quic_client(ClientConfig {
            key_exchange: client_policy,
            ..resuming(session)
        });
        let mut server = quic_server(server_cfg.with_key_exchange(server_policy));
        let offered = client.take_early_secret().is_some();
        run_handshake(&mut client, &mut server);
        let case = format!("서버 {server_policy:?}, 클라이언트 {client_policy:?}");
        assert!(client.is_resumed() && server.is_resumed(), "{case}");
        assert_eq!(offered, client_policy == PreferHybrid, "{case}");
        assert!(
            !client.early_data_accepted() && !server.early_data_accepted(),
            "{case}: 0-RTT 는 받지 않아야 한다"
        );
    }
}
