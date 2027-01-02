use super::*;

use std::sync::Arc;

use onetdns_tls::{ClientConfig, ServerConfig};

use crate::conn::close::PeerClose;
use crate::conn::error::CRYPTO_BUFFER_EXCEEDED;
use crate::conn::recovery::ack_ranges;
use crate::conn::spaces::{APP, HANDSHAKE, INITIAL};
use crate::conn::testing::{
    cid, client_cfg, datagrams, deliver, doq_client, doq_server, encode_frames,
    established_doq_pair, forge_packet, packet_kinds, preferred_address, pump, sent_frames,
    sent_packets, server_cfg,
};
use crate::packet::ptype;
use crate::sizes::{MAX_RETRY_TOKEN, MIN_INITIAL_DATAGRAM};
use crate::testing::protect_long;

#[test]
fn retry_path_handshake_completes_like_doq_listener() {
    use crate::retry::{parse_initial_header, RetryKey};
    use crate::testing::build_retry;

    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let retry_key = RetryKey::generate();

    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"ORIGDCID",
        b"CLNTSCID",
        TransportParams::server_defaults(),
    )
    .expect("client");

    let initial1 = client.take_datagram().expect("무토큰 Initial");
    let header = parse_initial_header(&initial1).expect("Initial 파싱");
    assert!(header.token.is_empty(), "첫 Initial에는 토큰이 없어야");
    while client.take_datagram().is_some() {}

    let retry_scid = b"RETRYCID";
    let token = retry_key.issue(ip, header.dcid, retry_scid, 1_000);
    let retry = build_retry(header.dcid, header.scid, retry_scid, &token);
    client.recv_copy(&retry).expect("클라이언트 Retry 수용");

    let initial2 = client.take_datagram().expect("토큰 포함 Initial 재전송");
    let header2 = parse_initial_header(&initial2).expect("두 번째 Initial 파싱");
    assert!(
        !header2.token.is_empty(),
        "Retry 후 Initial에는 토큰이 실려야"
    );
    assert_eq!(header2.dcid, retry_scid, "새 DCID는 retry_scid");

    let original_dcid = retry_key
        .validate(header2.token, ip, header2.dcid, 1_000)
        .expect("토큰 검증");
    assert_eq!(&original_dcid[..], b"ORIGDCID");
    let mut tp = TransportParams::server_defaults();
    tp.original_destination_connection_id = Some(original_dcid);
    tp.retry_source_connection_id = Some(cid(retry_scid));

    // A server may pick another ID in its first Initial after a Retry, and real ones do.
    let server_scid = b"AFTERRTY";
    assert_ne!(server_scid, retry_scid);
    let mut server = Connection::new_server(server_cfg(vec![b"doq".to_vec()]), server_scid, tp);

    server
        .recv_copy(&initial2)
        .expect("서버가 post-Retry Initial 수용");

    pump(&mut client, &mut server);
    assert!(
        server.is_handshake_complete(),
        "서버 핸드셰이크 완료(post-Retry Initial 무응답이면 실패)"
    );
    assert!(
        client.is_handshake_complete(),
        "클라이언트 핸드셰이크 완료(Retry 식별자와 Initial 식별자를 한 값으로 대조하면 여기서 걸린다)"
    );
    assert!(!client.is_closed(), "클라이언트가 매개변수를 거부했습니다");
}

#[test]
fn loopback_quic_handshake_completes() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();

    pump(&mut client, &mut server);

    assert!(server.is_handshake_complete(), "서버 핸드셰이크 완료");
    assert!(client.is_handshake_complete(), "클라 핸드셰이크 완료");
    assert!(client.is_handshake_confirmed(), "클라 HANDSHAKE_DONE 수신");
    let tls = client.tls.as_ref().unwrap();
    assert_eq!(tls.alpn(), Some(b"doq".as_slice()));
    assert!(client.peer_transport_params().is_some());
}

#[test]
fn client_cannot_send_stateless_reset_token_parameter() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client_tp = TransportParams::server_defaults();
    client_tp.stateless_reset_token = Some([0x5a; 16]);
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        client_tp,
    )
    .unwrap();

    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    assert!(server.is_closed());
    let closing: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
    let frames: Vec<Frame> = closing
        .iter()
        .flat_map(|dg| sent_frames(&server, dg))
        .collect();
    assert!(
        frames
            .iter()
            .any(|frame| matches!(frame, Frame::ConnectionClose { .. })),
        "거부한 서버가 종료 프레임을 보내지 않았습니다"
    );
    assert!(
        !frames
            .iter()
            .any(|frame| matches!(frame, Frame::Crypto { .. })),
        "거부한 서버가 자기 핸드셰이크 응답까지 보냈습니다"
    );

    for dg in &closing {
        client.recv_copy(dg).unwrap();
    }
    assert_eq!(
        client.peer_close(),
        Some(&PeerClose {
            error_code: TRANSPORT_PARAMETER_ERROR,
            frame_type: Some(0),
            reason: b"Peer QUIC transport parameters are invalid".to_vec(),
        })
    );
}

fn sent_crypto(sender: &Connection, dgs: &[Vec<u8>]) -> [Vec<u8>; 2] {
    let mut streams = [Vec::new(), Vec::new()];
    for dg in dgs {
        for (space, frames) in sent_packets(sender, dg) {
            for frame in frames {
                let Frame::Crypto { offset, data } = frame else {
                    continue;
                };
                let stream: &mut Vec<u8> = &mut streams[space];
                assert_eq!(
                    offset,
                    stream.len() as u64,
                    "핸드셰이크 데이터의 순서가 어긋났습니다"
                );
                stream.extend_from_slice(&data);
            }
        }
    }
    streams
}

#[test]
fn handshake_data_past_the_largest_offset_is_reported() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).unwrap();
    }
    let far = encode_frames(&[Frame::Crypto {
        offset: crate::varint::MAX,
        data: vec![0],
    }]);
    let datagram = forge_packet(&mut client, HANDSHAKE, &far);
    assert_eq!(
        server.recv_copy(&datagram),
        Err(QuicError::CryptoBufferExceeded)
    );
    while let Some(dg) = server.take_datagram() {
        let _ = client.recv_copy(&dg);
    }
    assert_eq!(
        client.peer_close().map(|close| close.error_code),
        Some(CRYPTO_BUFFER_EXCEEDED)
    );
}

#[test]
fn handshake_data_waiting_for_a_gap_is_paid_for_by_the_handshake_budget() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).unwrap();
    }
    let ahead = encode_frames(&[Frame::Crypto {
        offset: 100,
        data: vec![0; 50],
    }]);
    let datagram = forge_packet(&mut client, HANDSHAKE, &ahead);
    server.recv_copy(&datagram).unwrap();
    let waiting = &server.spaces[HANDSHAKE].crypto_in;
    assert!(waiting.has_pending());
    assert_eq!(waiting.paid(), Some(waiting.retained_payload_bytes()));
}

#[test]
fn handshake_data_at_a_finished_level_is_only_accepted_as_retransmission() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    assert_eq!(server.tls_receive_level(), Level::Handshake);
    let received = server.spaces[INITIAL].crypto_in.received();
    assert!(received > 0, "ClientHello 를 받지 못했습니다");

    let retransmission = encode_frames(&[Frame::Crypto {
        offset: 0,
        data: vec![0; received as usize],
    }]);
    assert_eq!(server.process_packet(INITIAL, 100, &retransmission), Ok(()));
    let beyond = encode_frames(&[Frame::Crypto {
        offset: received,
        data: vec![0],
    }]);
    assert_eq!(
        server.process_packet(INITIAL, 101, &beyond),
        Err(QuicError::Frame)
    );
}

fn answered_client() -> (Connection, [Vec<u8>; 2]) {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    let flight: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
    let answer = sent_crypto(&server, &flight);
    assert!(answer.iter().all(|data| !data.is_empty()));
    (client, answer)
}

#[test]
fn bytes_left_behind_a_level_change_are_a_protocol_violation() {
    let (mut client, [mut hello, _]) = answered_client();
    hello.extend_from_slice(&[8, 0]);
    assert_eq!(client.on_crypto(INITIAL, 0, hello), Err(QuicError::Frame));

    let (mut client, [hello, _]) = answered_client();
    let past_a_gap = hello.len() as u64 + 1;
    assert_eq!(client.on_crypto(INITIAL, past_a_gap, vec![0]), Ok(()));
    assert_eq!(client.on_crypto(INITIAL, 0, hello), Err(QuicError::Frame));
}

#[test]
fn handshake_data_ahead_of_the_tls_level_waits_for_it() {
    let (mut client, [hello, handshake]) = answered_client();

    // Data goes in without packets, so set the peer ID as receiving an Initial would.
    client.peer_cids.in_use.cid = cid(b"SERVERID");
    client.opening.as_mut().unwrap().peer_scid = Some(cid(b"SERVERID"));
    assert_eq!(client.on_crypto(HANDSHAKE, 0, handshake), Ok(()));
    assert_eq!(client.tls_receive_level(), Level::Initial);
    assert_eq!(client.on_crypto(INITIAL, 0, hello), Ok(()));
    assert!(
        client.is_handshake_complete() && !client.is_closed(),
        "모아 둔 Handshake 데이터가 TLS 로 넘어가지 않았습니다"
    );
}

#[test]
fn retry_after_handshake_is_ignored() {
    let (mut client, _server) = established_doq_pair();
    let before = client.peer_cids.in_use.cid;
    let retry = crate::testing::build_retry(b"INITDCID", b"CLIENTID", b"NEWSCID1", b"token");

    client.recv_copy(&retry).unwrap();
    assert_eq!(client.peer_cids.in_use.cid, before);
    assert!(client.spaces.get(INITIAL).is_none());
    assert!(client.take_datagram().is_none());
    assert!(!client.is_closed());
}

#[test]
fn a_client_takes_one_genuine_retry() {
    let retry = |odcid: &[u8], scid: &[u8], token_len| {
        crate::testing::build_retry(odcid, b"CLIENTID", scid, &vec![0xab; token_len])
    };
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    client.flush();
    for (name, refused) in [
        ("다른 Initial 의 태그", retry(b"OTHERCID", b"RETRYCID", 8)),
        ("빈 ID", retry(b"INITDCID", b"", 8)),
        ("빈 토큰", retry(b"INITDCID", b"RETRYCID", 0)),
        (
            "너무 긴 토큰",
            retry(b"INITDCID", b"RETRYCID", MAX_RETRY_TOKEN + 1),
        ),
    ] {
        client.recv_copy(&refused).unwrap();
        assert_eq!(client.destination(), b"INITDCID", "{name}");
    }

    client
        .recv_copy(&retry(b"INITDCID", b"RETRYCID", 8))
        .unwrap();
    assert_eq!(client.destination(), b"RETRYCID");
    client
        .recv_copy(&retry(b"INITDCID", b"SECONDID", 8))
        .unwrap();
    assert_eq!(client.destination(), b"RETRYCID");
}

#[test]
fn a_server_takes_no_retry() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let retry = crate::testing::build_retry(b"", b"SERVERID", b"RETRYCID", b"token");
    server.recv_copy(&retry).unwrap();
    assert!(server.destination().is_empty());
}

const REFUSAL: &[u8] = b"\x80\0\0\0\0\x08CLIENTID\x08INITDCID\x6b\x33\x43\xcf";

#[test]
fn a_client_gives_up_on_a_server_without_its_version() {
    let mut client = doq_client();
    client.flush();
    client.recv_copy(REFUSAL).unwrap();
    let why = client.close_detail();
    assert_eq!(
        why.as_deref(),
        Some("Server does not support QUIC version 1")
    );
    assert!(client.is_terminated());
    assert_eq!(client.take_datagram(), None);
}

#[test]
fn a_client_that_heard_from_the_server_ignores_version_negotiation() {
    let mut retried = doq_client();
    let retry = crate::testing::build_retry(b"INITDCID", b"CLIENTID", b"RETRYCID", b"token");
    retried.recv_copy(&retry).unwrap();

    let (mut answered, mut server) = (doq_client(), doq_server());
    deliver(&datagrams(&mut answered), &mut server);
    let first = server.take_datagram().unwrap();
    answered.recv_copy(&first).unwrap();

    let (opened, _) = established_doq_pair();
    for (after, mut client) in [("Retry", retried), ("Initial", answered), ("완료", opened)] {
        client.recv_copy(REFUSAL).unwrap();
        assert!(!client.is_closed(), "{after}");
    }
}

#[test]
fn a_server_takes_no_version_negotiation() {
    let mut server = doq_server();
    let refusal = b"\x80\0\0\0\0\x08SERVERID\0\x6b\x33\x43\xcf";
    server.recv_copy(refusal).unwrap();
    assert!(!server.is_closed());
}

#[test]
fn parameters_must_name_the_connection_ids_used() {
    let naming =
        |original: Option<&[u8]>, initial: Option<&[u8]>, retry: Option<&[u8]>| TransportParams {
            original_destination_connection_id: original.map(cid),
            initial_source_connection_id: initial.map(cid),
            retry_source_connection_id: retry.map(cid),
            ..TransportParams::server_defaults()
        };
    let (used, peer, retried) = (Some(&b"INITDCID"[..]), Some(&b"PEER"[..]), Some(&b"RT"[..]));
    let other = Some(&b"OTHER"[..]);

    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    let opening = client.opening.as_mut().unwrap();
    opening.peer_scid = peer.map(cid);
    opening.retry_scid = retried.map(cid);
    assert!(client.goes_with_handshake(&naming(used, peer, retried)));
    for wrong in [
        naming(None, peer, retried),
        naming(other, peer, retried),
        naming(used, None, retried),
        naming(used, other, retried),
        naming(used, peer, None),
        naming(used, peer, other),
    ] {
        assert!(!client.goes_with_handshake(&wrong), "{wrong:?}");
    }

    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    server.opening.as_mut().unwrap().peer_scid = peer.map(cid);
    assert!(server.goes_with_handshake(&naming(None, peer, None)));
    for wrong in [
        naming(used, peer, None),
        naming(None, None, None),
        naming(None, other, None),
        naming(None, peer, retried),
    ] {
        assert!(!server.goes_with_handshake(&wrong), "{wrong:?}");
    }
}

#[test]
fn each_side_goes_by_what_the_other_announced() {
    for (ours, theirs, idle) in [
        (30_000, 20_000, 20_000),
        (20_000, 30_000, 20_000),
        (30_000, 0, 30_000),
        (0, 30_000, 30_000),
        (0, 0, 0),
    ] {
        let announced = |max_idle_timeout| TransportParams {
            max_idle_timeout,
            ack_delay_exponent: 5,
            max_ack_delay: 77,
            ..TransportParams::server_defaults()
        };
        let mut server = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID",
            announced(theirs),
        );
        let mut client = Connection::new_client(
            client_cfg(vec![b"doq".to_vec()]),
            b"INITDCID",
            b"CLIENTID",
            announced(ours),
        )
        .unwrap();
        pump(&mut client, &mut server);
        for conn in [&client, &server] {
            assert_eq!(conn.idle_timeout_ms, idle, "{ours}ms 와 {theirs}ms");
            assert_eq!(conn.peer_ack_delay_exponent, 5);
            assert_eq!(conn.peer_max_ack_delay_ms, 77);
        }
    }
}

#[test]
fn the_peers_parameters_are_taken_once() {
    let (mut client, [hello, handshake]) = answered_client();
    client.opening.as_mut().unwrap().peer_scid = Some(cid(b"SERVERID"));
    client.on_crypto(INITIAL, 0, hello).unwrap();
    client.on_crypto(HANDSHAKE, 0, handshake).unwrap();
    assert!(client.is_handshake_complete() && client.opening.is_some());

    let raised = client.peer_max_data + 1;
    client.peer_max_data = raised;
    client.pump_tls();
    assert_eq!(client.peer_max_data, raised);
}

#[test]
fn misplaced_preferred_address_is_a_transport_parameter_error() {
    let mut client_tp = TransportParams::server_defaults();
    client_tp.preferred_address = Some(preferred_address(b"PREFERID"));
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        client_tp,
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert_eq!(
        client.peer_close().map(|close| close.error_code),
        Some(TRANSPORT_PARAMETER_ERROR),
        "클라이언트가 보낸 선호 주소를 받아들였습니다"
    );

    let mut server_tp = TransportParams::server_defaults();
    server_tp.preferred_address = Some(preferred_address(b"PREFERID"));
    let mut server =
        Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID", server_tp);
    server.local_cid = Cid::default();
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert_eq!(
        server.peer_close().map(|close| close.error_code),
        Some(TRANSPORT_PARAMETER_ERROR),
        "길이 0 식별자를 고른 서버의 선호 주소를 받아들였습니다"
    );
}

fn server_cfg_resumable(res: &onetdns_tls::ServerResumption) -> Arc<ServerConfig> {
    let mut config = server_cfg(vec![b"doq".to_vec()]);
    Arc::make_mut(&mut config).resumption = Some(res.clone());
    config
}

fn obtain_session(res: &onetdns_tls::ServerResumption) -> onetdns_tls::TlsSession {
    let mut server = Connection::new_server(
        server_cfg_resumable(res),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    client
        .take_new_session()
        .expect("NewSessionTicket로 세션을 받아야")
}

fn accepting_early_data() -> onetdns_tls::ServerResumption {
    onetdns_tls::ServerResumption {
        max_early_data: 0xffff_ffff,
        ..onetdns_tls::ServerResumption::secure_default()
    }
}

fn early_pair(accepts: bool) -> (Connection, Connection) {
    let res = accepting_early_data();
    let client = Connection::new_client(
        ClientConfig {
            session: Some(obtain_session(&res)),
            enable_early_data: true,
            ..client_cfg(vec![b"doq".to_vec()])
        },
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    assert!(client.can_send_early());
    let res = if accepts { res } else { accepting_early_data() };
    let server = Connection::new_server(
        server_cfg_resumable(&res),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    (client, server)
}

#[test]
fn a_query_past_the_remembered_limits_goes_out_under_the_new_ones() {
    let (mut client, mut server) = early_pair(true);
    client.peer_max_streams_bidi = 1;
    let queries = [
        (0, b"\x00\x00 FIRST".to_vec()),
        (4, b"\x00\x00 NEXT".to_vec()),
    ];
    for (stream, query) in &queries {
        client.send_dns_message(*stream, query).unwrap();
    }
    pump(&mut client, &mut server);
    assert_eq!(server.take_stream_requests(), queries);
}

#[test]
fn a_client_skips_its_own_early_data_sent_back_to_it() {
    let (mut client, mut server) = early_pair(true);
    client.send_dns_message(0, b"\x00\x00 QUERY").unwrap();
    let early = protect_long(
        client
            .opening
            .as_ref()
            .unwrap()
            .early_keys
            .as_ref()
            .unwrap(),
        ptype::ZERO_RTT,
        b"CLIENTID",
        b"INITDCID",
        &[],
        0,
        4,
        &encode_frames(&[Frame::Ping, Frame::Padding(8)]),
    );
    while let Some(datagram) = client.take_datagram() {
        server.recv_copy(&datagram).unwrap();
    }
    let answer = server.take_datagram().unwrap();
    client.recv_copy(&[early, answer].concat()).unwrap();
    assert_eq!(client.spaces.app.largest_recv, None);
    assert!(
        client.spaces[INITIAL].largest_recv.is_some(),
        "뒤에 붙은 서버의 Initial 을 읽지 않았습니다"
    );
}

#[test]
fn a_client_sends_lost_early_data_again_with_its_hello() {
    let (mut client, mut server) = early_pair(true);
    let query = b"\x00\x00 QUERY".to_vec();
    client.send_dns_message(0, &query).unwrap();
    let hello = datagrams(&mut client);
    client.on_timeout(client.next_timeout_ms().unwrap());
    let again = datagrams(&mut client);
    assert_eq!(again.len(), hello.len());
    let due = client.next_timeout_ms().unwrap();
    assert!(due > client.now_ms, "지난 시한이 남았습니다: {due}");
    deliver(&again, &mut server);
    assert!(!server.is_handshake_complete());
    assert_eq!(server.take_stream_requests(), [(0, query)]);
}

#[test]
fn frames_queued_as_early_data_all_reach_the_server() {
    for accepts in [true, false] {
        let (mut client, mut server) = early_pair(accepts);
        for stream in [0, 4] {
            client.send_dns_message(stream, b"\x00\x00 QUERY").unwrap();
        }
        client.stop_sending(0, 1);
        while let Some(dg) = client.take_datagram() {
            server.recv_copy(&dg).unwrap();
        }
        client.stop_sending(4, 2);
        while let Some(dg) = server.take_datagram() {
            client.recv_copy(&dg).unwrap();
        }
        assert_eq!(client.early_data_accepted(), accepts);
        let opening = client.opening.as_ref().unwrap();
        assert!(opening.early_frames.is_empty() && opening.early_backup.is_empty());

        pump(&mut client, &mut server);
        assert_eq!(
            client.take_resets(),
            [(0, 1), (4, 2)],
            "받아들임: {accepts}"
        );
    }
}

#[test]
fn zero_rtt_query_delivered_before_handshake_completes() {
    let mut res = onetdns_tls::ServerResumption::secure_default();
    res.max_early_data = 0xffff_ffff;
    let session = obtain_session(&res);
    assert_eq!(session.max_early_data, 0xffff_ffff);

    let mut server2 = Connection::new_server(
        server_cfg_resumable(&res),
        b"SERVERI2",
        TransportParams::server_defaults(),
    );
    let mut cfg = client_cfg(vec![b"doq".to_vec()]);
    cfg.session = Some(session);
    cfg.enable_early_data = true;
    let mut client2 = Connection::new_client(
        cfg,
        b"INITDCI2",
        b"CLIENTI2",
        TransportParams::server_defaults(),
    )
    .unwrap();
    assert!(client2.can_send_early(), "재개 세션이면 0-RTT 송신 가능");

    let dns_query = b"\x00\x00 ZERO-RTT-DNS-QUERY";
    client2.send_dns_message(0, dns_query).unwrap();

    while let Some(dg) = client2.take_datagram() {
        server2.recv_copy(&dg).unwrap();
    }
    assert!(
        !server2.is_handshake_complete(),
        "클라 Finished 전: 서버 핸드셰이크 미완 상태여야"
    );
    let reqs = server2.take_stream_requests();
    assert_eq!(
        reqs.len(),
        1,
        "0-RTT로 질의가 핸드셰이크 완료 전에 도착해야"
    );
    assert_eq!(reqs[0].1, dns_query);

    while let Some(dg) = server2.take_datagram() {
        client2.recv_copy(&dg).unwrap();
    }
    assert!(client2.is_handshake_complete());
    assert!(
        client2.out_frames_app.is_empty(),
        "받아들인 0-RTT 질의를 다시 보내려 합니다"
    );
    pump(&mut client2, &mut server2);
    assert!(server2.is_handshake_complete() && client2.is_handshake_complete());
    assert!(server2.tls.is_none());
    assert!(server2.opening.is_none(), "0-RTT 키를 버리지 않았습니다");
    assert!(server2.is_resumed(), "PSK 재개");
    assert!(client2.is_resumed());
    assert!(server2.early_data_accepted() && client2.early_data_accepted());

    let dns_resp = b"\x00\x00 ZERO-RTT-RESPONSE";
    server2.send_dns_message(0, dns_resp).unwrap();
    while let Some(dg) = server2.take_datagram() {
        client2.recv_copy(&dg).unwrap();
    }
    let resps = client2.take_stream_requests();
    assert_eq!(resps.len(), 1);
    assert_eq!(resps[0].1, dns_resp);
}

#[test]
fn zero_rtt_rejected_replays_in_1rtt() {
    let mut res_a = onetdns_tls::ServerResumption::secure_default();
    res_a.max_early_data = 0xffff_ffff;
    let session = obtain_session(&res_a);

    let res_b = onetdns_tls::ServerResumption::secure_default();
    let mut server2 = Connection::new_server(
        server_cfg_resumable(&res_b),
        b"SERVERI3",
        TransportParams::server_defaults(),
    );
    let mut cfg = client_cfg(vec![b"doq".to_vec()]);
    cfg.session = Some(session);
    cfg.enable_early_data = true;
    let mut client2 = Connection::new_client(
        cfg,
        b"INITDCI3",
        b"CLIENTI3",
        TransportParams::server_defaults(),
    )
    .unwrap();
    assert!(client2.can_send_early());

    let dns_query = b"\x00\x00 REJECTED-EARLY-QUERY";
    client2.send_dns_message(0, dns_query).unwrap();

    pump(&mut client2, &mut server2);
    assert!(server2.is_handshake_complete() && client2.is_handshake_complete());
    assert!(!server2.is_resumed(), "모르는 티켓 → 전체 핸드셰이크");
    assert!(!client2.early_data_accepted(), "0-RTT 거부");

    let reqs = server2.take_stream_requests();
    assert_eq!(reqs.len(), 1, "거부된 0-RTT 질의가 1-RTT로 재전송돼야");
    assert_eq!(reqs[0].1, dns_query);

    server2.send_dns_message(0, b"\x00\x00 OK").unwrap();
    while let Some(dg) = server2.take_datagram() {
        client2.recv_copy(&dg).unwrap();
    }
    assert_eq!(client2.take_stream_requests().len(), 1);
}

#[test]
fn a_hello_retry_request_refuses_early_data_at_once() {
    let mut res = onetdns_tls::ServerResumption::secure_default();
    res.max_early_data = 0xffff_ffff;
    let mut cfg = client_cfg(vec![b"doq".to_vec()]);
    cfg.session = Some(obtain_session(&res));
    cfg.enable_early_data = true;
    cfg.send_key_share = false;
    let mut client = Connection::new_client(
        cfg,
        b"INITDCI5",
        b"CLIENTI5",
        TransportParams::server_defaults(),
    )
    .unwrap();
    let mut server = Connection::new_server(
        server_cfg_resumable(&res),
        b"SERVERI5",
        TransportParams::server_defaults(),
    );
    let (before, after) = (b"\x00\x00 BEFORE", b"\x00\x00 AFTER");
    assert!(client.can_send_early());
    client.send_dns_message(0, before).unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).unwrap();
    }
    assert!(!client.can_send_early());
    assert_eq!(client.bytes_in_flight(), 0);

    client.send_dns_message(4, after).unwrap();
    let used = client.spaces.app.next_pn;
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    assert_eq!(
        client.spaces.app.next_pn, used,
        "거절된 뒤에도 0-RTT 패킷을 보냈습니다"
    );

    pump(&mut client, &mut server);
    assert!(client.is_resumed() && server.is_resumed());
    assert!(!client.early_data_accepted() && !server.early_data_accepted());
    assert_eq!(
        server.take_stream_requests(),
        [(0, before.to_vec()), (4, after.to_vec())]
    );
}

#[test]
fn each_held_hello_waits_until_it_is_answered() {
    for (send_key_share, hellos) in [(true, 1), (false, 2)] {
        let mut server = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID",
            TransportParams::server_defaults(),
        );
        server.hold_hellos();
        let cfg = ClientConfig {
            send_key_share,
            ..client_cfg(vec![b"doq".to_vec()])
        };
        let mut client = Connection::new_client(
            cfg,
            b"INITDCID",
            b"CLIENTID",
            TransportParams::server_defaults(),
        )
        .unwrap();
        assert!(!server.has_hello(), "오지 않은 hello 가 있다고 했습니다");
        for _ in 0..hellos {
            pump(&mut client, &mut server);
            assert!(server.has_hello(), "온 hello 가 기다리지 않습니다");
            assert!(!client.is_handshake_complete());
            server.answer_hello().unwrap();
            assert!(!server.has_hello(), "답한 hello 가 남았습니다");
        }
        pump(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert!(!server.has_hello());
    }
}

#[test]
fn a_held_hello_is_not_acknowledged_apart_from_its_answer() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    server.hold_hellos();
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    let mut datagram = Vec::new();
    while client.next_datagram(&mut datagram) {
        server.recv_datagram(&mut datagram).unwrap();
    }
    assert!(server.has_hello());
    assert!(
        !server.next_datagram(&mut datagram),
        "답에 앞서 ACK 를 보냈습니다"
    );
    server.answer_hello().unwrap();
    assert!(server.next_datagram(&mut datagram));
    client.recv_datagram(&mut datagram).unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}

#[test]
fn a_closed_connection_has_no_hello_to_answer() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    server.hold_hellos();
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(server.has_hello());
    server.close(0, "");
    assert!(!server.has_hello() && server.opening.is_none());
}

#[test]
fn a_held_hello_the_server_cannot_answer_closes_the_connection() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    server.hold_hellos();
    let mut client = Connection::new_client(
        client_cfg(vec![b"other".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(!server.is_closed());
    assert_eq!(
        server.answer_hello(),
        Err(QuicError::Tls(TlsError::NoApplicationProtocol))
    );
    assert!(server.is_closed() && !server.has_hello());
    pump(&mut client, &mut server);
    let close = client.peer_close().expect("종료 사유가 오지 않았습니다");
    assert_eq!(close.error_code, 0x100 + 120);
}

#[test]
/// RFC 9000 forbids rolling back packet numbers after a Retry, as 0-RTT keys survive it.
fn retry_keeps_packet_numbers_and_resends_early_data() {
    use crate::retry::{parse_initial_header, RetryKey};
    use crate::testing::build_retry;

    let mut res = onetdns_tls::ServerResumption::secure_default();
    res.max_early_data = 0xffff_ffff;
    let mut cfg = client_cfg(vec![b"doq".to_vec()]);
    cfg.session = Some(obtain_session(&res));
    cfg.enable_early_data = true;
    let mut client = Connection::new_client(
        cfg,
        b"ORIGDCID",
        b"CLNTSCID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    let query = b"\x00\x00 QUERY-BEFORE-RETRY";
    client.send_dns_message(0, query).unwrap();
    let first_flight: Vec<Vec<u8>> = std::iter::from_fn(|| client.take_datagram()).collect();
    let used = [client.spaces[INITIAL].next_pn, client.spaces.app.next_pn];
    assert!(
        used.iter().all(|&next| next > 0),
        "Initial 과 0-RTT 를 모두 보내지 않아 재려던 것을 재지 못했습니다: {used:?}"
    );

    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let header = parse_initial_header(&first_flight[0]).expect("Initial 파싱");
    let retry_scid = b"RETRYCID";
    let token = RetryKey::generate().issue(ip, header.dcid, retry_scid, 1_000);
    let retry = build_retry(header.dcid, header.scid, retry_scid, &token);
    client.recv_copy(&retry).unwrap();
    assert_eq!(client.bytes_in_flight(), 0);
    assert!(client.spaces.app.sent.is_empty());

    let mut tp = TransportParams::server_defaults();
    tp.original_destination_connection_id = Some(cid(b"ORIGDCID"));
    tp.retry_source_connection_id = Some(cid(retry_scid));
    let mut server = Connection::new_server(server_cfg_resumable(&res), b"AFTERRTY", tp);
    for dg in std::iter::from_fn(|| client.take_datagram()) {
        if packet_kinds(&dg).contains(&"Initial") {
            assert_eq!(
                dg.len(),
                MIN_INITIAL_DATAGRAM,
                "Retry 뒤 Initial 의 데이터그램 크기"
            );
        }
        server.recv_copy(&dg).unwrap();
    }
    assert!(!server.is_handshake_complete());
    assert_eq!(
        server.take_stream_requests(),
        vec![(0, query.to_vec())],
        "Retry 앞에 보낸 0-RTT 질의를 곧바로 다시 보내지 않았습니다"
    );
    for (space, first_unused) in [INITIAL, APP].into_iter().zip(used) {
        let Some(Frame::Ack {
            largest,
            first_range,
            ranges,
            ..
        }) = server.spaces[space].ack(0)
        else {
            panic!("{space} 공간에서 받은 패킷이 없습니다");
        };
        let lowest = ack_ranges(largest, first_range, &ranges)
            .and_then(Iterator::last)
            .map(|(low, _)| low);
        assert!(
            lowest.is_some_and(|pn| pn >= first_unused),
            "Retry 뒤에 {first_unused} 보다 작은 패킷 번호를 다시 썼습니다: {lowest:?}"
        );
    }

    pump(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert!(client.early_data_accepted() && server.early_data_accepted());
    assert!(
        server.take_stream_requests().is_empty(),
        "같은 질의가 두 번 전달됐습니다"
    );
}

#[test]
fn a_resumed_connection_starts_from_the_rtt_of_the_last_one() {
    let res = onetdns_tls::ServerResumption::secure_default();
    let connect = |session| {
        Connection::new_client(
            ClientConfig {
                session,
                ..client_cfg(vec![b"doq".to_vec()])
            },
            b"INITDCID",
            b"CLIENTID",
            TransportParams::server_defaults(),
        )
        .unwrap()
    };
    let first_probe = |session| {
        let mut client = connect(session);
        client.flush();
        client.next_timeout_ms().unwrap()
    };

    let mut client = connect(None);
    let mut server = Connection::new_server(
        server_cfg_resumable(&res),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    while let Some(datagram) = client.take_datagram() {
        server.recv_copy(&datagram).unwrap();
    }
    client.set_now(80);
    pump(&mut client, &mut server);
    let mut session = client.take_new_session().unwrap();
    let rtt = client.srtt_ms();
    assert!((60..=80).contains(&rtt), "왕복 시간을 {rtt} ms 로 쟀습니다");
    assert_eq!(session.rtt_ms, Some(rtt));
    assert_eq!(first_probe(Some(session.clone())), rtt + 4 * (rtt / 2));

    session.rtt_ms = Some(10_000);
    let without_an_rtt = 333 + 4 * (333 / 2);
    assert_eq!(first_probe(Some(session)), without_an_rtt);
    assert_eq!(first_probe(None), without_an_rtt);
}

#[test]
fn resumed_connection_without_early_data() {
    let res = onetdns_tls::ServerResumption::secure_default();
    let session = obtain_session(&res);

    let mut server2 = Connection::new_server(
        server_cfg_resumable(&res),
        b"SERVERI4",
        TransportParams::server_defaults(),
    );
    let mut cfg = client_cfg(vec![b"doq".to_vec()]);
    cfg.session = Some(session);
    cfg.enable_early_data = false;
    let mut client2 = Connection::new_client(
        cfg,
        b"INITDCI4",
        b"CLIENTI4",
        TransportParams::server_defaults(),
    )
    .unwrap();
    assert!(
        !client2.can_send_early(),
        "0-RTT 미제안이면 early 송신 불가"
    );

    pump(&mut client2, &mut server2);
    assert!(client2.is_handshake_complete() && server2.is_handshake_complete());
    assert!(
        client2.is_resumed() && server2.is_resumed(),
        "PSK 재개는 수락"
    );
    assert!(!client2.early_data_accepted());

    client2
        .send_dns_message(0, b"\x00\x00 RESUMED-1RTT")
        .unwrap();
    while let Some(dg) = client2.take_datagram() {
        server2.recv_copy(&dg).unwrap();
    }
    assert_eq!(server2.take_stream_requests().len(), 1);
}

#[test]
fn a_server_keeps_the_identity_its_client_certificate_proved() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["client.example".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &ca, &ca_key)
        .unwrap();
    let server_cfg = ServerConfig {
        client_ca: Some(Arc::new(onetdns_tls::TrustStore::from_ders([ca
            .der()
            .as_ref()]))),
        ..(*server_cfg(vec![b"doq".to_vec()])).clone()
    };
    let mut server = Connection::new_server(
        Arc::new(server_cfg),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let own =
        onetdns_tls::Identity::from_pkcs8(vec![leaf.der().to_vec()], &leaf_key.serialize_der())
            .unwrap();
    let mut client = Connection::new_client(
        onetdns_tls::ClientConfig {
            identity: Some(Arc::new(own)),
            ..client_cfg(vec![b"doq".to_vec()])
        },
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);

    assert!(
        server.is_handshake_complete(),
        "대조군이 무효입니다: 핸드셰이크가 끝나야 합니다"
    );
    let identity = server
        .client_auth_identity()
        .expect("인증서로 인증한 연결은 그 신원을 가져야 합니다");
    assert!(
        identity.starts_with("mtls:"),
        "신원은 인증서 공개 키에서 나와야 합니다: {identity}"
    );
}
