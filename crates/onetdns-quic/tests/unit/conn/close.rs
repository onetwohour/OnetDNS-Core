use super::*;
use std::sync::Arc;

use onetdns_tls::ClientConfig;

use crate::conn::error::{
    CONNECTION_ID_LIMIT_ERROR, CRYPTO_ERROR, FINAL_SIZE_ERROR, FRAME_ENCODING_ERROR,
    PROTOCOL_VIOLATION, STREAM_STATE_ERROR,
};
use crate::conn::limits::MAX_DATAGRAM;
use crate::conn::recv::PacketKind;
use crate::conn::testing::{
    client_after_longest_retry, client_cfg, encode_frames, established_doq_pair, forge_packet,
    issued_cid, issued_token, new_cid, packet_kinds, pump, sent_frames, server_cfg,
};
use crate::frame;
use crate::params::TransportParams;

#[test]
/// Without it the peer waits until its idle deadline. RFC 9250 has DoQ send CONNECTION_CLOSE on
/// protocol violations, which needs a way to send it.
fn closing_tells_the_peer_why() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert!(!client.is_closed());

    server.close(0x2, "malformed DNS message");
    assert!(server.is_closed());
    let mut delivered = false;
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).expect("client recv");
        delivered = true;
    }
    assert!(delivered, "닫으면서 아무것도 내보내지 않았습니다");
    assert!(client.is_closed(), "상대가 닫힌 것을 알지 못했습니다");
    let peer = client.peer_close().expect("종료 사유가 오지 않았습니다");
    assert_eq!(peer.error_code, 0x2);
    assert_eq!(peer.frame_type, None, "응용 계층 종료여야 합니다");
    assert_eq!(peer.reason, b"malformed DNS message");

    // A second call sends nothing more.
    server.close(0x2, "again");
    assert!(server.take_datagram().is_none());
}

#[test]
/// Under the same conditions as other frames, the close would go silent exactly when it
/// matters: when the window is full because the peer got no replies, which is when the peer
/// waits until its deadline.
fn closing_is_not_held_back_by_the_congestion_window() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(server.is_handshake_complete());

    // Sets a full window directly: traffic would hit stream flow control before reaching this
    // condition.
    server.bytes_in_flight = server.cwnd;
    assert!(
        !server.can_send_new(),
        "윈도우를 채우지 못해 이 테스트가 재려던 것을 측정하지 못했습니다"
    );

    server.out_frames_app.push(Frame::Ping);
    server.spaces[APP].rtx.push(Frame::Ping);
    server.close(0x2, "closed while blocked");
    assert!(
        server.out_frames_app.is_empty() && server.spaces[APP].rtx.is_empty(),
        "닫은 연결이 다시는 보내지 못할 출력을 붙들고 있습니다"
    );
    let mut delivered = false;
    while let Some(dg) = server.take_datagram() {
        let _ = client.recv_copy(&dg);
        delivered = true;
    }
    assert!(delivered, "윈도우가 찼다고 종료 사유를 삼켰습니다");
    assert_eq!(
        client.peer_close().map(|close| close.error_code),
        Some(0x2),
        "상대가 사유를 받지 못했습니다"
    );
}

#[test]
fn peer_connection_close_detail_is_retained() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut payload = Vec::new();
    frame::encode(
        &mut payload,
        &Frame::ConnectionClose {
            error_code: 0x10a,
            frame_type: None,
            reason: b"bad settings".to_vec(),
        },
    );

    conn.process_packet(APP, 0, &payload).unwrap();

    assert!(conn.is_closed());
    assert_eq!(
        conn.peer_close(),
        Some(&PeerClose {
            error_code: 0x10a,
            frame_type: None,
            reason: b"bad settings".to_vec(),
        })
    );
}

#[test]
/// Dropping silently would leave the peer waiting until its idle deadline. RFC 9001 sends the
/// TLS alert plus 0x100 in CONNECTION_CLOSE.
fn tls_rejection_reaches_the_peer_as_a_crypto_error() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        ClientConfig {
            server_name: "other.example".to_string(),
            ..client_cfg(vec![b"doq".to_vec()])
        },
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    let mut rejected = None;
    while let Some(dg) = server.take_datagram() {
        if let Err(error) = client.recv_copy(&dg) {
            rejected = Some(error);
            break;
        }
    }
    assert_eq!(rejected, Some(QuicError::Tls(TlsError::BadCert)));
    assert!(client.is_closed());

    let mut delivered = false;
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
        delivered = true;
    }
    assert!(delivered, "TLS 가 거부한 뒤 아무것도 내보내지 않았습니다");
    assert_eq!(
        server.peer_close(),
        Some(&PeerClose {
            error_code: CRYPTO_ERROR + 42,
            frame_type: Some(0),
            reason: b"TLS handshake failed: Invalid certificate or public key".to_vec(),
        })
    );
}

#[test]
/// The server does not know which keys the client has, and the client drops its Initial keys
/// after sending a Handshake packet, so a close only in Initial would never reach it. Other
/// pending output must not go out with it.
fn closing_before_confirmation_uses_every_space_with_keys() {
    let ca = rcgen::generate_simple_self_signed(vec!["client.example".to_string()]).unwrap();
    let mut cfg = (*server_cfg(vec![b"doq".to_vec()])).clone();
    cfg.client_ca = Some(onetdns_tls::TrustStore::from_ders([ca.cert.der().as_ref()]));
    let mut server = Connection::new_server(
        Arc::new(cfg),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).unwrap();
    }

    let mut rejected = None;
    while let Some(dg) = client.take_datagram() {
        if let Err(error) = server.recv_copy(&dg) {
            rejected = Some(error);
            break;
        }
    }
    assert_eq!(
        rejected,
        Some(QuicError::Tls(TlsError::CertificateRequired))
    );
    assert!(
        client.spaces[INITIAL].discarded,
        "클라이언트가 Initial 키를 버리지 않아 이 테스트가 재려던 것을 측정하지 못했습니다"
    );
    // Whether the server still has Initial keys depends on how many datagrams the client's
    // reply took, so the expectation comes from the keys the server actually holds.
    let expected: Vec<&str> = [
        (INITIAL, "Initial"),
        (HANDSHAKE, "Handshake"),
        (APP, "1-RTT"),
    ]
    .into_iter()
    .filter(|(space, _)| server.spaces[*space].send_keys.is_some())
    .map(|(_, kind)| kind)
    .collect();
    assert!(
        expected.contains(&"Handshake") && expected.contains(&"1-RTT"),
        "서버가 Handshake 와 1-RTT 키를 갖추지 않아 이 테스트가 재려던 것을 측정하지 못했습니다"
    );
    let closing: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
    let kinds: Vec<&str> = closing.iter().flat_map(|dg| packet_kinds(dg)).collect();
    assert_eq!(kinds, expected);
    let stray: Vec<Frame> = closing
        .iter()
        .flat_map(|dg| sent_frames(&server, dg))
        .filter(|frame| {
            !matches!(
                frame,
                Frame::Ack { .. } | Frame::ConnectionClose { .. } | Frame::Padding(_)
            )
        })
        .collect();
    assert!(
        stray.is_empty(),
        "닫는 연결이 종료와 확인 말고 다른 프레임도 보냈습니다: {stray:?}"
    );

    for dg in &closing {
        client.recv_copy(dg).unwrap();
    }
    assert_eq!(
        client.peer_close().map(|close| close.error_code),
        Some(CRYPTO_ERROR + 116)
    );
}

#[test]
/// Initial packets travel before the peer is authenticated; RFC 9000 replaces an application
/// close there with APPLICATION_ERROR and an empty reason. Staying silent for lack of 1-RTT
/// keys would leave the peer waiting until its idle deadline.
fn closing_before_the_handshake_conceals_the_application_reason() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }

    client.close(0x2, "application detail");
    assert!(client.is_closed());
    let mut delivered = false;
    while let Some(dg) = client.take_datagram() {
        assert_eq!(packet_kinds(&dg), ["Initial"]);
        assert!(
            dg.len() >= MIN_INITIAL_DATAGRAM,
            "클라이언트가 Initial 종료를 {}바이트 데이터그램으로 보냈습니다",
            dg.len()
        );
        server.recv_copy(&dg).unwrap();
        delivered = true;
    }
    assert!(delivered, "1-RTT 키가 없다고 종료를 알리지 않았습니다");
    assert_eq!(
        server.peer_close(),
        Some(&PeerClose {
            error_code: APPLICATION_ERROR,
            frame_type: Some(0),
            reason: Vec::new(),
        })
    );
}

#[test]
/// A lost close datagram leaves the peer sending. RFC 9000's closing state answers such packets
/// with the close, here only when the received count is a power of two.
fn closing_endpoint_repeats_its_close_to_late_packets() {
    let (mut client, mut server) = established_doq_pair();
    server.close(0x2, "bye");
    let close = server.take_datagram().expect("종료 데이터그램이 없습니다");
    assert!(server.take_datagram().is_none());

    let late = vec![0x40; 100];
    let mut answered = Vec::new();
    for _ in 0..8 {
        server.recv_copy(&late).unwrap();
        let replies: Vec<Vec<u8>> = std::iter::from_fn(|| server.take_datagram()).collect();
        assert!(
            replies.iter().all(|reply| *reply == close),
            "처음과 다른 데이터그램으로 답했습니다"
        );
        answered.push(replies.len());
    }
    assert_eq!(answered, [1, 1, 0, 1, 0, 0, 0, 1]);

    client.recv_copy(&close).unwrap();
    assert_eq!(client.peer_close().map(|close| close.error_code), Some(0x2));
}

#[test]
/// A caller that keeps only the period of a closed connection still tells the peer.
fn a_close_period_taken_at_once_still_sends_the_close() {
    let (mut client, mut server) = established_doq_pair();
    server.close(0x2, "bye");
    let mut period = server.take_close_period().unwrap();
    assert!(server.is_terminated());
    let mut close = Vec::new();
    assert!(period.next_datagram(&mut close));
    client.recv_copy(&close).unwrap();
    assert_eq!(client.peer_close().map(|close| close.error_code), Some(0x2));

    let mut again = vec![0; 100];
    assert!(!period.next_datagram(&mut again) && again.is_empty());
    period.answer(close.len());
    assert!(period.next_datagram(&mut again));
    assert_eq!(again, close);

    let mut draining = client.take_close_period().unwrap();
    draining.answer(close.len());
    assert!(
        !draining.next_datagram(&mut again),
        "draining 상태에서 답했습니다"
    );
}

#[test]
/// Replies are sent without decryption, so without the cap small spoofed packets could use the
/// connection as an amplifier.
fn closing_replies_stay_within_three_times_the_received_bytes() {
    let (_client, mut server) = established_doq_pair();
    server.close(0x2, "bye");
    let mut period = server.take_close_period().unwrap();
    let mut close = Vec::new();
    assert!(period.next_datagram(&mut close));
    let third = close.len().div_ceil(3);
    // Only the first, second, fourth and eighth may draw a reply.
    let answered = [third - 1, 1, 0, 0, third, 0, 0, 0].map(|len| {
        period.answer(len);
        period.next_datagram(&mut Vec::new())
    });
    let paid = [false, true, false, false, false, false, false, true];
    assert_eq!(answered, paid);
}

#[test]
/// RFC 9000's draining state; pending output goes too. Answering a close could make both sides
/// answer each other's close forever.
fn draining_endpoint_sends_nothing() {
    let (mut client, mut server) = established_doq_pair();
    server.close(0x2, "bye");
    let close = server.take_datagram().expect("종료 데이터그램이 없습니다");

    client.send_dns_message(0, b"\x00\x00 QUERY").unwrap();
    client.recv_copy(&close).unwrap();
    assert!(client.is_closed() && !client.is_terminated());
    assert!(
        client.take_datagram().is_none(),
        "쌓여 있던 출력을 보냈습니다"
    );
    for _ in 0..4 {
        client.recv_copy(&[0x40; 100]).unwrap();
        assert!(
            client.take_datagram().is_none(),
            "draining 상태에서 답했습니다"
        );
    }
}

#[test]
/// During the period the connection must stay, so late packets are not taken for a new
/// connection; after it, reporting it as droppable keeps closed connections from holding
/// resources.
fn close_period_ends_after_three_probe_timeouts() {
    let (mut client, mut server) = established_doq_pair();
    server.set_now(1_000);
    let closing = server.base_pto_ms() * 3;
    server.close(0x2, "bye");
    let close = server.take_datagram().expect("종료 데이터그램이 없습니다");
    assert!(!server.is_terminated());
    assert_eq!(server.next_timeout_ms(), Some(1_000 + closing));
    assert!(!server.on_timeout(1_000 + closing - 1));
    assert!(!server.is_terminated());
    assert!(!server.on_timeout(1_000 + closing));
    assert!(server.is_terminated());
    assert_eq!(server.next_timeout_ms(), None);
    server.recv_copy(&[0x40; 100]).unwrap();
    assert!(
        server.take_datagram().is_none(),
        "기간이 끝난 뒤에도 종료로 답했습니다"
    );

    client.set_now(1_000);
    let draining = client.base_pto_ms() * 3;
    client.recv_copy(&close).unwrap();
    assert!(!client.is_terminated());
    client.on_timeout(1_000 + draining - 1);
    assert!(!client.is_terminated());
    client.on_timeout(1_000 + draining);
    assert!(client.is_terminated());
}

/// The client has finished the handshake; the server has not confirmed it. The server holds
/// Handshake and 1-RTT keys and can coalesce both packets in one datagram, and the client can
/// decrypt both. Returns the client and the server.
fn unconfirmed_pair() -> (Connection, Connection) {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).unwrap();
    }
    assert!(
        client.is_handshake_complete()
            && client.spaces[HANDSHAKE].recv_keys.is_some()
            && server.spaces[HANDSHAKE].send_keys.is_some()
            && server.spaces[APP].send_keys.is_some(),
        "Handshake 와 1-RTT 패킷을 함께 주고받을 수 없어 이 테스트가 재려던 것을 측정하지 못했습니다"
    );
    (client, server)
}

#[test]
/// Closing ends every stream, so stream data after it would hand a finished connection's data
/// to the application. The close after it carries the real reason the Handshake copy hid.
fn only_the_close_is_read_from_packets_coalesced_after_a_close() {
    let (mut client, mut server) = unconfirmed_pair();
    let concealed = Frame::ConnectionClose {
        error_code: APPLICATION_ERROR,
        frame_type: Some(0),
        reason: Vec::new(),
    };
    let mut datagram = forge_packet(&mut server, HANDSHAKE, &encode_frames(&[concealed]));
    datagram.extend(forge_packet(
        &mut server,
        APP,
        &encode_frames(&[
            Frame::Stream {
                id: 1,
                offset: 0,
                fin: true,
                data: b"\x00\x07 ANSWER".to_vec(),
            },
            Frame::ConnectionClose {
                error_code: 0x2,
                frame_type: None,
                reason: b"detail".to_vec(),
            },
        ]),
    ));
    client.recv_copy(&datagram).unwrap();

    assert!(client.is_closed());
    assert_eq!(
        client.peer_close(),
        Some(&PeerClose {
            error_code: 0x2,
            frame_type: None,
            reason: b"detail".to_vec(),
        })
    );
    assert!(
        client.take_stream_requests().is_empty(),
        "닫힌 뒤에 붙어 온 스트림 데이터를 받았습니다"
    );
}

#[test]
/// The closing side puts the close in both Handshake and 1-RTT packets and hides the code and
/// reason in the Handshake copy. Keeping only the Handshake copy, which decrypts first, would
/// show every application reason as APPLICATION_ERROR.
fn application_close_before_confirmation_keeps_its_reason() {
    let (mut client, mut server) = unconfirmed_pair();
    server.close(0x2, "application detail");
    let close = server.take_datagram().expect("종료 데이터그램이 없습니다");
    assert!(
        packet_kinds(&close).ends_with(&["Handshake", "1-RTT"]),
        "종료를 Handshake 와 1-RTT 패킷에 함께 싣지 않았습니다: {:?}",
        packet_kinds(&close)
    );
    client.recv_copy(&close).unwrap();
    assert_eq!(
        client.peer_close(),
        Some(&PeerClose {
            error_code: 0x2,
            frame_type: None,
            reason: b"application detail".to_vec(),
        })
    );
}

#[test]
/// RFC 9000 forbids an application close in those packets and has the receiver treat it as a
/// protocol violation; a transport close is still accepted.
fn application_close_in_handshake_packets_is_a_protocol_violation() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let application = encode_frames(&[Frame::ConnectionClose {
        error_code: 0x2,
        frame_type: None,
        reason: b"application".to_vec(),
    }]);
    assert_eq!(
        server.process_packet_kind(INITIAL, 0, &application, PacketKind::Initial),
        Err(QuicError::Frame)
    );
    assert_eq!(
        server.process_packet_kind(HANDSHAKE, 0, &application, PacketKind::Handshake),
        Err(QuicError::Frame)
    );
    assert!(server.peer_close().is_none());

    let transport = encode_frames(&[Frame::ConnectionClose {
        error_code: PROTOCOL_VIOLATION,
        frame_type: Some(0),
        reason: Vec::new(),
    }]);
    assert_eq!(
        server.process_packet_kind(HANDSHAKE, 1, &transport, PacketKind::Handshake),
        Ok(())
    );
    assert!(server.is_closed());
}

/// The transport error code the client gets when the server rejects this payload sent in a
/// 1-RTT packet.
fn transport_code_for(payload: &[u8]) -> u64 {
    let (mut client, mut server) = established_doq_pair();
    let datagram = forge_packet(&mut client, APP, payload);
    assert!(
        server.recv_copy(&datagram).is_err(),
        "서버가 페이로드를 받아들였습니다"
    );
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).unwrap();
    }
    let close = client.peer_close().expect("종료 사유가 오지 않았습니다");
    assert!(close.frame_type.is_some(), "전송 계층 종료여야 합니다");
    close.error_code
}

#[test]
/// One code for everything would not tell the peer what it sent wrong.
#[expect(clippy::too_many_lines)]
fn peer_errors_reach_the_peer_with_their_transport_codes() {
    let count_frame = |frame_type: u64, count: u64| {
        let mut payload = Vec::new();
        crate::varint::write(&mut payload, frame_type);
        crate::varint::write(&mut payload, count);
        payload
    };
    let cases = [
        ("빈 패킷", Vec::new(), PROTOCOL_VIOLATION),
        ("모르는 프레임 종류", vec![0x21], FRAME_ENCODING_ERROR),
        (
            "값이 잘린 프레임",
            vec![frame::ftype::MAX_DATA as u8],
            FRAME_ENCODING_ERROR,
        ),
        (
            "2^60 을 넘는 MAX_STREAMS",
            count_frame(frame::ftype::MAX_STREAMS_BIDI, frame::MAX_STREAM_COUNT + 1),
            FRAME_ENCODING_ERROR,
        ),
        (
            "2^60 을 넘는 STREAMS_BLOCKED",
            count_frame(
                frame::ftype::STREAMS_BLOCKED_UNI,
                frame::MAX_STREAM_COUNT + 1,
            ),
            FRAME_ENCODING_ERROR,
        ),
        (
            "열지 않은 서버 스트림의 데이터",
            encode_frames(&[Frame::Stream {
                id: 1,
                offset: 0,
                fin: false,
                data: vec![1],
            }]),
            STREAM_STATE_ERROR,
        ),
        (
            "받기만 하는 스트림의 STOP_SENDING",
            encode_frames(&[Frame::StopSending {
                id: 2,
                error_code: 0,
            }]),
            STREAM_STATE_ERROR,
        ),
        (
            "보내기만 하는 스트림의 STREAM_DATA_BLOCKED",
            encode_frames(&[Frame::StreamDataBlocked { id: 3, limit: 0 }]),
            STREAM_STATE_ERROR,
        ),
        (
            "최종 크기를 넘는 데이터",
            encode_frames(&[
                Frame::Stream {
                    id: 0,
                    offset: 0,
                    fin: true,
                    data: b"abc".to_vec(),
                },
                Frame::Stream {
                    id: 0,
                    offset: 3,
                    fin: false,
                    data: b"d".to_vec(),
                },
            ]),
            FINAL_SIZE_ERROR,
        ),
        (
            "핸드셰이크를 마친 서버에 보낸 핸드셰이크 데이터",
            encode_frames(&[Frame::Crypto {
                offset: 0,
                data: vec![4, 0, 0, 0],
            }]),
            CRYPTO_ERROR + 10,
        ),
        (
            "핸드셰이크를 마친 서버에 순서가 어긋나게 보낸 핸드셰이크 데이터",
            encode_frames(&[Frame::Crypto {
                offset: 4,
                data: vec![0],
            }]),
            CRYPTO_ERROR + 10,
        ),
        (
            "이쪽 상한을 넘는 연결 식별자",
            encode_frames(&[new_cid(1, 0), new_cid(2, 0)]),
            CONNECTION_ID_LIMIT_ERROR,
        ),
        (
            "확인받지 못한 버림 알림이 상한의 두 배를 넘게 하는 식별자",
            encode_frames(
                &(1..=5)
                    .map(|sequence| new_cid(sequence, sequence))
                    .collect::<Vec<_>>(),
            ),
            CONNECTION_ID_LIMIT_ERROR,
        ),
        (
            "같은 순번에 다른 식별자",
            encode_frames(&[
                new_cid(1, 0),
                Frame::NewConnectionId {
                    sequence: 1,
                    retire_prior_to: 0,
                    cid: issued_cid(9),
                    reset_token: issued_token(1),
                },
            ]),
            PROTOCOL_VIOLATION,
        ),
        (
            "이쪽이 주지 않은 식별자의 RETIRE_CONNECTION_ID",
            encode_frames(&[Frame::RetireConnectionId(1)]),
            PROTOCOL_VIOLATION,
        ),
    ];
    for (case, payload, code) in cases {
        assert_eq!(transport_code_for(&payload), code, "{case}");
    }
}

#[test]
/// Before confirmation the same reason goes in each space with send keys, and the client's
/// Initial also carries the Retry token, so an untruncated reason would exceed the limit.
fn close_datagrams_stay_within_the_datagram_limit() {
    let long_reason = "x".repeat(4 * MAX_DATAGRAM);

    let (mut client, _) = client_after_longest_retry();
    while client.take_datagram().is_some() {}
    client.close_on_error(PROTOCOL_VIOLATION, &long_reason);
    let close = client.take_datagram().expect("종료 데이터그램이 없습니다");
    assert_eq!(packet_kinds(&close), ["Initial"]);
    assert!(
        (MIN_INITIAL_DATAGRAM..=MAX_DATAGRAM).contains(&close.len()),
        "클라이언트가 {}바이트 종료 데이터그램을 보냈습니다",
        close.len()
    );

    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    while server.take_datagram().is_some() {}
    server.close_on_error(PROTOCOL_VIOLATION, &long_reason);
    let close = server.take_datagram().expect("종료 데이터그램이 없습니다");
    assert_eq!(packet_kinds(&close), ["Initial", "Handshake", "1-RTT"]);
    assert!(
        close.len() <= MAX_DATAGRAM,
        "서버가 {}바이트 종료 데이터그램을 보냈습니다",
        close.len()
    );
    client.recv_copy(&close).unwrap();
    let reason = client.peer_close().map(|close| close.reason.clone());
    assert_eq!(reason, Some(vec![b'x'; close_reason_room(0)]));
}

#[test]
/// When padding pushes the Initial's length value to 64 or more, the field grows by a byte;
/// without padding that much less, the datagram would be 1201 bytes.
fn short_client_close_is_padded_to_exactly_the_minimum() {
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    while client.take_datagram().is_some() {}
    client.close(0x2, "");
    let close = client.take_datagram().expect("종료 데이터그램이 없습니다");
    assert_eq!(close.len(), MIN_INITIAL_DATAGRAM);
}

#[test]
/// The truncated reason must still be UTF-8.
fn close_reason_is_cut_on_a_character_boundary() {
    let server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let room = close_reason_room(0);
    let cut = server.close_reason(&"가".repeat(room));
    assert!(cut.len() <= room && cut.len() > room - 3);
    assert!(std::str::from_utf8(&cut).is_ok());
    assert_eq!(server.close_reason("bye"), b"bye");
}
