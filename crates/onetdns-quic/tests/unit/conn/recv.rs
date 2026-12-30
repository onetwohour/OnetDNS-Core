use super::*;
use crate::conn::limits::MIN_INITIAL_DATAGRAM;
use crate::conn::testing::{
    client_cfg, deliver_query, encode_frames, established_doq_pair, forge_packet,
    forge_packet_with_bits, keyed_server, new_cid, peer_sequences, pump, server_cfg,
};
use crate::frame;
use crate::params::TransportParams;
use crate::protect::Suite;
use crate::testing::{build_retry, protect_long};

impl Connection {
    pub(crate) fn process_packet(
        &mut self,
        space: usize,
        pn: u64,
        payload: &[u8],
    ) -> Result<(), QuicError> {
        let kind = match space {
            INITIAL => PacketKind::Initial,
            HANDSHAKE => PacketKind::Handshake,
            _ => PacketKind::OneRtt,
        };
        self.process_packet_kind(space, pn, payload, kind)
    }
}

#[test]
/// RFC 9000 has a client discard a server Initial that carries a token; it leaves no trace, so a
/// later packet with the same number still counts.
fn client_discards_a_server_initial_that_carries_a_token() {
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
    while let Some(datagram) = client.take_datagram() {
        server.recv_copy(&datagram).unwrap();
    }
    let mut ping = vec![frame::ftype::PING as u8];
    ping.resize(MIN_INITIAL_DATAGRAM, 0);
    let keys = server.spaces[INITIAL].send_keys.as_ref().unwrap();
    let initial = |token: &[u8]| {
        let (dcid, scid) = (&server.peer_cids.in_use.cid, &server.local_cid);
        protect_long(keys, ptype::INITIAL, dcid, scid, token, 0, 4, &ping)
    };

    client.recv_copy(&initial(b"TOKEN")).unwrap();
    assert_eq!(
        client.spaces[INITIAL].largest_recv, None,
        "토큰을 실은 서버 Initial 을 받아들였습니다"
    );
    client.recv_copy(&initial(b"")).unwrap();
    assert_eq!(
        client.spaces[INITIAL].largest_recv,
        Some(0),
        "대조군이 무효입니다. 토큰 없는 서버 Initial 도 받아들이지 않습니다"
    );
}

#[test]
fn a_packet_that_comes_twice_is_taken_once() {
    let (mut client, mut server) = established_doq_pair();
    let ping = forge_packet(&mut client, APP, &encode_frames(&[Frame::Ping]));
    server.recv_copy(&ping).unwrap();
    assert!(
        server.take_datagram().is_some(),
        "대조군이 무효입니다. PING 을 확인하지 않았습니다"
    );
    server.recv_copy(&ping).unwrap();
    assert!(
        server.take_datagram().is_none(),
        "같은 패킷을 다시 받아들였습니다"
    );
}

#[test]
fn padding_alone_draws_no_acknowledgment() {
    let (mut client, mut server) = established_doq_pair();
    let padding = forge_packet(&mut client, APP, &[0; 8]);
    server.recv_copy(&padding).unwrap();
    assert!(server.take_datagram().is_none());
}

#[test]
/// Packets come out of order, so a smaller limit is an older one.
fn limits_the_peer_sends_only_rise() {
    let mut conn = keyed_server();
    conn.send_stream(1, b"answer", true).unwrap();
    for (pn, max) in [(1, 6), (2, 3)] {
        let limits = encode_frames(&[
            Frame::MaxData(max),
            Frame::MaxStreamData { id: 1, max },
            Frame::MaxStreams { uni: false, max },
            Frame::MaxStreams { uni: true, max },
        ]);
        conn.process_packet(APP, pn, &limits).unwrap();
        assert_eq!(conn.peer_max_data, 6);
        assert_eq!(conn.send_streams.peer_max(1), 6);
        assert_eq!(
            (conn.peer_max_streams_bidi, conn.peer_max_streams_uni),
            (6, 6)
        );
    }
}

#[test]
/// A short header packet reads to the datagram's end and is opened where it lies. Trying its
/// plaintext as another packet would count a failed authentication for every good packet, until
/// the connection closed at the AEAD's integrity limit.
fn good_packets_count_no_failed_authentication() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);
    server.send_dns_message(0, b"\x00\x00 RESPONSE").unwrap();
    pump(&mut client, &mut server);
    assert_eq!((client.auth_failures, server.auth_failures), (0, 0));
}

#[test]
/// Acknowledging would let the client drop its Handshake keys; a lost client Finished would
/// then never be resent and the connection would stall. The client resends dropped queries
/// after confirmation.
fn server_ignores_one_rtt_before_handshake_completes() {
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
    while let Some(datagram) = client.take_datagram() {
        server.recv_copy(&datagram).unwrap();
    }
    while let Some(datagram) = server.take_datagram() {
        client.recv_copy(&datagram).unwrap();
    }
    assert!(client.is_handshake_complete());
    let finished: Vec<Vec<u8>> = std::iter::from_fn(|| client.take_datagram()).collect();
    assert!(
        !finished.is_empty(),
        "클라이언트가 Finished 를 보내야 합니다"
    );

    client.send_dns_message(0, b"\x00\x00 QUERY").unwrap();
    let early: Vec<Vec<u8>> = std::iter::from_fn(|| client.take_datagram()).collect();
    assert!(
        !early.is_empty() && early.iter().all(|datagram| datagram[0] & 0x80 == 0),
        "질의가 1-RTT 패킷으로만 나가야 이 시험이 의미가 있습니다"
    );
    for datagram in &early {
        server.recv_copy(datagram).unwrap();
    }
    assert!(!server.is_handshake_complete());
    assert!(
        server.take_stream_requests().is_empty(),
        "핸드셰이크를 끝내기 전에 1-RTT 질의를 처리했습니다"
    );
    assert!(
        server.take_datagram().is_none(),
        "핸드셰이크를 끝내기 전에 1-RTT 패킷에 답했습니다"
    );

    for datagram in &finished {
        server.recv_copy(datagram).unwrap();
    }
    pump(&mut client, &mut server);
    assert!(server.is_handshake_complete() && client.is_handshake_confirmed());
    client.on_timeout(5_000);
    while let Some(datagram) = client.take_datagram() {
        server.recv_copy(&datagram).unwrap();
    }
    assert_eq!(
        server.take_stream_requests().len(),
        1,
        "버린 질의가 다시 오지 않았습니다"
    );
}

#[test]
fn a_packet_carries_only_the_frames_rfc_9000_allows_in_its_kind() {
    use PacketKind::{Handshake, Initial, OneRtt, ZeroRtt};
    let close = |frame_type| Frame::ConnectionClose {
        error_code: 0,
        frame_type,
        reason: Vec::new(),
    };
    let table = [
        (Frame::Padding(1), "IH01"),
        (Frame::Ping, "IH01"),
        (
            Frame::Ack {
                largest: 0,
                delay: 0,
                first_range: 0,
                ranges: Vec::new(),
            },
            "IH_1",
        ),
        (
            Frame::Crypto {
                offset: 0,
                data: Vec::new(),
            },
            "IH_1",
        ),
        (
            Frame::Stream {
                id: 0,
                offset: 0,
                fin: true,
                data: Vec::new(),
            },
            "__01",
        ),
        (
            Frame::ResetStream {
                id: 0,
                error_code: 0,
                final_size: 0,
            },
            "__01",
        ),
        (
            Frame::StopSending {
                id: 0,
                error_code: 0,
            },
            "__01",
        ),
        (Frame::MaxData(1), "__01"),
        (Frame::MaxStreamData { id: 0, max: 1 }, "__01"),
        (Frame::MaxStreams { uni: true, max: 1 }, "__01"),
        (Frame::StreamDataBlocked { id: 0, limit: 0 }, "__01"),
        (Frame::Other(frame::ftype::DATA_BLOCKED), "__01"),
        (Frame::RetireConnectionId(0), "__01"),
        (Frame::PathChallenge([0; 8]), "__01"),
        (Frame::PathResponse([0; 8]), "___1"),
        (Frame::Other(frame::ftype::NEW_TOKEN), "___1"),
        (Frame::HandshakeDone, "___1"),
        (close(Some(0)), "IH01"),
        (close(None), "__01"),
    ];
    for (frame, kinds) in table {
        for (kind, letter) in [
            (Initial, 'I'),
            (Handshake, 'H'),
            (ZeroRtt, '0'),
            (OneRtt, '1'),
        ] {
            assert_eq!(
                kind.may_carry(&frame),
                kinds.contains(letter),
                "{frame:?}, {kind:?}"
            );
        }
    }
}

#[test]
fn zero_rtt_rejects_ack_and_crypto_frames() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut ack = Vec::new();
    frame::encode(
        &mut ack,
        &Frame::Ack {
            largest: 0,
            delay: 0,
            first_range: 0,
            ranges: Vec::new(),
        },
    );
    let mut crypto = Vec::new();
    frame::encode(
        &mut crypto,
        &Frame::Crypto {
            offset: 0,
            data: vec![1],
        },
    );

    assert_eq!(
        conn.process_packet_kind(APP, 0, &ack, PacketKind::ZeroRtt),
        Err(QuicError::Frame)
    );
    assert_eq!(
        conn.process_packet_kind(APP, 1, &crypto, PacketKind::ZeroRtt),
        Err(QuicError::Frame)
    );
}

#[test]
/// Breaking that would allow bypassing the handshake.
fn frame_encryption_level_and_sender_are_enforced() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut stream = Vec::new();
    frame::encode(
        &mut stream,
        &Frame::Stream {
            id: 0,
            offset: 0,
            fin: false,
            data: vec![1],
        },
    );
    let mut done = Vec::new();
    frame::encode(&mut done, &Frame::HandshakeDone);

    assert_eq!(
        server.process_packet_kind(INITIAL, 0, &stream, PacketKind::Initial),
        Err(QuicError::Frame)
    );
    assert_eq!(
        server.process_packet_kind(APP, 0, &done, PacketKind::OneRtt),
        Err(QuicError::Frame)
    );

    let data_blocked = [frame::ftype::DATA_BLOCKED as u8, 0];
    assert_eq!(
        server.process_packet_kind(INITIAL, 1, &data_blocked, PacketKind::Initial),
        Err(QuicError::Frame)
    );
    let new_token = [frame::ftype::NEW_TOKEN as u8, 1, 0xa5];
    assert_eq!(
        server.process_packet_kind(APP, 1, &new_token, PacketKind::OneRtt),
        Err(QuicError::Frame)
    );
}

#[test]
/// No ACK goes out before 1-RTT keys exist, so the packets received meanwhile must keep nothing
/// each.
fn packets_received_before_ack_keys_exist_keep_nothing_each() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut ping = Vec::new();
    frame::encode(&mut ping, &Frame::Ping);
    conn.process_packet_kind(APP, 0, &ping, PacketKind::ZeroRtt)
        .unwrap();
    let kept = conn.retained_payload_bytes();

    for pn in 1..4 * u64::from(u128::BITS) {
        conn.process_packet_kind(APP, pn, &ping, PacketKind::ZeroRtt)
            .unwrap();
    }
    assert_eq!(conn.retained_payload_bytes(), kept);
}

#[test]
fn replayed_protected_packet_delivers_stream_only_once() {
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

    client.send_dns_message(0, b"one-query").unwrap();
    let datagram = client.take_datagram().expect("protected query datagram");
    assert!(client.take_datagram().is_none());
    server.recv_copy(&datagram).unwrap();
    server.recv_copy(&datagram).unwrap();

    assert_eq!(
        server.take_stream_requests(),
        vec![(0, b"one-query".to_vec())]
    );
    assert!(server.take_stream_requests().is_empty());
}

#[test]
/// Without an acknowledgment the server never gets that packet acknowledged: its PTO keeps
/// doubling, and a response lost later goes unnoticed.
fn handshake_done_alone_is_acknowledged() {
    let (mut client, mut server) = established_doq_pair();
    server.out_frames_app.push(Frame::HandshakeDone);
    let datagram = server.take_datagram().expect("HANDSHAKE_DONE 데이터그램");
    assert_eq!(server.spaces.app.sent.len(), 1);

    client.recv_copy(&datagram).unwrap();
    let ack = client
        .take_datagram()
        .expect("HANDSHAKE_DONE 을 받고도 확인을 보내지 않았습니다");
    server.recv_copy(&ack).unwrap();
    assert!(server.spaces.app.sent.is_empty());
}

#[test]
/// RFC 9000 makes setting a reserved bit a connection error once the packet is authenticated, in
/// long headers and short ones alike.
fn authenticated_packet_with_reserved_bits_closes_the_connection() {
    let (mut client, mut server) = established_doq_pair();
    let ping = encode_frames(&[Frame::Ping]);
    let datagram = forge_packet_with_bits(&mut client, APP, &ping, 0x08);
    assert_eq!(server.recv_copy(&datagram), Err(QuicError::Frame));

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
    let mut datagram = forge_packet_with_bits(&mut client, INITIAL, &ping, 0x04);
    datagram.resize(MIN_INITIAL_DATAGRAM, 0);
    assert_eq!(server.recv_copy(&datagram), Err(QuicError::Frame));
}

#[test]
/// RFC 9001 warns that acting on the reserved bits before the packet is authenticated exposes the
/// connection to attacks: anyone could close it with one forged packet.
fn reserved_bits_of_an_unauthenticated_packet_are_ignored() {
    let (mut client, mut server) = established_doq_pair();
    let mut datagram = forge_packet(&mut client, APP, &encode_frames(&[Frame::Ping]));
    datagram[0] ^= 0x10;
    assert_eq!(server.recv_copy(&datagram), Ok(()));
    assert!(!server.is_closed(), "위조한 패킷으로 연결이 닫혔습니다");
}

#[test]
/// Even after the Initial space is dropped, the peer may coalesce an Initial with other
/// packets; stopping at the first would lose the ones after it.
fn packet_after_undecryptable_long_packet_is_processed() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);
    server.send_dns_message(0, b"\x00\x00 RESPONSE").unwrap();
    let response = server.take_datagram().expect("응답 데이터그램");

    let stale_keys = Suite::INITIAL.keys(&[9; 32]);
    let mut datagram = protect_long(
        &stale_keys,
        ptype::INITIAL,
        b"CLIENTID",
        b"SERVERID",
        &[],
        7,
        4,
        &[0u8; 40],
    );
    datagram.extend_from_slice(&response);
    client.recv_copy(&datagram).unwrap();

    let responses = client.take_stream_requests();
    assert_eq!(responses.len(), 1, "앞의 Initial 에서 처리를 멈췄습니다");
}

/// An Initial datagram, padded to the minimum, carrying only PING under this connection's
/// Initial send keys.
fn ping_initial(sender: &Connection, dcid: &[u8], scid: &[u8], pn: u64) -> Vec<u8> {
    let keys = sender.spaces[INITIAL]
        .send_keys
        .as_ref()
        .expect("Initial 송신 키가 없습니다");
    let payload = encode_frames(&[Frame::Ping]);
    let mut datagram = protect_long(keys, ptype::INITIAL, dcid, scid, &[], pn, 4, &payload);
    datagram.resize(MIN_INITIAL_DATAGRAM, 0);
    datagram
}

#[test]
/// Anyone who knows the destination ID can derive Initial keys, so accepting it would let one
/// forged packet redirect this side's traffic. A client that processed a server Initial must
/// drop a Retry as well.
fn later_initial_with_another_source_id_is_discarded() {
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
    let first = client.take_datagram().unwrap();
    server.recv_copy(&first).unwrap();
    let largest = server.spaces[INITIAL].largest_recv;

    let forged = ping_initial(&client, b"INITDCID", b"OTHERCID", 5);
    server.recv_copy(&forged).unwrap();
    assert_eq!(
        server.spaces[INITIAL].largest_recv, largest,
        "다른 출발지 식별자로 온 Initial 을 처리했습니다"
    );
    assert_eq!(server.destination(), b"CLIENTID");

    client
        .recv_copy(&ping_initial(&server, b"CLIENTID", b"SERVERID", 10))
        .unwrap();
    assert_eq!(client.destination(), b"SERVERID");
    client
        .recv_copy(&ping_initial(&server, b"CLIENTID", b"OTHERSID", 11))
        .unwrap();
    assert_eq!(
        client.destination(),
        b"SERVERID",
        "두 번째 서버 Initial 이 목적지를 바꿨습니다"
    );
    assert_eq!(client.spaces[INITIAL].largest_recv, Some(10));

    let retry = build_retry(b"INITDCID", b"CLIENTID", b"NEWSCID1", b"token");
    client.recv_copy(&retry).unwrap();
    assert_eq!(
        client.destination(),
        b"SERVERID",
        "서버 Initial 을 처리한 뒤의 Retry 를 받아들였습니다"
    );
    assert!(client.opening.as_ref().unwrap().retry_scid.is_none());
}

#[test]
/// NEW_CONNECTION_ID and PATH_CHALLENGE may travel in 0-RTT. RETIRE_CONNECTION_ID may not, and
/// receiving it there may be treated as a protocol violation; none of them may appear in
/// Initial or Handshake packets.
fn zero_rtt_carries_connection_id_and_path_challenge_frames() {
    let (_client, mut server) = established_doq_pair();
    let allowed = encode_frames(&[Frame::PathChallenge([7; 8]), new_cid(1, 0)]);
    assert_eq!(
        server.process_packet_kind(APP, 100, &allowed, PacketKind::ZeroRtt),
        Ok(())
    );
    assert_eq!(peer_sequences(&server), [0, 1]);
    assert!(server
        .out_limits
        .iter()
        .any(|frame| *frame == Frame::PathResponse([7; 8]).into()));

    let retire = encode_frames(&[Frame::RetireConnectionId(0)]);
    assert_eq!(
        server.process_packet_kind(APP, 101, &retire, PacketKind::ZeroRtt),
        Err(QuicError::Frame)
    );
    let handshake = encode_frames(&[new_cid(2, 0)]);
    assert_eq!(
        keyed_server().process_packet_kind(HANDSHAKE, 0, &handshake, PacketKind::Handshake),
        Err(QuicError::Frame)
    );
}
