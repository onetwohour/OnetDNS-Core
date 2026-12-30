use super::*;
use crate::conn::queue::OutFrame;
use crate::conn::spaces::APP;
use crate::conn::testing::{
    cid, client_cfg, deliver_query, encode_frames, established_doq_pair, forge_packet, issued_cid,
    issued_token, new_cid, peer_sequences, preferred_address, pump, server_cfg,
};
use crate::frame;
use crate::params::TransportParams;

#[test]
fn server_reset_token_is_installed_from_transport_parameters() {
    let token = [0xa5; 16];
    let mut server_tp = TransportParams::server_defaults();
    server_tp.stateless_reset_token = Some(token);
    let mut server =
        Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID", server_tp);
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);

    assert_eq!(client.peer_cids.in_use.reset_token, Some(token));
    client.recv_copy(&token).unwrap();
    assert!(client.reset_received());
    assert!(client.is_closed());
}

#[test]
fn stateless_reset_closes_connection() {
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    let token = [0x5Au8; 16];
    client.peer_cids.in_use.reset_token = Some(token);
    assert!(!client.is_closed());

    let mut dg = vec![0x40u8; 30];
    dg.extend_from_slice(&token);
    client.recv_copy(&dg).unwrap();
    assert!(
        client.reset_received() && client.is_closed(),
        "리셋 인지 → 종료"
    );
    assert!(
        client.take_datagram().is_none() && !client.is_terminated(),
        "상태 없는 재설정을 받으면 아무것도 보내지 않는 draining 기간에 들어가야 합니다"
    );
}

#[test]
/// A peer that never acknowledges keeps the congestion window full, so nothing queued leaves.
/// Each PATH_CHALLENGE must not add a PATH_RESPONSE to that queue; the newest one is enough.
fn unacknowledged_path_challenges_queue_one_response() {
    let (mut client, mut server) = established_doq_pair();
    server.bytes_in_flight = server.cwnd;
    let mut newest = [0u8; 8];
    for round in 0..20u8 {
        let mut payload = Vec::new();
        for index in 0..100u8 {
            newest = [round, index, 0, 0, 0, 0, 0, 0];
            frame::encode(&mut payload, &Frame::PathChallenge(newest));
        }
        server
            .recv_copy(&forge_packet(&mut client, APP, &payload))
            .unwrap();
        while server.take_datagram().is_some() {}
    }
    assert_eq!(
        server.out_limits.len(),
        1,
        "보내지 못한 PATH_RESPONSE 가 쌓였습니다"
    );
    assert_eq!(
        server.out_limits.iter().next(),
        Some(&Frame::PathResponse(newest).into()),
        "가장 최근 도전에 답해야 합니다"
    );
}

fn deliver_frames(
    client: &mut Connection,
    server: &mut Connection,
    frames: &[Frame],
) -> Result<(), QuicError> {
    let datagram = forge_packet(client, APP, &encode_frames(frames));
    server.recv_copy(&datagram)
}

#[test]
/// RFC 9000 says to stop using such an ID and send RETIRE_CONNECTION_ID. Using it would send
/// packets the peer no longer accepts, and a reset token is not checked against a retired ID.
/// An ID arriving late with a retired sequence is retired at once.
fn peer_connection_ids_are_retired_as_the_peer_asks() {
    let (mut client, mut server) = established_doq_pair();
    assert_eq!(peer_sequences(&server), [0]);

    deliver_frames(&mut client, &mut server, &[new_cid(1, 0)]).unwrap();
    deliver_frames(&mut client, &mut server, &[new_cid(1, 0)])
        .expect("재전송으로 다시 온 같은 프레임을 오류로 처리했습니다");
    assert_eq!(peer_sequences(&server), [0, 1]);
    assert_eq!(server.destination(), b"CLIENTID");
    while server.take_datagram().is_some() {}

    deliver_frames(&mut client, &mut server, &[new_cid(2, 2)]).unwrap();
    assert_eq!(peer_sequences(&server), [2]);
    assert_eq!(server.peer_cids.in_use.cid, issued_cid(2));
    assert_eq!(server.peer_cids.in_use.reset_token, Some(issued_token(2)));
    assert_eq!(server.peer_cids.retiring, [0, 1]);
    let datagram = server.take_datagram().expect("버림 알림 데이터그램");
    let mut announced: Vec<u64> = server
        .spaces
        .app
        .sent
        .kept()
        .filter_map(|frame_value| match frame_value {
            OutFrame::Frame(Frame::RetireConnectionId(sequence)) => Some(*sequence),
            _ => None,
        })
        .collect();
    announced.sort_unstable();
    assert_eq!(
        announced,
        [0, 1],
        "버린 식별자를 상대에게 알리지 않았습니다"
    );
    assert_eq!(
        &datagram[1..9],
        &issued_cid(2)[..],
        "버린 식별자로 계속 보냈습니다"
    );

    let largest = server.spaces.app.next_pn - 1;
    let ack = Frame::Ack {
        largest,
        delay: 0,
        first_range: largest,
        ranges: Vec::new(),
    };
    deliver_frames(&mut client, &mut server, &[ack]).unwrap();
    assert!(server.peer_cids.retiring.is_empty());

    deliver_frames(&mut client, &mut server, &[new_cid(1, 0)]).unwrap();
    assert_eq!(peer_sequences(&server), [2]);
    assert_eq!(
        server.peer_cids.retiring,
        [1],
        "이미 버린 순번으로 온 식별자를 버린다고 알리지 않았습니다"
    );

    let mut stale = vec![0x40u8; 30];
    stale.extend_from_slice(&issued_token(1));
    server.recv_copy(&stale).unwrap();
    assert!(
        !server.reset_received(),
        "버린 식별자의 토큰으로 재설정을 받아들였습니다"
    );
    let mut current = vec![0x40u8; 30];
    current.extend_from_slice(&issued_token(2));
    server.recv_copy(&current).unwrap();
    assert!(server.reset_received());
}

#[test]
/// RFC 9000 makes a sequence or an ID that comes again with other content a protocol violation.
fn an_issued_connection_id_never_changes() {
    let issued = |sequence, id, token| Frame::NewConnectionId {
        sequence,
        retire_prior_to: 0,
        cid: issued_cid(id),
        reset_token: issued_token(token),
    };
    for changed in [issued(2, 1, 1), issued(1, 2, 1), issued(1, 1, 2)] {
        let (mut client, mut server) = established_doq_pair();
        deliver_frames(&mut client, &mut server, &[issued(1, 1, 1)]).unwrap();
        assert_eq!(
            deliver_frames(&mut client, &mut server, std::slice::from_ref(&changed)),
            Err(QuicError::Frame),
            "{changed:?}"
        );
    }
}

#[test]
fn the_smallest_sequence_left_takes_over() {
    let (mut client, mut server) = established_doq_pair();
    deliver_frames(&mut client, &mut server, &[new_cid(1, 0)]).unwrap();
    deliver_frames(&mut client, &mut server, &[new_cid(2, 1)]).unwrap();
    assert_eq!(peer_sequences(&server), [1, 2]);
}

#[test]
/// NEW_CONNECTION_ID frames come out of order too, so an ID retired once stays retired, and it is
/// announced once until the peer acknowledges that.
fn a_late_connection_id_stays_retired() {
    let (mut client, mut server) = established_doq_pair();
    for late in [new_cid(2, 2), new_cid(3, 0), new_cid(1, 0), new_cid(1, 0)] {
        deliver_frames(&mut client, &mut server, &[late]).unwrap();
    }
    assert_eq!(peer_sequences(&server), [2, 3]);
    assert_eq!(server.peer_cids.retiring, [0, 1]);
}

#[test]
fn retirements_the_peer_never_acknowledges_are_bounded() {
    let (mut client, mut server) = established_doq_pair();
    let most = 2 * PEER_CID_LIMIT;
    for sequence in 1..=most {
        let next = new_cid(sequence, sequence);
        deliver_frames(&mut client, &mut server, &[next]).unwrap();
    }
    assert_eq!(server.peer_cids.retiring.len() as u64, most);
    assert_eq!(
        deliver_frames(&mut client, &mut server, &[new_cid(most + 1, most + 1)]),
        Err(QuicError::ConnectionIdLimit)
    );
}

#[test]
/// RFC 9000 requires PROTOCOL_VIOLATION when a sender using a zero-length destination ID
/// receives this frame.
fn new_connection_id_is_refused_by_a_zero_length_sender() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"",
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(server.is_handshake_complete() && server.destination().is_empty());
    assert_eq!(
        deliver_frames(&mut client, &mut server, &[new_cid(1, 0)]),
        Err(QuicError::Frame)
    );
}

#[test]
/// That ID is issued by the peer too and counts toward this side's limit; leaving it out would
/// miss a server over the limit. Announcing the same ID again with NEW_CONNECTION_ID is not an
/// error.
fn preferred_address_connection_id_counts_as_sequence_one() {
    let mut tp = TransportParams::server_defaults();
    tp.preferred_address = Some(preferred_address(b"PREFERID"));
    let mut server = Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID", tp);
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_handshake_confirmed());
    assert_eq!(peer_sequences(&client), [0, 1]);

    let repeated = Frame::NewConnectionId {
        sequence: 1,
        retire_prior_to: 0,
        cid: cid(b"PREFERID"),
        reset_token: [0x3c; 16],
    };
    let datagram = forge_packet(&mut server, APP, &encode_frames(&[repeated]));
    client.recv_copy(&datagram).unwrap();

    let datagram = forge_packet(&mut server, APP, &encode_frames(&[new_cid(2, 0)]));
    assert_eq!(
        client.recv_copy(&datagram),
        Err(QuicError::ConnectionIdLimit)
    );
}

#[test]
/// The server sends such a client short header packets with no destination ID and checks
/// initial_source_connection_id as zero length.
fn client_with_zero_length_connection_id_exchanges_query() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"",
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_handshake_confirmed() && server.is_handshake_complete());
    assert!(server.destination().is_empty());

    deliver_query(&mut client, &mut server, 0);
    server.send_dns_message(0, b"\x00\x00 RESPONSE").unwrap();
    while let Some(datagram) = server.take_datagram() {
        client.recv_copy(&datagram).unwrap();
    }
    let responses = client.take_stream_requests();
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].1, b"\x00\x00 RESPONSE");
}
