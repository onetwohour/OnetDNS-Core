use super::*;
use onetdns_tls::engine::Secret;
use onetdns_tls::msg::consts::{TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256};

use crate::conn::limits::PN_LEN;
use crate::conn::testing::{
    client_cfg, deliver_query, encode_frames, established_doq_pair, forge_packet, pump,
    sent_frames, server_cfg,
};
use crate::frame::{ftype, Frame};
use crate::packet::ptype;
use crate::params::TransportParams;
use crate::testing::{protect_long, protect_short};

#[test]
/// RFC 9001 derives packet keys with the hash of the negotiated suite; protect.rs checks the
/// SHA-384 derivation itself.
fn keys_follow_the_negotiated_suite() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let secret: Vec<u8> = (0..48).collect();
    let pair = |level| SecretPair {
        level,
        client: Secret {
            suite: TLS_AES_256_GCM_SHA384,
            secret: secret.clone(),
        },
        server: Secret {
            suite: TLS_AES_256_GCM_SHA384,
            secret: secret.clone(),
        },
    };
    let suite = Suite::from_tls(TLS_AES_256_GCM_SHA384).unwrap();
    server.install_secrets(pair(Level::Handshake));
    let mut sealed = protect_long(
        &suite.keys(&secret),
        ptype::HANDSHAKE,
        b"SERVERID",
        b"CLIENTID",
        &[],
        0,
        4,
        b"handshake",
    );
    let recv = server.spaces[HANDSHAKE].recv_keys.as_ref().unwrap();
    let opened = packet::unprotect_long(recv, &mut sealed, 0)
        .expect("Handshake 수신 키는 협상한 스위트로 유도해야 합니다");
    assert_eq!(opened.payload, b"handshake");

    server.install_secrets(pair(Level::Application));
    server.update_send_key();
    let send = server.spaces[APP].send_keys.as_ref().unwrap();
    let mut sealed = protect_short(send, b"CLIENTID", 0, 4, b"updated", true);
    let mut expected = suite.keys(&secret);
    expected.packet = suite.packet_key(&suite.next_secret(&secret));
    let (opened, _) = packet::unprotect_short(&expected, &expected.packet, true, &mut sealed, 8, 0)
        .expect("키 업데이트는 다음 비밀값의 키로 바꾸고 헤더 보호 키는 그대로 둬야 합니다");
    assert_eq!(opened.payload, b"updated");
}

#[test]
/// The next receive key opens the packet, but before the handshake completes it is dropped and
/// the phase stays.
fn next_phase_packet_before_the_handshake_completes_is_dropped() {
    let (mut client, mut server) = established_doq_pair();
    client.send_dns_message(0, b"\xAB\xCD Q").unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    server.update_send_key();
    server.send_dns_message(0, b"\xAB\xCD R").unwrap();
    client.handshake_complete = false;
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).unwrap();
    }
    assert!(
        client.take_stream_requests().is_empty(),
        "핸드셰이크가 끝나기 전의 다음 단계 패킷은 버려야 합니다"
    );
    assert!(!client.recv_key_phase);
}

#[test]
/// RFC 9001 allows an update once the handshake is confirmed and the peer has acknowledged a
/// packet from the current phase.
fn key_update_waits_for_confirmation_and_an_acknowledgment() {
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);
    client.handshake_confirmed = false;
    assert!(
        !client.initiate_key_update(),
        "확인 전에는 키를 바꾸면 안 됩니다"
    );
    client.handshake_confirmed = true;
    assert!(client.initiate_key_update());
    assert!(
        !client.initiate_key_update(),
        "새 단계의 패킷이 확인되기 전에는 다시 바꾸면 안 됩니다"
    );
    deliver_query(&mut client, &mut server, 4);
    assert!(
        client.initiate_key_update(),
        "확인을 받으면 다시 바꿀 수 있습니다"
    );
}

#[test]
/// RFC 9001 caps the packets one AES-GCM key may seal, so the key changes before the packet
/// that would pass the cap, and the peer follows.
fn send_key_is_updated_at_its_packet_limit() {
    let ping = |conn: &mut Connection| {
        if !conn.one_rtt_key_ready() {
            return None;
        }
        let mut pkt = Vec::new();
        let pn = conn.spaces[APP].next_pn;
        let packet = packet::begin(&mut pkt, &conn.one_rtt_header(), pn, PN_LEN)?;
        pkt.push(ftype::PING as u8);
        conn.seal_one_rtt(&mut pkt, &packet);
        Some(pkt)
    };
    let (mut client, mut server) = established_doq_pair();
    deliver_query(&mut client, &mut server, 0);
    client.key_update.as_mut().unwrap().sealed = client.suite.confidentiality_limit() - 1;
    let phase = client.send_key_phase;
    ping(&mut client).expect("한도 안의 패킷");
    assert_eq!(
        client.send_key_phase, phase,
        "한도 안에서는 키를 그대로 씁니다"
    );
    let pkt = ping(&mut client).expect("키를 바꾼 뒤의 패킷");
    assert_ne!(
        client.send_key_phase, phase,
        "한도에 이른 키는 바꿔야 합니다"
    );
    server.recv_copy(&pkt).unwrap();
    assert_eq!(server.recv_key_phase, client.send_key_phase);

    let phase = client.send_key_phase;
    ping(&mut client).expect("새 키는 봉인한 패킷을 처음부터 셉니다");
    assert_eq!(client.send_key_phase, phase);
}

#[test]
/// RFC 9001 has a connection stop being used once its key may seal no more packets and may not
/// be updated yet: nothing more goes out, not even a close or the packets built before.
fn spent_key_that_may_not_change_stops_the_connection() {
    let (mut client, _server) = established_doq_pair();
    client.key_update.as_mut().unwrap().sealed = client.suite.confidentiality_limit() - 1;
    client.spaces[APP].largest_acked = None;
    client.send_dns_message(0, &[0; 2000]).unwrap();
    assert_eq!(client.take_datagram(), None);
    assert!(client.is_closed());
}

#[test]
/// RFC 9001 counts received packets that fail authentication and closes the connection with
/// AEAD_LIMIT_REACHED once they pass the AEAD's integrity limit. A packet too short to try a
/// key on is not counted.
fn failed_authentications_past_the_integrity_limit_close_the_connection() {
    let (mut client, mut server) = established_doq_pair();
    let ping = encode_frames(&[Frame::Ping]);
    let mut forged = || {
        let mut datagram = forge_packet(&mut client, APP, &ping);
        *datagram.last_mut().unwrap() ^= 1;
        datagram
    };
    let limit = server.suite.integrity_limit();
    server.auth_failures = limit - 1;
    assert_eq!(server.recv_copy(&forged()), Ok(()));
    assert_eq!(
        server.auth_failures, limit,
        "인증에 실패한 패킷을 세야 합니다"
    );

    let sample_end = 1 + server.local_cid.len() + 20;
    assert_eq!(server.recv_copy(&forged()[..sample_end - 1]), Ok(()));
    assert_eq!(
        server.auth_failures, limit,
        "키를 대 보지 못한 패킷은 세지 않습니다"
    );

    assert_eq!(server.recv_copy(&forged()), Err(QuicError::AeadLimit));
    let close = server.take_datagram().expect("CONNECTION_CLOSE 데이터그램");
    assert!(
        sent_frames(&server, &close).iter().any(|frame| matches!(
            frame,
            Frame::ConnectionClose {
                error_code: 0xf,
                ..
            }
        )),
        "AEAD_LIMIT_REACHED 로 닫아야 합니다"
    );
}

#[test]
/// The limit is the negotiated AEAD's, and packets under long-header keys count as well.
fn integrity_limit_follows_the_negotiated_aead() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let secret = Secret {
        suite: TLS_CHACHA20_POLY1305_SHA256,
        secret: vec![7; 32],
    };
    server.install_secrets(SecretPair {
        level: Level::Handshake,
        client: secret.clone(),
        server: secret,
    });
    let chacha = Suite::from_tls(TLS_CHACHA20_POLY1305_SHA256).unwrap();
    let forged = protect_long(
        &chacha.keys(&[8; 32]),
        ptype::HANDSHAKE,
        b"SERVERID",
        b"CLIENTID",
        &[],
        0,
        4,
        &encode_frames(&[Frame::Ping]),
    );
    server.auth_failures = 1 << 36;
    assert_eq!(server.recv_copy(&forged), Err(QuicError::AeadLimit));
}

#[test]
fn key_update_rotates_and_keeps_data_flowing() {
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
    deliver_query(&mut client, &mut server, 0);

    let before = client.send_key_phase;
    assert!(client.initiate_key_update(), "확인 후 키 업데이트 허용");
    assert_ne!(client.send_key_phase, before, "송신 페이즈 토글");

    client.send_dns_message(4, b"\xAB\xCD Q2-after-KU").unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    let reqs = server.take_stream_requests();
    assert_eq!(reqs.len(), 1, "키 업데이트 후에도 질의 도착");
    assert_eq!(reqs[0].1, b"\xAB\xCD Q2-after-KU");
    assert_eq!(
        server.recv_key_phase, client.send_key_phase,
        "서버 수신 페이즈가 따라옴"
    );

    server.send_dns_message(4, b"\xAB\xCD R2").unwrap();
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).unwrap();
    }
    let resps = client.take_stream_requests();
    assert_eq!(resps.len(), 1);
    assert_eq!(resps[0].1, b"\xAB\xCD R2");
    assert_eq!(
        client.recv_key_phase, client.send_key_phase,
        "서버도 다음 단계 키로 답해야 합니다"
    );
}

#[test]
/// Kept, retransmissions of the finished handshake would take the PTO ahead of application
/// data, and keys and reassembly buffers would stay for the connection's lifetime.
fn confirmed_handshake_discards_initial_and_handshake_spaces() {
    let (client, server) = established_doq_pair();
    for conn in [&client, &server] {
        for space in [INITIAL, HANDSHAKE] {
            let state = &conn.spaces[space];
            assert!(state.discarded, "{:?} 쪽 {space} 공간", conn.role);
            assert!(state.send_keys.is_none() && state.recv_keys.is_none());
            assert!(state.sent.is_empty() && state.rtx.is_empty());
        }
        let app_in_flight: u64 = conn.spaces[APP].sent.iter().map(|packet| packet.size).sum();
        assert_eq!(conn.bytes_in_flight, app_in_flight);
    }
}

#[test]
fn late_initial_does_not_restore_discarded_keys() {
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
    let first_flight = client.take_datagram().expect("첫 Initial");
    server.recv_copy(&first_flight).unwrap();
    pump(&mut client, &mut server);
    assert!(server.spaces[INITIAL].discarded);

    server.recv_copy(&first_flight).unwrap();
    assert!(server.spaces[INITIAL].recv_keys.is_none());
    assert!(server.spaces[INITIAL].send_keys.is_none());
    assert!(!server.is_closed());
    assert!(server.take_datagram().is_none());
}
