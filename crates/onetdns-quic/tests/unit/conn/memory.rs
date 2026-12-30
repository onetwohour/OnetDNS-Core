use super::*;
use std::sync::Arc;

use crate::conn::testing::{client_cfg, pump, server_cfg};

#[test]
fn server_connection_keeps_tls_config_shared_through_initial() {
    let config = server_cfg(vec![b"doq".to_vec()]);
    let certificate = config.cert_chain[0].as_ptr();
    let mut server = Connection::new_server(
        config.clone(),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    assert!(Arc::ptr_eq(server.cfg_server.as_ref().unwrap(), &config));
    assert_eq!(
        server.cfg_server.as_ref().unwrap().cert_chain[0].as_ptr(),
        certificate
    );

    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();
    let initial = client.take_datagram().unwrap();
    server.recv_copy(&initial).unwrap();

    assert!(
        server.cfg_server.is_none(),
        "설정은 핸드셰이크 상태기로 이동합니다"
    );
    assert_eq!(
        Arc::strong_count(&config),
        2,
        "Initial 처리 뒤에도 공유 Arc 하나만 연결이 소유해야 합니다"
    );
}

#[test]
/// Results read from outside must survive the release.
fn server_releases_completed_tls_state_and_config_generation() {
    let config = server_cfg(vec![b"doq".to_vec()]);
    let mut server = Connection::new_server(
        config.clone(),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        b"CLIENTID".to_vec(),
        TransportParams::server_defaults(),
    )
    .unwrap();

    pump(&mut client, &mut server);

    assert!(server.is_handshake_complete());
    assert!(server.tls_server.is_none());
    assert_eq!(server.alpn(), Some(b"doq".as_slice()));
    assert!(!server.is_resumed());
    assert!(!server.early_data_accepted());
    assert_eq!(
        Arc::strong_count(&config),
        1,
        "핸드셰이크가 끝나면 연결이 TLS 설정 세대까지 놓아야 합니다"
    );
}

#[test]
fn retained_memory_counts_capacity_after_clear() {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID".to_vec(),
        TransportParams::server_defaults(),
    );
    let baseline = server.retained_payload_bytes();

    server.retry_token = vec![0; 4 * 1024];
    server.reset_streams = std::collections::VecDeque::with_capacity(64);
    server.reset_streams.push_back((0, 0));
    let retained = server.retained_payload_bytes();
    let minimum_growth = server.retry_token.capacity().saturating_add(
        server
            .reset_streams
            .capacity()
            .saturating_mul(std::mem::size_of::<(u64, u64)>()),
    );
    assert!(retained >= baseline.saturating_add(minimum_growth));

    server.retry_token.clear();
    server.reset_streams.clear();
    assert_eq!(server.retained_payload_bytes(), retained);
}
