use super::*;

#[test]
fn roundtrip_server_defaults() {
    let mut tp = TransportParams::server_defaults();
    tp.original_destination_connection_id = Cid::new(&[0xde, 0xad, 0xbe, 0xef]);
    tp.initial_source_connection_id = Cid::new(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let bytes = tp.encode();
    let back = TransportParams::decode(&bytes).unwrap();
    assert_eq!(back, tp);
}

#[test]
/// A peer's credit only limits what this side sends, so even the largest value it can write is
/// kept, as one in a MAX_DATA frame is.
fn accepts_the_largest_flow_control_advertisement() {
    let unlimited = (1u64 << 62) - 1;
    let mut bytes = Vec::new();
    put_bytes(
        &mut bytes,
        id::INITIAL_SOURCE_CONNECTION_ID,
        &[1, 2, 3, 4, 5, 6, 7, 8],
    );
    put_int(&mut bytes, id::INITIAL_MAX_DATA, unlimited);
    put_int(
        &mut bytes,
        id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
        unlimited,
    );
    put_int(
        &mut bytes,
        id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
        unlimited,
    );
    put_int(&mut bytes, id::INITIAL_MAX_STREAM_DATA_UNI, unlimited);

    let stream_max = 1u64 << 60;
    put_int(&mut bytes, id::INITIAL_MAX_STREAMS_BIDI, stream_max);
    put_int(&mut bytes, id::INITIAL_MAX_STREAMS_UNI, stream_max);

    let tp = TransportParams::decode(&bytes).expect("2^62-1 흐름제어 + 2^60 스트림 수용");

    assert_eq!(tp.initial_max_data, unlimited);
    assert_eq!(tp.initial_max_stream_data_bidi_local, unlimited);
    assert_eq!(tp.initial_max_stream_data_bidi_remote, unlimited);
    assert_eq!(tp.initial_max_stream_data_uni, unlimited);

    assert_eq!(tp.initial_max_streams_bidi, stream_max);
    assert_eq!(tp.initial_max_streams_uni, stream_max);

    let mut over = Vec::new();
    put_int(&mut over, id::INITIAL_MAX_STREAMS_BIDI, (1u64 << 60) + 1);
    assert!(
        TransportParams::decode(&over).is_none(),
        "2^60 초과 스트림 수는 프로토콜 위반이라 거부해야"
    );
}

#[test]
fn unknown_params_ignored() {
    let mut tp = TransportParams::default();
    tp.initial_max_data = 12345;
    let mut bytes = tp.encode();

    varint::write(&mut bytes, 0x4242);
    varint::write(&mut bytes, 2);
    bytes.extend_from_slice(&[0xAA, 0xBB]);
    let back = TransportParams::decode(&bytes).unwrap();
    assert_eq!(back.initial_max_data, 12345);
}

#[test]
fn disable_active_migration_flag() {
    let mut tp = TransportParams::default();
    tp.disable_active_migration = true;
    let back = TransportParams::decode(&tp.encode()).unwrap();
    assert!(back.disable_active_migration);

    let tp2 = TransportParams::default();
    let back2 = TransportParams::decode(&tp2.encode()).unwrap();
    assert!(!back2.disable_active_migration);
}

#[test]
fn truncated_input_returns_none() {
    let tp = TransportParams::server_defaults();
    let bytes = tp.encode();

    assert!(TransportParams::decode(&bytes[..bytes.len() - 1]).is_none());
}

#[test]
fn empty_is_defaults() {
    assert_eq!(
        TransportParams::decode(&[]).unwrap(),
        TransportParams::default()
    );
}

#[test]
fn duplicate_and_noncanonical_integer_are_rejected() {
    let mut duplicate = Vec::new();
    put_int(&mut duplicate, id::INITIAL_MAX_DATA, 10);
    put_int(&mut duplicate, id::INITIAL_MAX_DATA, 20);
    assert!(TransportParams::decode(&duplicate).is_none());

    let mut trailing = Vec::new();
    varint::write(&mut trailing, id::INITIAL_MAX_DATA);
    varint::write(&mut trailing, 2);
    trailing.extend_from_slice(&[10, 0]);
    assert!(TransportParams::decode(&trailing).is_none());
}

#[test]
fn transport_parameter_ranges_are_enforced() {
    let mut bad = Vec::new();
    put_int(&mut bad, id::MAX_UDP_PAYLOAD_SIZE, 1199);
    assert!(TransportParams::decode(&bad).is_none());

    let mut bad = Vec::new();
    put_int(&mut bad, id::ACK_DELAY_EXPONENT, 21);
    assert!(TransportParams::decode(&bad).is_none());

    let mut bad = Vec::new();
    varint::write(&mut bad, id::DISABLE_ACTIVE_MIGRATION);
    varint::write(&mut bad, 1);
    bad.push(1);
    assert!(TransportParams::decode(&bad).is_none());

    let mut bad = Vec::new();
    put_bytes(&mut bad, id::STATELESS_RESET_TOKEN, &[0; 15]);
    assert!(TransportParams::decode(&bad).is_none());

    let mut bad = Vec::new();
    put_int(&mut bad, id::ACTIVE_CONNECTION_ID_LIMIT, 1);
    assert!(TransportParams::decode(&bad).is_none());
}

#[test]
/// RFC 9000 rejects only max_udp_payload_size below 1200 and active_connection_id_limit below
/// 2; rejecting more would fail handshakes with conforming peers.
fn large_values_the_rfc_allows_are_accepted() {
    let unlimited = (1u64 << 62) - 1;
    let mut bytes = Vec::new();
    put_int(&mut bytes, id::MAX_UDP_PAYLOAD_SIZE, unlimited);
    put_int(&mut bytes, id::ACTIVE_CONNECTION_ID_LIMIT, unlimited);
    let tp = TransportParams::decode(&bytes).expect("규격이 허용한 값을 거부했습니다");
    assert_eq!(tp.max_udp_payload_size, 65527);
    assert_eq!(tp.active_connection_id_limit, unlimited);
}

fn preferred_address(cid: &[u8]) -> PreferredAddress {
    PreferredAddress {
        ipv4: "192.0.2.1:853".parse().unwrap(),
        ipv6: "[2001:db8::1]:853".parse().unwrap(),
        cid: Cid::new(cid).unwrap(),
        reset_token: [0x3c; 16],
    }
}

#[test]
fn preferred_address_roundtrips() {
    let mut tp = TransportParams::server_defaults();
    tp.preferred_address = Some(preferred_address(&[7; 8]));
    assert_eq!(TransportParams::decode(&tp.encode()).unwrap(), tp);
}

#[test]
fn malformed_preferred_address_is_rejected() {
    let mut empty_cid = Vec::new();
    put_bytes(
        &mut empty_cid,
        id::PREFERRED_ADDRESS,
        &preferred_address(&[]).encode(),
    );
    assert!(TransportParams::decode(&empty_cid).is_none());

    let mut value = preferred_address(&[7; 8]).encode();
    value.push(0);
    let mut trailing = Vec::new();
    put_bytes(&mut trailing, id::PREFERRED_ADDRESS, &value);
    assert!(TransportParams::decode(&trailing).is_none());

    value.truncate(value.len() - 2);
    let mut short = Vec::new();
    put_bytes(&mut short, id::PREFERRED_ADDRESS, &value);
    assert!(TransportParams::decode(&short).is_none());
}

#[test]
fn stateless_reset_token_roundtrips() {
    let mut tp = TransportParams::default();
    tp.stateless_reset_token = Some([0xa5; 16]);
    assert_eq!(
        TransportParams::decode(&tp.encode())
            .unwrap()
            .stateless_reset_token,
        Some([0xa5; 16])
    );
}
