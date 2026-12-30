use super::*;
use crate::conn::testing::server_cfg;
use crate::conn::Connection;

#[test]
/// Advertising more would let the peer send datagrams that get truncated, fail authentication,
/// and are dropped silently, stalling a handshake in progress.
fn advertised_datagram_size_never_exceeds_the_buffer_we_read() {
    let asked = TransportParams {
        max_udp_payload_size: 65_527,
        ..TransportParams::server_defaults()
    };
    let normalized = normalize_local_transport_params(asked);
    assert_eq!(normalized.max_udp_payload_size, MAX_RECV_UDP_PAYLOAD);
}

#[test]
fn every_stream_window_is_advertised_at_the_largest_varint() {
    let mut tp = TransportParams::server_defaults();
    tp.initial_max_stream_data_bidi_local = 0;
    tp.initial_max_stream_data_bidi_remote = 1;
    tp.initial_max_stream_data_uni = u64::MAX;
    tp.initial_max_streams_bidi = u64::MAX;
    tp.initial_max_streams_uni = u64::MAX;

    let conn = Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID", tp);

    let opening = conn.opening.as_ref().unwrap();
    let (_, tp) = opening.server.as_ref().unwrap();
    for window in [
        tp.initial_max_stream_data_bidi_local,
        tp.initial_max_stream_data_bidi_remote,
        tp.initial_max_stream_data_uni,
    ] {
        assert_eq!(window, varint::MAX);
    }
    assert_eq!(tp.initial_max_streams_bidi, MAX_STREAMS_LIMIT);
    assert_eq!(tp.initial_max_streams_uni, MAX_STREAMS_LIMIT);
}
