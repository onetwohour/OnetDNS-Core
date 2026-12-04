//! Bounds on datagram sizes and on what a peer can make a connection buffer.

use crate::params::TransportParams;

/// RFC 9000 lets a receiver drop Initial packets in smaller datagrams, so without padding the
/// handshake stalls silently with some peers.
pub(super) const MIN_INITIAL_DATAGRAM: usize = 1200;

/// RFC 9000 keeps an endpoint that does no path MTU discovery at or below 1200 bytes, and this side
/// does none. A peer cannot advertise a max_udp_payload_size below 1200, so this also fits what the
/// peer accepts.
///
/// Raising it needs path MTU discovery and must respect the peer's max_udp_payload_size.
pub(super) const MAX_DATAGRAM: usize = 1200;

/// Advertised as max_udp_payload_size, and the socket read buffer must use it too: advertising more
/// lets the peer send datagrams that get truncated, fail authentication, and are dropped, stalling
/// the handshake. Peers doing path MTU discovery may send more than 1200 bytes, so this goes up to
/// a size common internet paths carry unfragmented.
///
/// At least the RFC 9000 minimum of 1200, and no smaller than what this side sends.
pub const MAX_RECV_UDP_PAYLOAD: u64 = 1350;

/// Build-time checks of the two bounds.
const _: [(); 0] = [(); (MAX_RECV_UDP_PAYLOAD < 1200) as usize];
const _: [(); 0] = [(); (MAX_RECV_UDP_PAYLOAD < MAX_DATAGRAM as u64) as usize];

/// Frame bytes per packet, after header and tag.
pub(super) const MAX_PACKET_PAYLOAD: usize = 1000;
pub(super) const STREAM_FRAME_CHUNK: usize = 900;
pub(super) const MAX_RETRY_TOKEN: usize = 256;

/// Most non-frame bytes in a long header packet, not counting an Initial token: first byte,
/// version, two length-prefixed connection IDs of up to 20 bytes, a 2-byte length, a 4-byte packet
/// number, and a 16-byte tag.
pub(super) const MAX_LONG_HEADER_OVERHEAD: usize = 1 + 4 + (1 + 20) + (1 + 20) + 2 + 4 + 16;
pub(super) const MAX_SHORT_HEADER_OVERHEAD: usize = 1 + 20 + 4 + 16;

/// A full long header packet without a token must fit one datagram; the 1 is the empty token length
/// of an Initial.
const _: [(); 0] =
    [(); (MAX_LONG_HEADER_OVERHEAD + 1 + MAX_PACKET_PAYLOAD > MAX_DATAGRAM) as usize];

pub(super) const CRYPTO_CHUNK: usize = 900;
/// Without it, one large offset could hold memory.
pub(super) const MAX_CRYPTO_REASSEMBLY: u64 = 1 << 20;
pub(super) const MAX_STREAM_REASSEMBLY: u64 = 1 << 18;
/// Per-stream caps alone could be bypassed by opening many streams.
pub(super) const MAX_CONNECTION_REASSEMBLY: u64 = 1 << 20;
pub(super) const MAX_CONNECTION_SEND_BUFFER: usize = 1 << 20;
pub(super) const MAX_PENDING_SEND_OPS: usize = 512;
pub(super) const MAX_PENDING_FRAGMENTS: usize = 256;
/// Applies whatever the configuration says.
pub(super) const MAX_STREAMS_HARD: usize = 256;
pub(super) const MAX_ACK_RANGES: usize = 32;
/// Packet numbers remembered for duplicate detection; one u128 bitmap.
pub(super) const MAX_RECV_PACKET_HISTORY: usize = u128::BITS as usize;
/// Peer flow control values are clamped to this.
pub(super) const MAX_FLOW_CONTROL: u64 = 1 << 60;

/// Clamps what this side advertises, whatever the configuration says: a large flow control window
/// lets the peer hold that much of this side's memory.
pub(super) fn normalize_local_transport_params(mut tp: TransportParams) -> TransportParams {
    tp.max_udp_payload_size = MAX_RECV_UDP_PAYLOAD;
    tp.initial_max_data = tp.initial_max_data.min(MAX_CONNECTION_REASSEMBLY);
    tp.initial_max_stream_data_bidi_local = tp
        .initial_max_stream_data_bidi_local
        .clamp(1, MAX_STREAM_REASSEMBLY);
    tp.initial_max_stream_data_bidi_remote = tp
        .initial_max_stream_data_bidi_remote
        .clamp(1, MAX_STREAM_REASSEMBLY);
    tp.initial_max_stream_data_uni = tp
        .initial_max_stream_data_uni
        .clamp(1, MAX_STREAM_REASSEMBLY);
    tp.initial_max_streams_bidi = tp.initial_max_streams_bidi.min(MAX_STREAMS_HARD as u64);
    tp.initial_max_streams_uni = tp.initial_max_streams_uni.min(MAX_STREAMS_HARD as u64);
    tp
}

#[cfg(test)]
mod tests {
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
    /// A mismatch starves the peer or overflows this side.
    fn local_transport_params_match_receive_resource_limits() {
        let mut tp = TransportParams::server_defaults();
        tp.initial_max_data = MAX_CONNECTION_REASSEMBLY + 1;
        tp.initial_max_stream_data_bidi_local = 0;
        tp.initial_max_stream_data_bidi_remote = MAX_STREAM_REASSEMBLY + 1;
        tp.initial_max_stream_data_uni = u64::MAX;
        tp.initial_max_streams_bidi = MAX_STREAMS_HARD as u64 + 1;
        tp.initial_max_streams_uni = u64::MAX;

        let conn =
            Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID".to_vec(), tp);

        assert_eq!(conn.base_tp.initial_max_data, MAX_CONNECTION_REASSEMBLY);
        assert_eq!(conn.base_tp.initial_max_stream_data_bidi_local, 1);
        assert_eq!(
            conn.base_tp.initial_max_stream_data_bidi_remote,
            MAX_STREAM_REASSEMBLY
        );
        assert_eq!(
            conn.base_tp.initial_max_stream_data_uni,
            MAX_STREAM_REASSEMBLY
        );
        assert_eq!(
            conn.base_tp.initial_max_streams_bidi,
            MAX_STREAMS_HARD as u64
        );
        assert_eq!(
            conn.base_tp.initial_max_streams_uni,
            MAX_STREAMS_HARD as u64
        );
    }
}
