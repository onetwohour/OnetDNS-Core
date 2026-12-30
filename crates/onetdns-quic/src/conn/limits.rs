//! Bounds on datagram sizes and on what a peer can make a connection buffer.

use super::cid::PEER_CID_LIMIT;
use crate::cid::MAX_CID_LEN;
use crate::params::{TransportParams, MAX_STREAMS_LIMIT};
use crate::varint;

/// RFC 9000 floor for a datagram that carries an Initial packet. Servers drop smaller ones, so a
/// small spoofed datagram cannot draw a larger reply; this side pads its own up to it.
pub const MIN_INITIAL_DATAGRAM: usize = 1200;

/// RFC 9000 keeps an endpoint that does no path MTU discovery at or below 1200 bytes, and this side
/// does none. A peer cannot advertise a max_udp_payload_size below 1200, so this also fits what the
/// peer accepts.
///
/// Raising it needs path MTU discovery and must respect the peer's max_udp_payload_size.
pub(super) const MAX_DATAGRAM: usize = 1200;

/// The UDP payload of a 1500-byte Ethernet frame over IPv4. Advertised as max_udp_payload_size and
/// used as the socket read buffer, so a larger datagram is cut short and dropped.
pub const MAX_RECV_UDP_PAYLOAD: u64 = 1500 - 20 - 8;

/// Build-time checks of the two bounds.
const _: [(); 0] = [(); (MAX_RECV_UDP_PAYLOAD < 1200) as usize];
const _: [(); 0] = [(); (MAX_RECV_UDP_PAYLOAD < MAX_DATAGRAM as u64) as usize];

/// Most non-frame bytes in a long header packet, not counting an Initial token: first byte,
/// version, two length-prefixed connection IDs, a 2-byte length, a 4-byte packet number, and a
/// 16-byte tag.
pub(super) const MAX_LONG_HEADER_OVERHEAD: usize = 1 + 4 + 2 * (1 + MAX_CID_LEN) + 2 + 4 + 16;
pub(super) const MAX_SHORT_HEADER_OVERHEAD: usize = 1 + MAX_CID_LEN + 4 + 16;

/// Packet numbers go out in four bytes, the longest encoding, so the peer decodes them however many
/// packets go unacknowledged.
pub(super) const PN_LEN: usize = 4;

/// The packet numbers a space remembers, one bit each of `SpaceState::recv_mask`.
const ACK_WINDOW: u64 = u128::BITS as u64;

/// The longest ACK this side sends, which has no delay: one-byte ranges over every other packet of
/// the window. A gap or length too long for one byte takes up the packets that would make more
/// ranges.
pub(super) const MAX_ACK_FRAME: usize = {
    let ranges = ACK_WINDOW / 2 - 1;
    1 + varint::MAX_LEN + 1 + varint::len(ranges) + 1 + 2 * ranges as usize
};

/// Frame type, error code, offending frame type, and reason length of a CONNECTION_CLOSE.
pub(super) const MAX_CLOSE_FRAME_OVERHEAD: usize = 1 + 8 + 8 + 2;

/// The reason each close frame may carry beside a `token` of this many bytes, when a close datagram
/// carries one in each of an Initial, a Handshake, and a 1-RTT packet.
pub(super) const fn close_reason_room(token: usize) -> usize {
    let frames = MAX_DATAGRAM
        - (MAX_LONG_HEADER_OVERHEAD + 2 + token)
        - MAX_LONG_HEADER_OVERHEAD
        - MAX_SHORT_HEADER_OVERHEAD;
    frames / 3 - MAX_CLOSE_FRAME_OVERHEAD
}

/// Longest address validation token accepted or sent. A client repeats it in every Initial, so it
/// leaves room for the longest ACK, which is never cut, and for three close frames.
pub(crate) const MAX_RETRY_TOKEN: usize = {
    let beside_ack = MAX_DATAGRAM - MAX_LONG_HEADER_OVERHEAD - 2 - MAX_ACK_FRAME;
    let beside_close = MAX_DATAGRAM
        - (MAX_LONG_HEADER_OVERHEAD + 2)
        - MAX_LONG_HEADER_OVERHEAD
        - MAX_SHORT_HEADER_OVERHEAD
        - 3 * MAX_CLOSE_FRAME_OVERHEAD;
    if beside_ack < beside_close {
        beside_ack
    } else {
        beside_close
    }
};
const _: () = assert!(varint::len(MAX_RETRY_TOKEN as u64) == 2);
const _: usize = close_reason_room(MAX_RETRY_TOKEN);

/// Sets what this side advertises. No stream gets a window of its own: the connection window,
/// [`super::Connection::allow_peer_data`], counts every stream up to its highest offset.
pub(super) fn normalize_local_transport_params(mut tp: TransportParams) -> TransportParams {
    tp.max_udp_payload_size = MAX_RECV_UDP_PAYLOAD;
    tp.initial_max_stream_data_bidi_local = varint::MAX;
    tp.initial_max_stream_data_bidi_remote = varint::MAX;
    tp.initial_max_stream_data_uni = varint::MAX;
    tp.initial_max_streams_bidi = tp.initial_max_streams_bidi.min(MAX_STREAMS_LIMIT);
    tp.initial_max_streams_uni = tp.initial_max_streams_uni.min(MAX_STREAMS_LIMIT);
    tp.active_connection_id_limit = PEER_CID_LIMIT;
    tp
}

/// How much the peer's transport parameters let this side send on a stream of each kind.
#[derive(Default)]
pub(super) struct StreamWindows {
    ours_bidi: u64,
    peers_bidi: u64,
    ours_uni: u64,
}

impl StreamWindows {
    /// The parameters are named from the side that sends them.
    pub(super) fn of(tp: &TransportParams) -> Self {
        Self {
            ours_bidi: tp.initial_max_stream_data_bidi_remote,
            peers_bidi: tp.initial_max_stream_data_bidi_local,
            ours_uni: tp.initial_max_stream_data_uni,
        }
    }

    /// `ours` for a stream this side opened, the only ones it sends on that are
    /// unidirectional.
    pub(super) fn first(&self, id: u64, ours: bool) -> u64 {
        if id & 0x02 != 0 {
            self.ours_uni
        } else if ours {
            self.ours_bidi
        } else {
            self.peers_bidi
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/limits.rs"]
mod tests;
