use super::cid::PEER_CID_LIMIT;
use crate::params::{TransportParams, DEFAULT_MAX_ACK_DELAY_MS, MAX_STREAMS_LIMIT};
use crate::sizes::MAX_RECV_UDP_PAYLOAD;
use crate::varint;

/// Windows ends a wait at a tick, of 64 a second.
const WAIT_OVERRUN_MS: u64 = if cfg!(windows) { 16 } else { 1 };

/// Peers allow for the default delay anyway, so waiting this long slows no loss recovery.
pub(super) const ACK_DELAY_MS: u64 = DEFAULT_MAX_ACK_DELAY_MS - WAIT_OVERRUN_MS;

/// No stream has a window of its own: the connection's counts them all.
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
