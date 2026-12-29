mod cid;
mod close;
mod error;
mod handshake;
mod keys;
mod limits;
mod memory;
mod queue;
mod ranges;
mod reassembly;
mod recovery;
mod recv;
mod send;
mod sending;
mod streams;
#[cfg(test)]
pub(crate) mod testing;

pub use close::{ClosePeriod, PeerClose};
pub use error::{QuicDiagnostic, QuicError};
pub use limits::{MAX_RECV_UDP_PAYLOAD, MIN_INITIAL_DATAGRAM};

use std::collections::VecDeque;
use std::sync::Arc;

use onetdns_core::memory::CountedMap;
use onetdns_tls::engine::{ClientHandshake, ServerHandshake};
use onetdns_tls::{ClientConfig, ServerConfig};

use crate::params::TransportParams;
use crate::protect::{PacketKeys, Suite};
use cid::PeerCid;
use keys::KeyUpdate;
use limits::normalize_local_transport_params;
use queue::{FrameQueue, SentPackets};
use ranges::StreamRanges;
use reassembly::Reasm;
use recovery::INITIAL_WINDOW;
use sending::SendStreams;
use streams::StreamRecv;

const INITIAL: usize = 0;
const HANDSHAKE: usize = 1;
const APP: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
}

#[derive(Default)]
struct SpaceState {
    send_keys: Option<PacketKeys>,
    recv_keys: Option<PacketKeys>,
    next_pn: u64,
    largest_recv: Option<u64>,
    /// Bit i is set once packet largest_recv - i is received. Replays are checked and ACK frames
    /// built against it.
    recv_mask: u128,
    ack_pending: bool,
    send_crypto_offset: u64,
    out_crypto: Vec<u8>,
    crypto_asm: Reasm,
    /// In order, but TLS does not read this level yet. RFC 9001 has data above TLS's current level
    /// buffered until TLS reaches it.
    crypto_ready: Vec<u8>,

    sent: SentPackets,

    rtx: FrameQueue,

    /// The reference point for loss detection.
    largest_acked: Option<u64>,
    /// The PTO is measured from here, not from the oldest unacknowledged packet: measured from
    /// that, the deadline would already be past right after a probe, and the exponential backoff
    /// would do nothing.
    last_ack_eliciting_ms: u64,
    /// When packets not yet lost by the time threshold become lost.
    loss_time_ms: Option<u64>,
    /// A discarded space is never revived: rebuilding keys from a late Initial would bring a
    /// finished handshake state back.
    discarded: bool,
}

impl SpaceState {
    /// Accepting a duplicate would allow replay. A bitmap covers the recent range, and older
    /// numbers are rejected outright.
    fn accept_packet_number(&mut self, pn: u64) -> bool {
        let Some(largest) = self.largest_recv else {
            self.largest_recv = Some(pn);
            self.recv_mask = 1;
            return true;
        };
        if pn > largest {
            let shift = pn - largest;
            self.recv_mask = if shift >= u128::BITS as u64 {
                1
            } else {
                (self.recv_mask << shift) | 1
            };
            self.largest_recv = Some(pn);
            return true;
        }

        let distance = largest - pn;
        if distance >= u128::BITS as u64 {
            return false;
        }
        let bit = 1u128 << distance;
        if self.recv_mask & bit != 0 {
            return false;
        }
        self.recv_mask |= bit;
        true
    }
}

/// One QUIC connection, sans-IO: datagrams and the current time come in, datagrams to send come
/// out.
pub struct Connection {
    role: Role,

    tls_server: Option<ServerHandshake>,
    /// Shared, so large certificate material is not copied per connection, even before the Initial.
    cfg_server: Option<Arc<ServerConfig>>,
    base_tp: TransportParams,
    tls_client: Option<ClientHandshake>,
    spaces: [SpaceState; 3],
    local_cid: Vec<u8>,
    /// Entry peer_cid_in_use of peer_cids.
    remote_cid: Vec<u8>,
    /// Initial keys derive from it.
    initial_dcid: Vec<u8>,
    /// The source connection ID of the peer's first Initial. RFC 9000 sets the destination from it
    /// alone and drops later Initials with another source ID; initial_source_connection_id is
    /// checked against it too.
    peer_initial_scid: Option<Vec<u8>>,
    /// Connection IDs from the peer not yet retired, in sequence order. Sequence 0, and 1 when the
    /// server sent a preferred address, are filled in when the peer's transport parameters are
    /// accepted; after that NEW_CONNECTION_ID adds and retire_prior_to removes.
    peer_cids: Vec<PeerCid>,
    peer_cid_in_use: u64,
    /// Everything below it has been retired.
    peer_retire_prior_to: u64,
    /// Retired, but the packet that said so is not acknowledged yet.
    retiring_peer_cids: Vec<u64>,
    handshake_complete: bool,
    /// A server confirms when the handshake completes, a client when it receives HANDSHAKE_DONE.
    /// Confirmation drops the Initial and Handshake spaces and arms the application PTO.
    handshake_confirmed: bool,
    /// Kept after the server TLS state is dropped.
    handshake_resumed: bool,
    handshake_early_accepted: bool,
    closed: bool,
    /// None means a closed connection can be dropped at once.
    close_period: Option<ClosePeriod>,
    /// The close datagram waits to go out once more.
    close_owed: bool,
    diagnostic: Option<QuicDiagnostic>,
    peer_close: Option<PeerClose>,
    peer_tp: Option<TransportParams>,
    alpn: Option<Vec<u8>>,
    client_auth_identity: Option<Arc<str>>,

    out_frames_app: FrameQueue,
    /// Frames a newer value replaces: MAX_DATA, MAX_STREAMS, MAX_STREAM_DATA and PATH_RESPONSE.
    /// Kept apart from out_frames_app so replacing one does not walk the data waiting to go out.
    out_limits: FrameQueue,
    streams: CountedMap<u64, StreamRecv>,
    /// Finished streams, so an ID cannot be reopened.
    closed_recv_ranges: StreamRanges,
    reset_streams: VecDeque<(u64, u64)>,
    /// Streams whose data has all arrived, in that order; it waits in `streams` to be taken whole.
    completed_streams: VecDeque<u64>,
    /// Sum of the highest offsets across streams, for flow control.
    recv_total_highest: u64,
    /// Held and not yet taken by the caller.
    recv_buffered: u64,
    local_max_data: u64,
    local_stream_max: CountedMap<u64, u64>,
    local_max_streams_bidi: u64,
    local_max_streams_uni: u64,
    /// The peer's bidirectional streams: those opened, one past the highest number seen, and
    /// those done both ways.
    peer_opened_bidi: u64,
    peer_retired_bidi: u64,
    /// The stream limits the peer has been sent, which RFC 9000 holds it to. They trail the
    /// local ones while a MAX_STREAMS frame waits behind a full congestion window.
    sent_max_streams_bidi: u64,
    sent_max_streams_uni: u64,

    /// Data handed out as it arrives and not yet taken.
    readable: VecDeque<(u64, Vec<u8>, bool)>,
    /// What `streams` and `readable` hold in stream data, by capacity.
    recv_payload: usize,
    /// Stream data waits for its stream to end and is taken whole.
    whole_streams: bool,
    send_streams: SendStreams,
    sealed_send_ranges: StreamRanges,
    opened_send_ranges: StreamRanges,
    closed_send_ranges: StreamRanges,
    /// Streams whose sending part ended in RESET_STREAM. Their frames already queued or in flight
    /// are dropped when next sent or resent.
    stopped_send_ranges: StreamRanges,
    send_total: u64,
    peer_max_data: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,

    /// Remembered from the previous connection, for 0-RTT.
    early_peer_tp: Option<TransportParams>,
    next_uni: u64,

    retry_token: Vec<u8>,

    /// A second Retry would loop forever.
    retry_done: bool,

    /// Transport parameters are checked against this, not remote_cid: the peer may pick another ID
    /// in its first Initial after the Retry.
    retry_scid: Option<Vec<u8>>,

    /// Resent unchanged after a Retry.
    initial_crypto: Vec<u8>,

    now_ms: u64,

    last_activity_ms: u64,

    /// An ack-eliciting packet went out since the last packet received. Only the first one
    /// restarts the idle timer, so probes to a peer that is gone cannot keep the connection open.
    sent_since_receive: bool,

    srtt_ms: u64,

    rttvar_ms: u64,

    /// When the first RTT sample came; until then the RTT fields hold RFC 9002's initial guesses.
    first_rtt_sample_ms: Option<u64>,

    min_rtt_ms: u64,

    /// Taken with the smoothed RTT, so a sample inflated by load does not trigger early loss
    /// detection.
    latest_rtt_ms: u64,

    /// Consecutive PTO expirations; each doubles the next deadline.
    pto_count: u32,
    /// Packets the next datagrams may send past the congestion window, which a PTO sets. A probe
    /// held by the window would stall recovery: the window opens only on acknowledgments, which
    /// come only after a probe goes out.
    probes: u8,

    cwnd: u64,

    ssthresh: u64,

    bytes_in_flight: u64,

    /// Bytes this side may still send back to back; `refill_burst_credit` tops it up.
    burst_credit: u64,

    /// When time last added to `burst_credit`.
    credit_refilled_ms: u64,

    /// Packets sent before it do not shrink the window again.
    recovery_start_ms: Option<u64>,

    /// The suite TLS negotiated, or Initial's until it does. Its AEAD caps how far the keys may be
    /// used.
    suite: Suite,

    /// Received packets that failed authentication, under any key.
    auth_failures: u64,

    /// None until 1-RTT keys are installed.
    key_update: Option<KeyUpdate>,

    send_key_phase: bool,
    recv_key_phase: bool,

    /// Bound to the peer connection ID in use. RFC 9000 forbids recognizing a reset by a retired
    /// ID's token, so it changes along with the destination.
    peer_reset_token: Option<[u8; 16]>,

    reset_received: bool,

    idle_timed_out: bool,

    path_challenge_pending: Option<[u8; 8]>,

    path_validated: bool,

    early_send_keys: Option<PacketKeys>,

    early_recv_keys: Option<PacketKeys>,

    out_frames_early: FrameQueue,

    /// A copy, resent as 1-RTT if the peer rejects 0-RTT.
    early_backup: FrameQueue,

    early_sent: bool,
}

impl Connection {
    pub fn new_server(cfg: Arc<ServerConfig>, local_cid: Vec<u8>, tp: TransportParams) -> Self {
        let tp = normalize_local_transport_params(tp);
        let cid_valid = (1..=20).contains(&local_cid.len());
        let local_max_data = tp.initial_max_data;
        let local_max_streams_bidi = tp.initial_max_streams_bidi;
        let local_max_streams_uni = tp.initial_max_streams_uni;
        Connection {
            role: Role::Server,
            tls_server: None,
            cfg_server: Some(cfg),
            base_tp: tp,
            tls_client: None,
            spaces: Default::default(),
            local_cid,
            remote_cid: Vec::new(),
            initial_dcid: Vec::new(),
            peer_initial_scid: None,
            peer_cids: Vec::new(),
            peer_cid_in_use: 0,
            peer_retire_prior_to: 0,
            retiring_peer_cids: Vec::new(),
            handshake_complete: false,
            handshake_confirmed: false,
            handshake_resumed: false,
            handshake_early_accepted: false,
            closed: !cid_valid,
            close_period: None,
            close_owed: false,
            diagnostic: None,
            peer_close: None,
            peer_tp: None,
            alpn: None,
            client_auth_identity: None,
            out_frames_app: FrameQueue::default(),
            out_limits: FrameQueue::default(),
            streams: CountedMap::default(),
            closed_recv_ranges: Default::default(),
            reset_streams: VecDeque::new(),
            completed_streams: VecDeque::new(),
            recv_total_highest: 0,
            recv_buffered: 0,
            local_max_data,
            local_stream_max: CountedMap::default(),
            local_max_streams_bidi,
            local_max_streams_uni,
            peer_opened_bidi: 0,
            peer_retired_bidi: 0,
            sent_max_streams_bidi: local_max_streams_bidi,
            sent_max_streams_uni: local_max_streams_uni,
            readable: VecDeque::new(),
            recv_payload: 0,
            whole_streams: true,
            send_streams: SendStreams::default(),
            sealed_send_ranges: Default::default(),
            opened_send_ranges: Default::default(),
            closed_send_ranges: Default::default(),
            stopped_send_ranges: Default::default(),
            send_total: 0,
            peer_max_data: 0,
            peer_max_streams_bidi: 0,
            peer_max_streams_uni: 0,
            early_peer_tp: None,
            next_uni: 0,
            retry_token: Vec::new(),
            retry_done: false,
            retry_scid: None,
            initial_crypto: Vec::new(),
            now_ms: 0,
            last_activity_ms: 0,
            sent_since_receive: false,
            srtt_ms: 333,
            rttvar_ms: 166,
            first_rtt_sample_ms: None,
            min_rtt_ms: u64::MAX,
            latest_rtt_ms: 0,
            pto_count: 0,
            probes: 0,
            cwnd: INITIAL_WINDOW,
            ssthresh: u64::MAX,
            bytes_in_flight: 0,
            burst_credit: INITIAL_WINDOW,
            credit_refilled_ms: 0,
            recovery_start_ms: None,
            suite: Suite::INITIAL,
            auth_failures: 0,
            key_update: None,
            send_key_phase: false,
            recv_key_phase: false,
            peer_reset_token: None,
            reset_received: false,
            idle_timed_out: false,
            path_challenge_pending: None,
            path_validated: false,
            early_send_keys: None,
            early_recv_keys: None,
            out_frames_early: FrameQueue::default(),
            early_backup: FrameQueue::default(),
            early_sent: false,
        }
    }

    #[expect(clippy::too_many_lines)]
    pub fn new_client(
        cfg: ClientConfig,
        dcid: Vec<u8>,
        scid: Vec<u8>,
        tp: TransportParams,
    ) -> Result<Self, QuicError> {
        if !(1..=20).contains(&dcid.len()) || scid.len() > 20 {
            return Err(QuicError::Frame);
        }
        let mut local_tp = normalize_local_transport_params(tp);
        local_tp.initial_source_connection_id = Some(scid.clone());

        let remembered_tp = cfg
            .session
            .as_ref()
            .and_then(|s| TransportParams::decode(&s.server_transport_params));
        let engine = ClientHandshake::new(cfg, local_tp.encode()).map_err(QuicError::Tls)?;
        let local_base_tp = local_tp.clone();
        let local_max_data = local_base_tp.initial_max_data;
        let local_max_streams_bidi = local_base_tp.initial_max_streams_bidi;
        let local_max_streams_uni = local_base_tp.initial_max_streams_uni;
        let mut c = Connection {
            role: Role::Client,
            tls_server: None,
            cfg_server: None,
            base_tp: local_base_tp,
            tls_client: Some(engine),
            spaces: Default::default(),
            local_cid: scid,
            remote_cid: dcid.clone(),
            initial_dcid: dcid.clone(),
            peer_initial_scid: None,
            peer_cids: Vec::new(),
            peer_cid_in_use: 0,
            peer_retire_prior_to: 0,
            retiring_peer_cids: Vec::new(),
            handshake_complete: false,
            handshake_confirmed: false,
            handshake_resumed: false,
            handshake_early_accepted: false,
            closed: false,
            close_period: None,
            close_owed: false,
            diagnostic: None,
            peer_close: None,
            peer_tp: None,
            alpn: None,
            client_auth_identity: None,
            out_frames_app: FrameQueue::default(),
            out_limits: FrameQueue::default(),
            streams: CountedMap::default(),
            closed_recv_ranges: Default::default(),
            reset_streams: VecDeque::new(),
            completed_streams: VecDeque::new(),
            recv_total_highest: 0,
            recv_buffered: 0,
            local_max_data,
            local_stream_max: CountedMap::default(),
            local_max_streams_bidi,
            local_max_streams_uni,
            peer_opened_bidi: 0,
            peer_retired_bidi: 0,
            sent_max_streams_bidi: local_max_streams_bidi,
            sent_max_streams_uni: local_max_streams_uni,
            readable: VecDeque::new(),
            recv_payload: 0,
            whole_streams: true,
            send_streams: SendStreams::default(),
            sealed_send_ranges: Default::default(),
            opened_send_ranges: Default::default(),
            closed_send_ranges: Default::default(),
            stopped_send_ranges: Default::default(),
            send_total: 0,
            peer_max_data: remembered_tp.as_ref().map_or(0, |tp| tp.initial_max_data),
            peer_max_streams_bidi: remembered_tp
                .as_ref()
                .map_or(0, |tp| tp.initial_max_streams_bidi),
            peer_max_streams_uni: remembered_tp
                .as_ref()
                .map_or(0, |tp| tp.initial_max_streams_uni),
            early_peer_tp: remembered_tp,
            next_uni: 0,
            retry_token: Vec::new(),
            retry_done: false,
            retry_scid: None,
            initial_crypto: Vec::new(),
            now_ms: 0,
            last_activity_ms: 0,
            sent_since_receive: false,
            srtt_ms: 333,
            rttvar_ms: 166,
            first_rtt_sample_ms: None,
            min_rtt_ms: u64::MAX,
            latest_rtt_ms: 0,
            pto_count: 0,
            probes: 0,
            cwnd: INITIAL_WINDOW,
            ssthresh: u64::MAX,
            bytes_in_flight: 0,
            burst_credit: INITIAL_WINDOW,
            credit_refilled_ms: 0,
            recovery_start_ms: None,
            suite: Suite::INITIAL,
            auth_failures: 0,
            key_update: None,
            send_key_phase: false,
            recv_key_phase: false,
            peer_reset_token: None,
            reset_received: false,
            idle_timed_out: false,
            path_challenge_pending: None,
            path_validated: false,
            early_send_keys: None,
            early_recv_keys: None,
            out_frames_early: FrameQueue::default(),
            early_backup: FrameQueue::default(),
            early_sent: false,
        };
        c.install_initial_keys(&dcid);
        c.pump_tls();
        c.initial_crypto = c.spaces[INITIAL].out_crypto.clone();
        Ok(c)
    }

    pub fn role(&self) -> Role {
        self.role
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::testing::{client_cfg, server_cfg};

    #[test]
    fn constructors_reject_unsupported_connection_id_lengths() {
        let client = Connection::new_client(
            client_cfg(vec![b"doq".to_vec()]),
            vec![0u8; 21],
            b"CLIENTID".to_vec(),
            TransportParams::server_defaults(),
        );
        assert!(matches!(client, Err(QuicError::Frame)));

        let server = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            vec![0u8; 21],
            TransportParams::server_defaults(),
        );
        assert!(server.is_closed());
    }
}
