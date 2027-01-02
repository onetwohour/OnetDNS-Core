mod amplification;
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
mod spaces;
mod streams;
#[cfg(test)]
#[path = "../tests/unit/conn/testing.rs"]
pub(crate) mod testing;

pub use close::{ClosePeriod, PeerClose};
pub use error::{QuicDiagnostic, QuicError};

use std::collections::VecDeque;
use std::sync::Arc;

use onetdns_core::memory::CountedMap;
use onetdns_tls::{ClientConfig, Handshake, ServerConfig};

use crate::cid::Cid;
use crate::params::{TransportParams, DEFAULT_ACK_DELAY_EXPONENT, DEFAULT_MAX_ACK_DELAY_MS};
use crate::protect::Suite;
use cid::PeerCids;
use close::Closed;
use handshake::Opening;
use keys::KeyUpdate;
use limits::{normalize_local_transport_params, StreamWindows};
use queue::FrameQueue;
use ranges::StreamRanges;
use recovery::{INITIAL_RTT_MS, INITIAL_WINDOW};
use sending::SendStreams;
use spaces::{Spaces, INITIAL};
use streams::{RecvWindow, StreamRecv};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
}

/// What only a handshake or a query needs is held apart, as most connections are idle.
pub struct Connection {
    role: Role,

    tls: Option<Box<Handshake>>,
    opening: Option<Box<Opening>>,
    spaces: Spaces,
    local_cid: Cid,
    peer_cids: PeerCids,
    handshake_complete: bool,
    /// A server confirms when the handshake completes, a client on HANDSHAKE_DONE.
    handshake_confirmed: bool,
    handshake_resumed: bool,
    handshake_early_accepted: bool,
    client_auth_identity: Option<Box<str>>,
    diagnostic: Option<QuicDiagnostic>,
    closed: Option<Box<Closed>>,

    out_frames_app: FrameQueue,
    /// Apart from `out_frames_app`, so replacing one does not walk the data waiting there.
    out_limits: FrameQueue,

    streams: CountedMap<u64, StreamRecv>,
    ended_recv: StreamRanges,
    reset_streams: VecDeque<(u64, u64)>,
    arrived: VecDeque<(u64, Vec<u8>, bool)>,
    recv_payload: usize,
    whole_streams: bool,
    recv_window: RecvWindow,
    client_window: u64,
    local_max_streams_bidi: u64,
    local_max_streams_uni: u64,
    peer_opened_bidi: u64,
    peer_retired_bidi: u64,
    /// Trails the local limit while MAX_STREAMS waits behind a full congestion window.
    sent_max_streams_bidi: u64,
    sent_max_streams_uni: u64,

    send_streams: SendStreams,
    data_block: usize,
    ended_send: StreamRanges,
    /// Bidirectional, then unidirectional. RFC 9000: a stream opens every lower one of its kind.
    opened: [u64; 2],
    send_total: u64,
    peer_max_data: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    peer_stream_windows: StreamWindows,

    now_ms: u64,

    last_activity_ms: u64,

    idle_timeout_ms: u64,

    /// Only the first such packet restarts the idle timer, so probes cannot keep a dead peer.
    sent_since_receive: bool,

    peer_ack_delay_exponent: u64,
    peer_max_ack_delay_ms: u64,

    srtt_ms: u64,

    rttvar_ms: u64,

    /// Until then the RTT fields hold RFC 9002's initial guesses.
    first_rtt_sample_ms: Option<u64>,

    min_rtt_ms: u64,

    /// With the smoothed RTT, so load on one sample does not trigger early loss detection.
    latest_rtt_ms: u64,

    pto_count: u32,
    /// Held by a full window, a probe could never bring the ACK that opens the window.
    probes: u8,

    cwnd: u64,

    ssthresh: u64,

    bytes_in_flight: u64,

    burst_credit: u64,

    credit_refilled_ms: u64,

    recovery_start_ms: Option<u64>,

    suite: Suite,

    auth_failures: u64,

    key_update: Option<KeyUpdate>,

    send_key_phase: bool,
    recv_key_phase: bool,
}

impl Connection {
    pub fn new_server(cfg: Arc<ServerConfig>, local_cid: &[u8], tp: TransportParams) -> Self {
        let tp = normalize_local_transport_params(tp);
        let local_cid = Cid::new(local_cid).filter(|cid| !cid.is_empty());
        let mut conn = Self::new(Role::Server, local_cid.unwrap_or_default(), &tp);
        if local_cid.is_none() {
            conn.closed = Some(Box::default());
        }
        conn.opening = Some(Box::new(Opening::of_server(cfg, tp)));
        conn
    }

    pub fn new_client(
        cfg: ClientConfig,
        dcid: &[u8],
        scid: &[u8],
        tp: TransportParams,
    ) -> Result<Self, QuicError> {
        let (Some(dcid), Some(scid)) = (Cid::new(dcid), Cid::new(scid)) else {
            return Err(QuicError::Frame);
        };
        if dcid.is_empty() {
            return Err(QuicError::Frame);
        }
        let mut tp = normalize_local_transport_params(tp);
        tp.initial_source_connection_id = Some(scid);
        let session = cfg.session.as_ref();
        let last_rtt = session.and_then(|session| session.rtt_ms);
        let remembered =
            session.and_then(|session| TransportParams::decode(&session.server_transport_params));
        let tls = Handshake::client(cfg, Some(tp.encode())).map_err(QuicError::Tls)?;
        let mut conn = Self::new(Role::Client, scid, &tp);
        conn.client_window = tp.initial_max_data;
        conn.tls = Some(Box::new(tls));
        if let Some(rtt) = last_rtt {
            conn.start_from_rtt(rtt);
        }
        // What a server allowed before holds until its parameters come, for 0-RTT.
        if let Some(remembered) = remembered {
            conn.take_peer_limits(&remembered);
        }
        conn.peer_cids.in_use.cid = dcid;
        conn.install_initial_keys(&dcid);
        conn.opening = Some(Box::new(Opening::of_client(dcid)));
        conn.pump_tls();
        if let (Some(opening), Some(initial)) = (&mut conn.opening, conn.spaces.get(INITIAL)) {
            opening.hello.clone_from(&initial.out_crypto);
        }
        Ok(conn)
    }

    fn new(role: Role, local_cid: Cid, tp: &TransportParams) -> Self {
        Connection {
            role,
            tls: None,
            opening: None,
            spaces: Spaces::new(),
            local_cid,
            peer_cids: PeerCids::default(),
            handshake_complete: false,
            handshake_confirmed: false,
            handshake_resumed: false,
            handshake_early_accepted: false,
            client_auth_identity: None,
            diagnostic: None,
            closed: None,
            out_frames_app: FrameQueue::default(),
            out_limits: FrameQueue::default(),
            streams: CountedMap::default(),
            ended_recv: StreamRanges::default(),
            reset_streams: VecDeque::new(),
            arrived: VecDeque::new(),
            recv_payload: 0,
            whole_streams: true,
            recv_window: RecvWindow::new(tp.initial_max_data),
            client_window: 0,
            local_max_streams_bidi: tp.initial_max_streams_bidi,
            local_max_streams_uni: tp.initial_max_streams_uni,
            peer_opened_bidi: 0,
            peer_retired_bidi: 0,
            sent_max_streams_bidi: tp.initial_max_streams_bidi,
            sent_max_streams_uni: tp.initial_max_streams_uni,
            send_streams: SendStreams::default(),
            data_block: 0,
            ended_send: StreamRanges::default(),
            opened: [0; 2],
            send_total: 0,
            peer_max_data: 0,
            peer_max_streams_bidi: 0,
            peer_max_streams_uni: 0,
            peer_stream_windows: StreamWindows::default(),
            now_ms: 0,
            last_activity_ms: 0,
            idle_timeout_ms: tp.max_idle_timeout,
            sent_since_receive: false,
            peer_ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
            peer_max_ack_delay_ms: DEFAULT_MAX_ACK_DELAY_MS,
            srtt_ms: INITIAL_RTT_MS,
            rttvar_ms: INITIAL_RTT_MS / 2,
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
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/conn.rs"]
mod tests;
