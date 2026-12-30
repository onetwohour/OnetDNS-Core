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
pub(crate) use limits::MAX_RETRY_TOKEN;
pub use limits::{MAX_RECV_UDP_PAYLOAD, MIN_INITIAL_DATAGRAM};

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
use recovery::INITIAL_WINDOW;
use sending::SendStreams;
use spaces::{Spaces, INITIAL};
use streams::{RecvWindow, StreamRecv};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
}

/// One QUIC connection, sans-IO: datagrams and the current time come in, datagrams to send come
/// out. Most connections are idle most of the time, so what only a handshake or a query needs is
/// held apart and given back after it.
pub struct Connection {
    role: Role,

    /// A server has it from the first Initial until the handshake ends. A client keeps it for the
    /// session tickets.
    tls: Option<Box<Handshake>>,
    /// None once the handshake is confirmed.
    opening: Option<Box<Opening>>,
    spaces: Spaces,
    local_cid: Cid,
    peer_cids: PeerCids,
    handshake_complete: bool,
    /// A server confirms when the handshake completes, a client when it receives HANDSHAKE_DONE.
    /// Confirmation drops the Initial and Handshake spaces and arms the application PTO.
    handshake_confirmed: bool,
    /// Kept after the server TLS state is dropped.
    handshake_resumed: bool,
    handshake_early_accepted: bool,
    client_auth_identity: Option<Box<str>>,
    diagnostic: Option<QuicDiagnostic>,
    closed: Option<Box<Closed>>,

    out_frames_app: FrameQueue,
    /// Frames a newer value replaces: MAX_DATA, MAX_STREAMS, MAX_STREAM_DATA and PATH_RESPONSE.
    /// Kept apart from out_frames_app so replacing one does not walk the data waiting to go out.
    out_limits: FrameQueue,

    /// Streams some of whose data has come. One that comes whole in one frame is never here.
    streams: CountedMap<u64, StreamRecv>,
    /// Streams whose data has all come or that were reset, so an ID cannot be reopened.
    ended_recv: StreamRanges,
    reset_streams: VecDeque<(u64, u64)>,
    /// Stream data to be taken, and whether it ends its stream: whole streams, or pieces in the
    /// order they came.
    arrived: VecDeque<(u64, Vec<u8>, bool)>,
    /// What `streams` and `arrived` hold in stream data, by capacity.
    recv_payload: usize,
    /// Stream data waits for its stream to end and is taken whole.
    whole_streams: bool,
    recv_window: RecvWindow,
    /// The window a client keeps open as its caller takes data.
    client_window: u64,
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

    send_streams: SendStreams,
    /// Streams whose sending part takes no more data: its last is queued, or it was reset.
    ended_send: StreamRanges,
    /// This side's streams opened, bidirectional and unidirectional. RFC 9000 has a stream open
    /// every lower one of its kind.
    opened: [u64; 2],
    send_total: u64,
    peer_max_data: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    peer_stream_windows: StreamWindows,

    now_ms: u64,

    last_activity_ms: u64,

    /// The shorter of what the two sides advertise; 0 when neither does.
    idle_timeout_ms: u64,

    /// An ack-eliciting packet went out since the last packet received. Only the first one
    /// restarts the idle timer, so probes to a peer that is gone cannot keep the connection open.
    sent_since_receive: bool,

    peer_ack_delay_exponent: u64,
    peer_max_ack_delay_ms: u64,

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
}

impl Connection {
    /// Closed from the start when `local_cid` is empty or longer than QUIC version 1 allows.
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
        let remembered = cfg
            .session
            .as_ref()
            .and_then(|session| TransportParams::decode(&session.server_transport_params));
        let tls = Handshake::client(cfg, Some(tp.encode())).map_err(QuicError::Tls)?;
        let mut conn = Self::new(Role::Client, scid, &tp);
        conn.client_window = tp.initial_max_data;
        conn.tls = Some(Box::new(tls));
        // What a server remembers to have allowed holds until its parameters come, for 0-RTT.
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
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/conn.rs"]
mod tests;
