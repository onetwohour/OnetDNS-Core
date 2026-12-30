//! The TLS handshake over CRYPTO frames, Retry, transport parameters, 0-RTT, and its results.

use std::sync::Arc;

use onetdns_tls::aead::TAG_LEN;
use onetdns_tls::{handshake, Handshake, Level, Output, ServerConfig, TlsError};

use super::cid::PeerCid;
use super::error::{QuicDiagnostic, QuicError, TRANSPORT_PARAMETER_ERROR};
use super::keys::level_space;
use super::limits::{StreamWindows, MAX_RETRY_TOKEN};
use super::queue::FrameQueue;
use super::spaces::INITIAL;
use super::{Connection, Role};
use crate::cid::Cid;
use crate::frame::Frame;
use crate::params::TransportParams;
use crate::protect::{PacketKeys, Suite};
use crate::retry::verify_integrity;

/// What only the handshake needs, dropped once it is confirmed.
#[derive(Default)]
pub(super) struct Opening {
    /// What a server starts TLS with at the first Initial.
    pub(super) server: Option<(Arc<ServerConfig>, TransportParams)>,
    /// Each ClientHello waits for `answer_hello`.
    holds_hellos: bool,
    /// Where a client's first Initial went.
    first_dcid: Cid,
    /// The source connection ID of the peer's first Initial. RFC 9000 sets the destination from it
    /// alone and drops later Initials with another source ID; initial_source_connection_id is
    /// checked against it too.
    pub(super) peer_scid: Option<Cid>,
    /// Transport parameters are checked against this, not the destination in use: the peer may
    /// pick another ID in its first Initial after the Retry.
    pub(super) retry_scid: Option<Cid>,
    pub(super) retry_token: Vec<u8>,
    /// A client's first CRYPTO data, resent unchanged after a Retry.
    pub(super) hello: Vec<u8>,
    took_peer_params: bool,
    /// A client seals early data with them and a server opens it with them.
    pub(super) early_keys: Option<PacketKeys>,
    pub(super) early_frames: FrameQueue,
    /// All the early frames so far, sent or not, to go out as 1-RTT if the peer refuses them.
    pub(super) early_backup: FrameQueue,
}

impl Opening {
    pub(super) fn of_server(cfg: Arc<ServerConfig>, tp: TransportParams) -> Self {
        Self {
            server: Some((cfg, tp)),
            ..Self::default()
        }
    }

    pub(super) fn of_client(first_dcid: Cid) -> Self {
        Self {
            first_dcid,
            ..Self::default()
        }
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.retry_token.capacity()
            + self.hello.capacity()
            + self.early_frames.retained_bytes()
            + self.early_backup.retained_bytes()
    }
}

impl Connection {
    /// The integrity tag is checked, and only one Retry is accepted per connection.
    pub(super) fn handle_retry(&mut self, pkt: &[u8]) {
        if self.role != Role::Client {
            return;
        }
        let Some(opening) = &mut self.opening else {
            return;
        };
        // RFC 9000 drops a Retry once any server Initial has been processed; accepting one even
        // after an Initial without a ServerHello would throw away all Initial state and start over.
        if opening.retry_scid.is_some() || opening.peer_scid.is_some() {
            return;
        }
        let Some((scid, token)) = parse_retry(pkt) else {
            return;
        };
        if !verify_integrity(&opening.first_dcid, pkt) {
            return;
        }
        opening.retry_scid = Some(scid);
        opening.retry_token = token.to_vec();
        // A server that sent a Retry dropped the 0-RTT it got, so early frames are resent from the
        // start.
        opening.early_frames = opening.early_backup.clone();
        let hello = std::mem::take(&mut opening.hello);
        self.peer_cids.in_use.cid = scid;

        // Under RFC 9002 a client that receives a Retry resets loss recovery and congestion
        // control. Packet numbers are the exception: RFC 9000 forbids reusing them in any space,
        // and 0-RTT keys survive a Retry, so reusing a number would protect different content with
        // the same nonce.
        let mut abandoned = self.spaces.app.sent.in_flight();
        if let Some(initial) = self.spaces.get_mut(INITIAL) {
            let old = std::mem::take(initial);
            abandoned += old.sent.in_flight();
            initial.next_pn = old.next_pn;
            initial.out_crypto = hello;
        }
        self.leave_flight(abandoned);
        self.pto_count = 0;
        // Before the server's Initial the application space holds only 0-RTT packets. Left to loss
        // detection, their data would wait for the application PTO, which arms only after the
        // handshake is confirmed.
        self.spaces.app.sent.clear();
        self.spaces.app.rtx.clear();
        self.spaces.app.loss_time_ms = None;
        self.install_initial_keys(&scid);
    }

    /// Starts TLS for a server's first Initial, which went to `dcid`: the Initial keys derive from
    /// it, and RFC 9000 has a server name it unless the Retry before this connection did.
    pub(super) fn start_server(
        &mut self,
        cfg: Arc<ServerConfig>,
        mut tp: TransportParams,
        dcid: &[u8],
    ) -> Result<(), QuicError> {
        self.install_initial_keys(dcid);
        if tp.original_destination_connection_id.is_none() {
            tp.original_destination_connection_id = Cid::new(dcid);
        }
        tp.initial_source_connection_id = Some(self.local_cid);
        let tls = Handshake::server(cfg, Some(tp.encode())).map_err(QuicError::Tls)?;
        self.tls = Some(Box::new(tls));
        Ok(())
    }

    /// Takes what TLS has ready: keys, data to send, and the peer's parameters and protocol.
    pub(super) fn pump_tls(&mut self) {
        let Some(mut tls) = self.tls.take() else {
            return;
        };
        for output in tls.take_output() {
            match output {
                Output::Secrets(secrets) => self.install_secrets(secrets),
                Output::Send(level, data) => {
                    // The hello that answers a HelloRetryRequest offers no early data.
                    if level == Level::Initial && self.can_send_early() {
                        self.on_early_data_refused();
                    }
                    if let Some(space) = self.spaces.get_mut(level_space(level)) {
                        space.out_crypto.extend_from_slice(&data);
                    }
                }
            }
        }
        if let Some(early) = tls.take_early_secret() {
            if let Some(opening) = &mut self.opening {
                let suite = Suite::from_tls(early.suite);
                opening.early_keys = suite.map(|suite| suite.keys(&early.secret));
            }
        }
        let opening = self.opening.as_ref();
        if opening.is_some_and(|opening| !opening.took_peer_params)
            && tls
                .peer_transport_params()
                .is_some_and(|raw| !self.accept_transport_params(raw))
        {
            self.note_diagnostic(QuicDiagnostic::TransportParameters);
            self.close_on_error(
                TRANSPORT_PARAMETER_ERROR,
                QuicDiagnostic::TransportParameters,
            );
            return;
        }
        if tls.is_complete() && !self.handshake_complete {
            self.on_handshake_complete(&tls);
        }
        // A server's has nothing left to do, as QUIC does not use TLS KeyUpdate, and would hold
        // its memory for as long as the connection idles.
        if self.role == Role::Client || !self.handshake_complete {
            self.tls = Some(tls);
        }
    }

    /// False when the parameters are malformed or do not go with this handshake.
    fn accept_transport_params(&mut self, raw: &[u8]) -> bool {
        let Some(tp) = TransportParams::decode(raw).filter(|tp| self.goes_with_handshake(tp))
        else {
            return false;
        };
        self.take_peer_limits(&tp);
        self.send_streams
            .limits_changed(tp.initial_max_streams_bidi, tp.initial_max_streams_uni);
        self.end_abandoned();
        self.peer_ack_delay_exponent = tp.ack_delay_exponent;
        self.peer_max_ack_delay_ms = tp.max_ack_delay;
        self.idle_timeout_ms = match (self.idle_timeout_ms, tp.max_idle_timeout) {
            (ours, 0) => ours,
            (0, theirs) => theirs,
            (ours, theirs) => ours.min(theirs),
        };
        self.peer_cids.in_use.reset_token = tp.stateless_reset_token;
        self.peer_cids.spare = tp.preferred_address.map(|address| PeerCid {
            sequence: 1,
            cid: address.cid,
            reset_token: Some(address.reset_token),
        });
        if let Some(opening) = &mut self.opening {
            opening.took_peer_params = true;
        }
        true
    }

    /// Sends within what `tp` allows from now on.
    pub(super) fn take_peer_limits(&mut self, tp: &TransportParams) {
        self.peer_max_data = tp.initial_max_data;
        self.peer_max_streams_bidi = tp.initial_max_streams_bidi;
        self.peer_max_streams_uni = tp.initial_max_streams_uni;
        self.peer_stream_windows = StreamWindows::of(tp);
    }

    /// Whether `tp` names the connection IDs this handshake used, which RFC 9000 authenticates that
    /// way, and holds nothing its sender may not send. Only a server sends a preferred address, and
    /// not one using a zero-length connection ID.
    fn goes_with_handshake(&self, tp: &TransportParams) -> bool {
        let (Some(opening), Some(scid)) = (&self.opening, tp.initial_source_connection_id) else {
            return false;
        };
        if opening.peer_scid != Some(scid) {
            return false;
        }
        match self.role {
            Role::Client => {
                tp.original_destination_connection_id == Some(opening.first_dcid)
                    && tp.retry_source_connection_id == opening.retry_scid
                    && (tp.preferred_address.is_none() || !scid.is_empty())
            }
            Role::Server => {
                tp.original_destination_connection_id.is_none()
                    && tp.retry_source_connection_id.is_none()
                    && tp.stateless_reset_token.is_none()
                    && tp.preferred_address.is_none()
            }
        }
    }

    fn on_handshake_complete(&mut self, tls: &Handshake) {
        self.handshake_complete = true;
        self.handshake_resumed = tls.is_resumed();
        self.handshake_early_accepted = tls.early_data_accepted();
        self.client_auth_identity = tls.client_auth_identity().map(Box::from);
        if self.role == Role::Server {
            // Under RFC 9001 a server's handshake is confirmed when it completes; the client's is
            // confirmed when it receives this HANDSHAKE_DONE.
            self.handshake_confirmed = true;
            self.out_frames_app.push(Frame::HandshakeDone);
            return;
        }
        if !self.handshake_early_accepted {
            self.on_early_data_refused();
        } else if let Some(opening) = &mut self.opening {
            self.out_frames_app.append(&mut opening.early_frames);
            opening.early_backup.clear();
            opening.early_keys = None;
        }
    }

    /// Before the 1-RTT keys, so all the application space sent so far is early data.
    fn on_early_data_refused(&mut self) {
        let refused = std::mem::take(&mut self.spaces.app.sent);
        self.leave_flight(refused.in_flight());
        self.spaces.app.rtx.clear();
        if let Some(opening) = &mut self.opening {
            opening.early_frames.clear();
            self.out_frames_app.append(&mut opening.early_backup);
            opening.early_keys = None;
        }
    }

    /// Tls when TLS refuses the data. The server drops its state machine once the handshake ends,
    /// so handshake data after that is an unexpected message.
    ///
    /// Frame when bytes remain behind a message that ends its flight, the PROTOCOL_VIOLATION of RFC
    /// 9001. Checked here because the server drops its state machine in pump_tls.
    fn tls_provide(&mut self, level: Level, data: &[u8]) -> Result<(), QuicError> {
        let Some(tls) = &mut self.tls else {
            return Err(QuicError::Tls(TlsError::UnexpectedMessage));
        };
        tls.provide(level, data).map_err(QuicError::Tls)?;
        if tls.has_unconsumed_input() {
            return Err(QuicError::Frame);
        }
        self.pump_tls();
        Ok(())
    }

    /// The server creates its TLS state machine at the first Initial and drops it when the
    /// handshake ends: before that it waits for a ClientHello, after it sits at the application
    /// level.
    fn tls_receive_level(&self) -> Level {
        match &self.tls {
            Some(tls) => tls.receive_level(),
            None if self.handshake_complete => Level::Application,
            None => Level::Initial,
        }
    }

    /// Routes CRYPTO data by the level rules of RFC 9001: data at TLS's current level is ordered
    /// and passed on, data at a higher level waits until TLS reaches it, and data at a past level
    /// is accepted only as a retransmission. A server that finished the handshake has dropped TLS,
    /// so a handshake message from the client is unexpected.
    ///
    /// Frame when past-level data goes beyond what was received; CryptoBufferExceeded when the data
    /// cannot wait.
    pub(super) fn on_crypto(
        &mut self,
        space: usize,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<(), QuicError> {
        if data.is_empty() {
            return Ok(());
        }
        let current = level_space(self.tls_receive_level());
        let Some(state) = self.spaces.get_mut(space) else {
            return Ok(());
        };
        if space < current {
            let end = offset.saturating_add(data.len() as u64);
            if end > state.crypto_in.received() {
                return Err(QuicError::Frame);
            }
            return Ok(());
        }
        if space == current && self.tls.is_none() {
            return Err(QuicError::Tls(TlsError::UnexpectedMessage));
        }
        state.crypto_in.push(offset, data)?;
        let opening = self.opening.as_ref();
        self.deliver_crypto(!opening.is_some_and(|opening| opening.holds_hellos))?;
        let state = self.spaces.get_mut(space);
        if state.is_none_or(|state| state.crypto_in.pay(handshake::budget())) {
            Ok(())
        } else {
            Err(QuicError::CryptoBufferExceeded)
        }
    }

    /// When TLS moves up a level, the data buffered for that level follows. A piece with a gap
    /// before it, left at a level TLS has left, can never be processed: the PROTOCOL_VIOLATION of
    /// RFC 9001. A ClientHello stays buffered unless `hellos`.
    fn deliver_crypto(&mut self, hellos: bool) -> Result<(), QuicError> {
        while !self.is_closed() {
            let level = self.tls_receive_level();
            let space = level_space(level);
            if level == Level::Initial && !hellos {
                break;
            }
            let Some(state) = self.spaces.get_mut(space) else {
                break;
            };
            if !state.crypto_in.has_ready() {
                break;
            }
            let ready = state.crypto_in.take_ready();
            self.tls_provide(level, &ready)?;
            if self.tls_receive_level() == level {
                break;
            }
            let left = self.spaces.get(space);
            if left.is_some_and(|state| state.crypto_in.has_pending()) {
                return Err(QuicError::Frame);
            }
        }
        Ok(())
    }

    /// From here on the caller chooses when to pay for each handshake: a ClientHello waits, as
    /// [`Connection::has_hello`] tells, for [`Connection::answer_hello`].
    pub fn hold_hellos(&mut self) {
        if let Some(opening) = &mut self.opening {
            opening.holds_hellos = true;
        }
    }

    pub fn has_hello(&self) -> bool {
        let initial = self.spaces.get(INITIAL);
        !self.is_closed() && initial.is_some_and(|state| state.crypto_in.has_ready())
    }

    /// An error closes the connection, as one from [`Connection::recv_datagram`] does.
    pub fn answer_hello(&mut self) -> Result<(), QuicError> {
        let answered = self.deliver_crypto(true);
        if let Err(error) = &answered {
            self.close_on_error(error.transport_code(), error);
        }
        answered
    }

    pub fn can_send_early(&self) -> bool {
        let opening = self.opening.as_ref();
        self.role == Role::Client
            && !self.handshake_complete
            && opening.is_some_and(|opening| opening.early_keys.is_some())
    }

    pub fn can_send_app(&self) -> bool {
        self.spaces.app.send_keys.is_some()
    }

    pub fn is_handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    /// A server confirms when the handshake completes, a client when it receives HANDSHAKE_DONE.
    pub fn is_handshake_confirmed(&self) -> bool {
        self.handshake_confirmed
    }

    /// Some only when the client proved a certificate from the client CA.
    pub fn client_auth_identity(&self) -> Option<&str> {
        self.client_auth_identity.as_deref()
    }

    /// What a client's server sent. A server does not keep its client's.
    pub fn peer_transport_params(&self) -> Option<TransportParams> {
        TransportParams::decode(self.tls.as_ref()?.peer_transport_params()?)
    }

    pub fn is_resumed(&self) -> bool {
        match &self.tls {
            Some(tls) => tls.is_resumed(),
            None => self.handshake_resumed,
        }
    }

    /// Rejected early data has to be resent.
    pub fn early_data_accepted(&self) -> bool {
        match &self.tls {
            Some(tls) => tls.early_data_accepted(),
            None => self.handshake_early_accepted,
        }
    }

    /// For resuming the next connection: the session from the newest ticket since the last call.
    pub fn take_new_session(&mut self) -> Option<onetdns_tls::TlsSession> {
        self.tls.as_mut()?.take_session()
    }

    /// Empty on a server-side connection.
    pub fn verified_chain(&self) -> &[onetdns_tls::X509] {
        self.tls.as_ref().map_or(&[], |tls| tls.verified_chain())
    }
}

/// The server's connection ID and the token, neither of them empty, of a Retry whose integrity is
/// still to be checked.
fn parse_retry(pkt: &[u8]) -> Option<(Cid, &[u8])> {
    let body = pkt.len().checked_sub(TAG_LEN)?;
    let (&dcid_len, rest) = pkt.get(1 + 4..body)?.split_first()?;
    let (&scid_len, rest) = rest.get(usize::from(dcid_len)..)?.split_first()?;
    let (scid, token) = rest.split_at_checked(usize::from(scid_len))?;
    let scid = Cid::new(scid).filter(|scid| !scid.is_empty())?;
    (1..=MAX_RETRY_TOKEN)
        .contains(&token.len())
        .then_some((scid, token))
}

#[cfg(test)]
#[path = "../../tests/unit/conn/handshake.rs"]
mod tests;
