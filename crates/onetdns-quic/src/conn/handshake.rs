use std::sync::Arc;

use onetdns_tls::aead::TAG_LEN;
use onetdns_tls::{handshake, Handshake, Level, Output, ServerConfig, TlsError};

use super::amplification::AmplificationCredit;
use super::cid::PeerCid;
use super::error::{QuicDiagnostic, QuicError, TRANSPORT_PARAMETER_ERROR};
use super::keys::level_space;
use super::limits::StreamWindows;
use super::queue::FrameQueue;
use super::spaces::INITIAL;
use super::{Connection, Role};
use crate::cid::Cid;
use crate::frame::Frame;
use crate::packet::{LongHeader, VERSION_1};
use crate::params::TransportParams;
use crate::protect::{PacketKeys, Suite};
use crate::retry::verify_integrity;
use crate::sizes::MAX_RETRY_TOKEN;
use crate::version;

#[derive(Default)]
pub(super) struct Opening {
    pub(super) server: Option<(Arc<ServerConfig>, TransportParams)>,
    holds_hellos: bool,
    first_dcid: Cid,
    /// RFC 9000: the first Initial alone sets the destination.
    pub(super) peer_scid: Option<Cid>,
    /// The peer may pick another ID in its first Initial after the Retry.
    pub(super) retry_scid: Option<Cid>,
    pub(super) retry_token: Vec<u8>,
    pub(super) hello: Vec<u8>,
    pub(super) amplification_credit: Option<AmplificationCredit>,
    pub(super) answers_again: bool,
    took_peer_params: bool,
    pub(super) early_keys: Option<PacketKeys>,
    pub(super) early_frames: FrameQueue,
    pub(super) early_backup: FrameQueue,
}

impl Opening {
    pub(super) fn of_server(cfg: Arc<ServerConfig>, tp: TransportParams) -> Self {
        let retried = tp.retry_source_connection_id.is_some();
        Self {
            amplification_credit: (!retried).then(AmplificationCredit::default),
            answers_again: true,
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
    /// RFC 9000 takes Version Negotiation and a Retry only before any other packet.
    fn unanswered(&mut self) -> Option<&mut Opening> {
        let opening = self.opening.as_deref_mut()?;
        let unanswered = opening.peer_scid.is_none() && opening.retry_scid.is_none();
        (self.role == Role::Client && unanswered).then_some(opening)
    }

    pub(super) fn is_refused_by(&mut self, datagram: &[u8]) -> bool {
        let client = self.local_cid;
        let opening = self.unanswered();
        opening.is_some_and(|opening| version::refuses(datagram, &client, &opening.first_dcid))
    }

    pub(super) fn handle_retry(&mut self, pkt: &[u8]) {
        let Some(opening) = self.unanswered() else {
            return;
        };
        let Some((scid, token)) = parse_retry(pkt) else {
            return;
        };
        if !verify_integrity(&opening.first_dcid, pkt) {
            return;
        }
        opening.retry_scid = Some(scid);
        opening.retry_token = token.to_vec();
        // A server that sent a Retry dropped the 0-RTT it got.
        opening.early_frames = opening.early_backup.clone();
        let hello = std::mem::take(&mut opening.hello);
        self.peer_cids.in_use.cid = scid;

        // Packet numbers go on: 0-RTT keys survive a Retry, so one used twice repeats a nonce.
        let mut abandoned = self.spaces.app.sent.in_flight();
        if let Some(initial) = self.spaces.get_mut(INITIAL) {
            let old = std::mem::take(initial);
            abandoned += old.sent.in_flight();
            initial.next_pn = old.next_pn;
            initial.out_crypto = hello;
        }
        self.leave_flight(abandoned);
        self.pto_count = 0;
        // Left to loss detection, this data would wait for a PTO that arms after the handshake.
        self.spaces.app.sent.clear();
        self.spaces.app.rtx.clear();
        self.spaces.app.loss_time_ms = None;
        self.install_initial_keys(&scid);
    }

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
                opening.early_keys = suite.map(|suite| suite.keys(&suite.kdf(&early.secret)));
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
        // QUIC does not use TLS KeyUpdate, so a server's TLS state has nothing left to do.
        if self.role == Role::Client || !self.handshake_complete {
            self.tls = Some(tls);
        }
    }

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

    pub(super) fn take_peer_limits(&mut self, tp: &TransportParams) {
        self.peer_max_data = tp.initial_max_data;
        self.peer_max_streams_bidi = tp.initial_max_streams_bidi;
        self.peer_max_streams_uni = tp.initial_max_streams_uni;
        self.peer_stream_windows = StreamWindows::of(tp);
    }

    /// RFC 9000 authenticates the connection IDs this way.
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
            // RFC 9001: a server's handshake is confirmed when it completes.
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

    /// Before the 1-RTT keys, all the application space has sent is early data.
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

    /// RFC 9001: bytes behind a message that ends its flight are a PROTOCOL_VIOLATION.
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

    fn tls_receive_level(&self) -> Level {
        match &self.tls {
            Some(tls) => tls.receive_level(),
            None if self.handshake_complete => Level::Application,
            None => Level::Initial,
        }
    }

    /// RFC 9001: later levels wait, and earlier ones are taken only as retransmissions.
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
            self.on_client_probe();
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

    /// RFC 9001: a gap at a level that TLS has left can never be filled.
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

    pub fn hold_hellos(&mut self) {
        if let Some(opening) = &mut self.opening {
            opening.holds_hellos = true;
        }
    }

    pub fn has_hello(&self) -> bool {
        let initial = self.spaces.get(INITIAL);
        !self.is_closed() && initial.is_some_and(|state| state.crypto_in.has_ready())
    }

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

    pub fn is_handshake_confirmed(&self) -> bool {
        self.handshake_confirmed
    }

    pub fn client_auth_identity(&self) -> Option<&str> {
        self.client_auth_identity.as_deref()
    }

    pub fn peer_transport_params(&self) -> Option<TransportParams> {
        TransportParams::decode(self.tls.as_ref()?.peer_transport_params()?)
    }

    pub fn is_resumed(&self) -> bool {
        match &self.tls {
            Some(tls) => tls.is_resumed(),
            None => self.handshake_resumed,
        }
    }

    pub fn early_data_accepted(&self) -> bool {
        match &self.tls {
            Some(tls) => tls.early_data_accepted(),
            None => self.handshake_early_accepted,
        }
    }

    pub fn take_new_session(&mut self) -> Option<onetdns_tls::TlsSession> {
        let mut session = self.tls.as_mut()?.take_session()?;
        session.rtt_ms = Some(self.srtt_ms);
        Some(session)
    }

    pub fn verified_chain(&self) -> &[onetdns_tls::X509] {
        self.tls.as_ref().map_or(&[], |tls| tls.verified_chain())
    }
}

fn parse_retry(pkt: &[u8]) -> Option<(Cid, &[u8])> {
    let (body, _tag) = pkt.split_last_chunk::<TAG_LEN>()?;
    let header = LongHeader::parse(body).filter(|header| header.version == VERSION_1)?;
    let scid = Cid::new(header.scid).filter(|scid| !scid.is_empty())?;
    (1..=MAX_RETRY_TOKEN)
        .contains(&header.rest.len())
        .then_some((scid, header.rest))
}

#[cfg(test)]
#[path = "../../tests/unit/conn/handshake.rs"]
mod tests;
