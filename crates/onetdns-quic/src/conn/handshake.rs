//! The TLS handshake over CRYPTO frames, Retry, transport parameters, 0-RTT, and its results.

use onetdns_tls::{handshake, Handshake, Level, Output, TlsError};

use super::cid::PeerCid;
use super::error::{QuicDiagnostic, QuicError, TRANSPORT_PARAMETER_ERROR};
use super::keys::level_space;
use super::limits::MAX_RETRY_TOKEN;
use super::{Connection, Role, SpaceState, APP, INITIAL};
use crate::frame::Frame;
use crate::params::TransportParams;
use crate::protect::Suite;

impl Connection {
    /// The integrity tag is checked, and only one Retry is accepted per connection.
    pub(super) fn handle_retry(&mut self, pkt: &[u8]) {
        if self.role != Role::Client || self.retry_done {
            return;
        }

        // RFC 9000 drops a Retry once any server Initial has been processed; accepting one even
        // after an Initial without a ServerHello would throw away all Initial state and start over.
        if self.peer_initial_scid.is_some() {
            return;
        }
        let Some((scid, token)) = parse_retry(pkt) else {
            return;
        };
        if token.is_empty()
            || token.len() > MAX_RETRY_TOKEN
            || scid.is_empty()
            || scid.len() > 20
            || !verify_retry_integrity(&self.initial_dcid, pkt)
        {
            return;
        }

        self.remote_cid = scid.clone();
        self.retry_scid = Some(scid.clone());
        self.retry_token = token;

        // Under RFC 9002 a client that receives a Retry resets loss recovery and congestion
        // control. Packet numbers are the exception: RFC 9000 forbids reusing them in any space,
        // and 0-RTT keys survive a Retry, so reusing a number would protect different content with
        // the same nonce.
        let abandoned = self.spaces[INITIAL].sent.in_flight() + self.spaces[APP].sent.in_flight();
        self.leave_flight(abandoned);
        self.pto_count = 0;
        self.spaces[INITIAL] = SpaceState {
            next_pn: self.spaces[INITIAL].next_pn,
            ..SpaceState::default()
        };
        // A server that sent a Retry dropped the 0-RTT it got. Before the server's Initial the
        // application space holds only 0-RTT packets, so their records are cleared and early frames
        // are resent from the start; left to loss detection, the application PTO would arm only
        // after the handshake is confirmed.
        self.spaces[APP].sent.clear();
        self.spaces[APP].rtx.clear();
        self.spaces[APP].loss_time_ms = None;
        self.out_frames_early = self.early_backup.clone();

        self.install_initial_keys(&scid);
        self.spaces[INITIAL].out_crypto = self.initial_crypto.clone();
        self.retry_done = true;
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
                    let space = &mut self.spaces[level_space(level)];
                    if !space.discarded {
                        space.out_crypto.extend_from_slice(&data);
                    }
                }
            }
        }
        if let Some(early) = tls.take_early_secret() {
            let keys = Suite::from_tls(early.suite).map(|suite| suite.keys(&early.secret));
            match self.role {
                Role::Client => self.early_send_keys = keys,
                Role::Server => self.early_recv_keys = keys,
            }
        }
        if self.peer_tp.is_none()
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
        if self.alpn.is_none() {
            self.alpn = tls.alpn().map(<[u8]>::to_vec);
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
        self.peer_max_data = tp.initial_max_data;
        self.peer_max_streams_bidi = tp.initial_max_streams_bidi;
        self.peer_max_streams_uni = tp.initial_max_streams_uni;
        self.send_streams
            .limits_changed(tp.initial_max_streams_bidi, tp.initial_max_streams_uni);
        self.end_abandoned();
        self.peer_reset_token = tp.stateless_reset_token;
        self.peer_cids = vec![PeerCid {
            sequence: 0,
            cid: self.remote_cid.clone(),
            reset_token: tp.stateless_reset_token,
        }];
        if let Some(address) = &tp.preferred_address {
            self.peer_cids.push(PeerCid {
                sequence: 1,
                cid: address.cid.clone(),
                reset_token: Some(address.reset_token),
            });
        }
        self.peer_tp = Some(tp);
        true
    }

    /// Whether `tp` names the connection IDs this handshake used, which RFC 9000 authenticates that
    /// way, and holds nothing its sender may not send. Only a server sends a preferred address, and
    /// not one using a zero-length connection ID.
    fn goes_with_handshake(&self, tp: &TransportParams) -> bool {
        let Some(scid) = &tp.initial_source_connection_id else {
            return false;
        };
        if self.peer_initial_scid.as_ref() != Some(scid) {
            return false;
        }
        match self.role {
            Role::Client => {
                tp.original_destination_connection_id.as_ref() == Some(&self.initial_dcid)
                    && tp.retry_source_connection_id == self.retry_scid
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
        if self.handshake_early_accepted {
            self.out_frames_app.append(&mut self.out_frames_early);
            self.early_backup.clear();
            self.early_send_keys = None;
        } else {
            self.on_early_data_refused();
        }
    }

    /// Before the 1-RTT keys, so all the application space sent so far is early data.
    fn on_early_data_refused(&mut self) {
        let refused = std::mem::take(&mut self.spaces[APP].sent);
        self.leave_flight(refused.in_flight());
        self.spaces[APP].rtx.clear();
        self.out_frames_early.clear();
        self.out_frames_app.append(&mut self.early_backup);
        self.early_send_keys = None;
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
        if space < current {
            let end = offset.saturating_add(data.len() as u64);
            if end > self.spaces[space].crypto_in.received() {
                return Err(QuicError::Frame);
            }
            return Ok(());
        }
        if space == current && self.tls.is_none() {
            return Err(QuicError::Tls(TlsError::UnexpectedMessage));
        }
        self.spaces[space].crypto_in.push(offset, data)?;
        self.deliver_crypto(!self.holds_hellos)?;
        if self.spaces[space].crypto_in.pay(handshake::budget()) {
            Ok(())
        } else {
            Err(QuicError::CryptoBufferExceeded)
        }
    }

    /// When TLS moves up a level, the data buffered for that level follows. A piece with a gap
    /// before it, left at a level TLS has left, can never be processed: the PROTOCOL_VIOLATION of
    /// RFC 9001. A ClientHello stays buffered unless `hellos`.
    fn deliver_crypto(&mut self, hellos: bool) -> Result<(), QuicError> {
        while !self.closed {
            let level = self.tls_receive_level();
            let space = level_space(level);
            let held = level == Level::Initial && !hellos;
            if held || !self.spaces[space].crypto_in.has_ready() {
                break;
            }
            let ready = self.spaces[space].crypto_in.take_ready();
            self.tls_provide(level, &ready)?;
            if self.tls_receive_level() == level {
                break;
            }
            if self.spaces[space].crypto_in.has_pending() {
                return Err(QuicError::Frame);
            }
        }
        Ok(())
    }

    /// From here on the caller chooses when to pay for each handshake: a ClientHello waits, as
    /// [`Connection::has_hello`] tells, for [`Connection::answer_hello`].
    pub fn hold_hellos(&mut self) {
        self.holds_hellos = true;
    }

    pub fn has_hello(&self) -> bool {
        !self.closed && self.spaces[INITIAL].crypto_in.has_ready()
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
        !self.handshake_complete && self.early_send_keys.is_some()
    }

    pub fn can_send_app(&self) -> bool {
        self.spaces[APP].send_keys.is_some()
    }

    pub fn is_handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    /// A server confirms when the handshake completes, a client when it receives HANDSHAKE_DONE.
    pub fn is_handshake_confirmed(&self) -> bool {
        self.handshake_confirmed
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// Some only when the client proved a certificate from the client CA.
    pub fn client_auth_identity(&self) -> Option<&str> {
        self.client_auth_identity.as_deref()
    }

    pub fn peer_transport_params(&self) -> Option<&TransportParams> {
        self.peer_tp.as_ref()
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

fn parse_retry(pkt: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut pos = 1 + 4;
    let dcid_len = *pkt.get(pos)? as usize;
    if dcid_len > 20 {
        return None;
    }
    pos = pos.checked_add(1 + dcid_len)?;
    let scid_len = *pkt.get(pos)? as usize;
    if scid_len == 0 || scid_len > 20 {
        return None;
    }
    pos = pos.checked_add(1)?;
    let scid = pkt.get(pos..pos.checked_add(scid_len)?)?.to_vec();
    pos = pos.checked_add(scid_len)?;
    if pkt.len() < pos.checked_add(16)? {
        return None;
    }
    let token = pkt.get(pos..pkt.len() - 16)?.to_vec();
    if token.is_empty() || token.len() > MAX_RETRY_TOKEN {
        return None;
    }
    Some((scid, token))
}

fn verify_retry_integrity(odcid: &[u8], retry_pkt: &[u8]) -> bool {
    crate::retry::verify_integrity(odcid, retry_pkt)
}

#[cfg(test)]
#[path = "../../tests/unit/conn/handshake.rs"]
mod tests;
