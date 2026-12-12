//! The TLS handshake over CRYPTO frames, Retry, transport parameters, 0-RTT, and its results.

use std::sync::Arc;

use onetdns_tls::engine::{ClientHandshake, Level, ServerHandshake};
use onetdns_tls::TlsError;

use super::cid::PeerCid;
use super::error::{QuicDiagnostic, QuicError, TRANSPORT_PARAMETER_ERROR};
use super::keys::{level_space, suite_aead};
use super::limits::{MAX_CONNECTION_REASSEMBLY, MAX_CRYPTO_REASSEMBLY, MAX_RETRY_TOKEN};
use super::{Connection, Role, SpaceState, APP, INITIAL};
use crate::derive_packet_keys;
use crate::frame::Frame;
use crate::params::TransportParams;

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
        let abandoned: u64 = self.spaces[INITIAL]
            .sent
            .iter()
            .chain(&self.spaces[APP].sent)
            .map(|sent| sent.size)
            .sum();
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(abandoned);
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
        self.flush();
    }

    pub(super) fn pump_tls(&mut self) {
        let (
            outs,
            secrets,
            complete,
            peer_tp,
            alpn,
            early_secret,
            resumed,
            early_accepted,
            client_auth,
            client_identity,
        ) = match self.role {
            Role::Server => {
                let Some(e) = self.tls_server.as_mut() else {
                    return;
                };
                (
                    e.take_crypto(),
                    e.take_secrets(),
                    e.is_complete(),
                    e.peer_transport_params().map(|t| t.to_vec()),
                    e.alpn().map(|a| a.to_vec()),
                    e.take_early_secret(),
                    e.is_resumed(),
                    e.early_data_accepted(),
                    e.client_authenticated(),
                    e.client_auth_identity(),
                )
            }
            Role::Client => {
                let Some(e) = self.tls_client.as_mut() else {
                    return;
                };
                (
                    e.take_crypto(),
                    e.take_secrets(),
                    e.is_complete(),
                    e.peer_transport_params().map(|t| t.to_vec()),
                    e.alpn().map(|a| a.to_vec()),
                    e.take_early_secret(),
                    e.is_resumed(),
                    e.early_data_accepted(),
                    false,
                    None,
                )
            }
        };
        for sp in secrets {
            self.install_secrets(sp);
        }

        if let Some(sec) = early_secret {
            let (aead, klen) = suite_aead(sec.suite);
            let keys = derive_packet_keys(&sec.secret, klen);
            match self.role {
                Role::Client => self.early_send_keys = Some((aead, keys)),
                Role::Server => self.early_recv_keys = Some((aead, keys)),
            }
        }
        for (level, data) in outs {
            let space = &mut self.spaces[level_space(level)];
            if !space.discarded {
                space.out_crypto.extend_from_slice(&data);
            }
        }
        if self.peer_tp.is_none() {
            if let Some(raw) = peer_tp {
                match self.decode_peer_transport_params(&raw) {
                    Some(tp) => {
                        let initial_scid_valid = tp.initial_source_connection_id.is_some()
                            && tp.initial_source_connection_id == self.peer_initial_scid;
                        // RFC 9000 lets only a server send a preferred address, and not a server
                        // using a zero-length connection ID.
                        let preferred_address_valid = tp.preferred_address.is_none()
                            || (self.role == Role::Client
                                && tp
                                    .initial_source_connection_id
                                    .as_ref()
                                    .is_some_and(|scid| !scid.is_empty()));
                        let cid_valid = initial_scid_valid
                            && preferred_address_valid
                            && match self.role {
                                Role::Client => {
                                    tp.original_destination_connection_id.as_deref()
                                        == Some(self.initial_dcid.as_slice())
                                        && match &self.retry_scid {
                                            Some(expected) => {
                                                tp.retry_source_connection_id.as_deref()
                                                    == Some(expected.as_slice())
                                            }
                                            None => tp.retry_source_connection_id.is_none(),
                                        }
                                }
                                Role::Server => {
                                    tp.original_destination_connection_id.is_none()
                                        && tp.retry_source_connection_id.is_none()
                                        && tp.stateless_reset_token.is_none()
                                }
                            };
                        if !cid_valid {
                            self.note_diagnostic(QuicDiagnostic::TransportParameters);
                            self.close_on_error(
                                TRANSPORT_PARAMETER_ERROR,
                                QuicDiagnostic::TransportParameters,
                            );
                            return;
                        }
                        self.peer_max_data = tp.initial_max_data;
                        self.peer_max_streams_bidi = tp.initial_max_streams_bidi;
                        self.peer_max_streams_uni = tp.initial_max_streams_uni;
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
                    }
                    None => {
                        self.note_diagnostic(QuicDiagnostic::TransportParameters);
                        self.close_on_error(
                            TRANSPORT_PARAMETER_ERROR,
                            QuicDiagnostic::TransportParameters,
                        );
                        return;
                    }
                }
            }
        }
        if self.alpn.is_none() {
            self.alpn = alpn;
        }
        if complete && !self.handshake_complete {
            self.handshake_complete = true;
            self.handshake_resumed = resumed;
            self.handshake_early_accepted = early_accepted;
            self.client_authenticated = client_auth;
            self.client_auth_identity = client_identity.map(Arc::from);
            if self.local_max_data < MAX_CONNECTION_REASSEMBLY {
                self.local_max_data = MAX_CONNECTION_REASSEMBLY;
                self.out_frames_app
                    .push(Frame::MaxData(self.local_max_data));
            }

            self.key_update_allowed = true;
            if self.role == Role::Server {
                // Under RFC 9001 a server's handshake is confirmed when it completes; the client's
                // is confirmed when it receives this HANDSHAKE_DONE.
                self.handshake_confirmed = true;
                self.out_frames_app.push(Frame::HandshakeDone);
                // A QUIC server does not use TLS KeyUpdate, and the output, including
                // NewSessionTicket, and the handshake result have been moved out above. There is no
                // reason to keep a state machine holding the transcript, the ClientHello, and mTLS
                // certificates for the connection's idle lifetime.
                self.tls_server = None;
            }
            if self.role == Role::Client {
                if self.early_sent && !early_accepted {
                    let sent = std::mem::take(&mut self.spaces[APP].sent);
                    for sp in &sent {
                        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(sp.size);
                    }
                    self.spaces[APP].rtx.clear();
                    self.out_frames_early.clear();
                    let backup = std::mem::take(&mut self.early_backup);
                    self.out_frames_app.extend(backup);
                } else {
                    let rest = std::mem::take(&mut self.out_frames_early);
                    self.out_frames_app.extend(rest);
                    self.early_backup.clear();
                }
                self.early_send_keys = None;
            }
        }
    }

    /// Tls when TLS refuses the data. The server drops its state machine once the handshake ends,
    /// so handshake data after that is an unexpected message.
    ///
    /// Frame when bytes of the same level remain after a message that changes the receive level,
    /// the PROTOCOL_VIOLATION of RFC 9001. Checked here because the server drops its state machine
    /// in pump_tls.
    fn tls_provide(&mut self, level: Level, data: &[u8]) -> Result<(), QuicError> {
        let provided = match self.role {
            Role::Server => self.tls_server.as_mut().map(|e| e.provide(level, data)),
            Role::Client => self.tls_client.as_mut().map(|e| e.provide(level, data)),
        };
        provided
            .unwrap_or(Err(TlsError::UnexpectedMessage))
            .map_err(QuicError::Tls)?;
        if self.tls_receive_level() != level && self.tls_has_unconsumed_input() {
            return Err(QuicError::Frame);
        }
        self.pump_tls();
        Ok(())
    }

    fn has_tls_engine(&self) -> bool {
        match self.role {
            Role::Server => self.tls_server.is_some(),
            Role::Client => self.tls_client.is_some(),
        }
    }

    /// The server creates its TLS state machine at the first Initial and drops it when the
    /// handshake ends: before that it waits for a ClientHello, after it sits at the application
    /// level.
    fn tls_receive_level(&self) -> Level {
        match self.role {
            Role::Server => match &self.tls_server {
                Some(engine) => engine.receive_level(),
                None if self.handshake_complete => Level::Application,
                None => Level::Initial,
            },
            Role::Client => self
                .tls_client
                .as_ref()
                .map_or(Level::Application, ClientHandshake::receive_level),
        }
    }

    fn tls_has_unconsumed_input(&self) -> bool {
        match self.role {
            Role::Server => self
                .tls_server
                .as_ref()
                .is_some_and(ServerHandshake::has_unconsumed_input),
            Role::Client => self
                .tls_client
                .as_ref()
                .is_some_and(ClientHandshake::has_unconsumed_input),
        }
    }

    /// Routes CRYPTO data by the level rules of RFC 9001: data at TLS's current level is ordered
    /// and passed on, data at a higher level waits until TLS reaches it, and data at a past level
    /// is accepted only as a retransmission. A server that finished the handshake has dropped TLS,
    /// so a handshake message from the client is unexpected.
    ///
    /// Frame when past-level data goes beyond what was received; CryptoBufferExceeded when buffered
    /// data exceeds the limit.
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
            if end > self.spaces[space].crypto_asm.recv_offset {
                return Err(QuicError::Frame);
            }
            return Ok(());
        }
        if space == current && !self.has_tls_engine() {
            return Err(QuicError::Tls(TlsError::UnexpectedMessage));
        }
        let state = &mut self.spaces[space];
        let contiguous = state
            .crypto_asm
            .push(offset, data, MAX_CRYPTO_REASSEMBLY)
            .map_err(|error| match error {
                QuicError::FlowControl => QuicError::CryptoBufferExceeded,
                other => other,
            })?;
        state.crypto_ready.extend_from_slice(&contiguous);
        self.deliver_crypto()
    }

    /// When TLS moves up a level, the data buffered for that level follows. A piece with a gap
    /// before it, left at a level TLS has left, can never be processed: the PROTOCOL_VIOLATION of
    /// RFC 9001.
    fn deliver_crypto(&mut self) -> Result<(), QuicError> {
        while !self.closed {
            let level = self.tls_receive_level();
            let space = level_space(level);
            if self.spaces[space].crypto_ready.is_empty() {
                break;
            }
            let ready = std::mem::take(&mut self.spaces[space].crypto_ready);
            self.tls_provide(level, &ready)?;
            if self.tls_receive_level() == level {
                break;
            }
            if self.spaces[space].crypto_asm.has_pending() {
                return Err(QuicError::Frame);
            }
        }
        Ok(())
    }

    pub(super) fn decode_peer_transport_params(&mut self, raw: &[u8]) -> Option<TransportParams> {
        let decoded = TransportParams::decode(raw);
        if decoded.is_none() {
            self.note_diagnostic(QuicDiagnostic::TransportParameters);
        }
        decoded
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

    pub fn client_authenticated(&self) -> bool {
        self.client_authenticated
    }

    /// Shared, so each query can hold it without a copy.
    pub fn client_auth_identity(&self) -> Option<&Arc<str>> {
        self.client_auth_identity.as_ref()
    }

    pub fn peer_transport_params(&self) -> Option<&TransportParams> {
        self.peer_tp.as_ref()
    }

    pub fn is_resumed(&self) -> bool {
        if self.handshake_complete {
            self.handshake_resumed
        } else {
            match self.role {
                Role::Client => self.tls_client.as_ref().is_some_and(|e| e.is_resumed()),
                Role::Server => self.tls_server.as_ref().is_some_and(|e| e.is_resumed()),
            }
        }
    }

    /// Rejected early data has to be resent.
    pub fn early_data_accepted(&self) -> bool {
        if self.handshake_complete {
            self.handshake_early_accepted
        } else {
            match self.role {
                Role::Client => self
                    .tls_client
                    .as_ref()
                    .is_some_and(|e| e.early_data_accepted()),
                Role::Server => self
                    .tls_server
                    .as_ref()
                    .is_some_and(|e| e.early_data_accepted()),
            }
        }
    }

    /// For resuming the next connection.
    pub fn take_new_sessions(&mut self) -> Vec<onetdns_tls::TlsSession> {
        self.tls_client
            .as_mut()
            .map(|e| e.take_sessions())
            .unwrap_or_default()
    }

    /// Empty on a server-side connection.
    pub fn verified_chain(&self) -> &[onetdns_tls::X509] {
        match self.tls_client.as_ref() {
            Some(e) => e.verified_chain(),
            None => &[],
        }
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
mod tests;
