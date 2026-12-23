//! The server's side of the handshake.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::{send, Level, Secret, SecretPair, EXT_QUIC_TRANSPORT_PARAMETERS};
use crate::cert::{
    certificate_message, certificate_request_message, certificate_verify_content,
    certificate_verify_message, CertificateMsg, CertificateVerify, REQUESTED_SIGNATURE_SCHEMES,
};
use crate::config::{server_config_wire_is_valid, ServerConfig};
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::keyschedule::{
    finished_key, finished_verify_data, suite_params, Hash, KeySchedule, Transcript,
};
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension};
use crate::negotiate::{
    check_retried_hello, choose_server_key_share, choose_suite, hello_retry_request,
    retry_key_share, server_hello, ServerKeyShare,
};
use crate::sys::{fill_random, now_epoch, random_32};
use crate::wire::Writer;
use crate::x509::X509;
use crate::TlsError;

/// Carries the transport parameters.
pub(super) fn encrypted_extensions(
    alpn: Option<&[u8]>,
    transport_params: &[u8],
    early_data: bool,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.vec16(|w| {
        if let Some(proto) = alpn {
            Extension::alpn(&[proto]).encode_into(w);
        }
        if early_data {
            Extension::early_data().encode_into(w);
        }
        Extension::new(EXT_QUIC_TRANSPORT_PARAMETERS, transport_params.to_vec()).encode_into(w);
    });
    w.buf
}

#[derive(PartialEq, Eq)]
enum SState {
    ExpectClientHello,
    ExpectClientCertificate,
    ExpectClientCertVerify,
    ExpectClientFinished,
    Done,
}

impl SState {
    /// A QUIC client sends nothing after its Finished: RFC 9001 forbids KeyUpdate.
    fn accepts(&self) -> &'static [HandshakeType] {
        match self {
            SState::ExpectClientHello => &[HandshakeType::ClientHello],
            SState::ExpectClientCertificate => &[HandshakeType::Certificate],
            SState::ExpectClientCertVerify => &[HandshakeType::CertificateVerify],
            SState::ExpectClientFinished => &[HandshakeType::Finished],
            SState::Done => &[],
        }
    }
}

/// What a HelloRetryRequest asked for, kept to check the retried hello and go on from it.
struct HelloRetry {
    first: ClientHello,
    cookie: [u8; 32],
    suite: u16,
    group: u16,
    /// The transcript through HelloRetryRequest; the retried hello's binders and transcript
    /// continue it.
    prefix: Vec<u8>,
}

pub struct ServerHandshake {
    /// Shared, so certificates and trust stores are not copied per connection.
    cfg: Arc<ServerConfig>,
    local_tp: Vec<u8>,
    hr: HandshakeReader,
    /// Bytes of the previous level were left when the receive level changed; they cannot be read at
    /// the new level.
    stranded_input: bool,
    state: SState,

    hash: Hash,
    suite: u16,
    client_hs_secret: Vec<u8>,

    transcript: Option<Transcript>,

    ks: Option<KeySchedule>,

    client_cert: Option<X509>,

    resumed: bool,

    early_accepted: bool,

    early_secret_out: Option<Secret>,

    /// Set by HelloRetryRequest until the retried hello arrives.
    retry: Option<HelloRetry>,

    out_initial: Vec<u8>,
    out_handshake: Vec<u8>,

    out_application: Vec<u8>,
    pending_secrets: Vec<SecretPair>,
    peer_tp: Option<Vec<u8>>,
    alpn: Option<Vec<u8>>,
    /// Client SNI bound into tickets.
    server_name: Option<String>,
    client_allows_resumption: bool,
}

impl Drop for ServerHandshake {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.client_hs_secret.zeroize();
    }
}

impl ServerHandshake {
    pub fn new(cfg: Arc<ServerConfig>, local_transport_params: Vec<u8>) -> Self {
        Self {
            cfg,
            local_tp: local_transport_params,
            hr: HandshakeReader::new(),
            stranded_input: false,
            state: SState::ExpectClientHello,
            hash: Hash::Sha256,
            suite: 0,
            client_hs_secret: Vec::new(),
            transcript: None,
            ks: None,
            client_cert: None,
            resumed: false,
            early_accepted: false,
            early_secret_out: None,
            retry: None,
            out_initial: Vec::new(),
            out_handshake: Vec::new(),
            out_application: Vec::new(),
            pending_secrets: Vec::new(),
            peer_tp: None,
            alpn: None,
            server_name: None,
            client_allows_resumption: false,
        }
    }

    /// Mutable handshake payload bytes this connection holds. The QUIC listener's global memory
    /// budget uses it to stop input amplification across connections. The shared ServerConfig is
    /// one per generation, so it is not counted here.
    pub fn retained_payload_bytes(&self) -> usize {
        let mut total = self
            .local_tp
            .capacity()
            .saturating_add(self.hr.retained_payload_bytes())
            .saturating_add(self.client_hs_secret.capacity())
            .saturating_add(
                self.transcript
                    .as_ref()
                    .map_or(0, Transcript::retained_payload_bytes),
            )
            .saturating_add(
                self.ks
                    .as_ref()
                    .map_or(0, KeySchedule::retained_payload_bytes),
            )
            .saturating_add(
                self.client_cert
                    .as_ref()
                    .map_or(0, X509::retained_payload_bytes),
            )
            .saturating_add(self.retry.as_ref().map_or(0, |retry| {
                retry
                    .first
                    .retained_payload_bytes()
                    .saturating_add(retry.prefix.capacity())
            }))
            .saturating_add(self.out_initial.capacity())
            .saturating_add(self.out_handshake.capacity())
            .saturating_add(self.out_application.capacity())
            .saturating_add(
                self.pending_secrets
                    .capacity()
                    .saturating_mul(std::mem::size_of::<SecretPair>()),
            )
            .saturating_add(self.peer_tp.as_ref().map_or(0, Vec::capacity))
            .saturating_add(self.alpn.as_ref().map_or(0, Vec::capacity))
            .saturating_add(self.server_name.as_ref().map_or(0, String::capacity));
        if let Some(secret) = &self.early_secret_out {
            total = total.saturating_add(secret.secret.capacity());
        }
        for pair in &self.pending_secrets {
            total = total
                .saturating_add(pair.client.secret.capacity())
                .saturating_add(pair.server.secret.capacity());
        }
        total
    }

    /// `level` is the encryption level the data arrived at. Bytes of the same level left after a
    /// message that changes the receive level are kept unprocessed; RFC 9001 makes that a
    /// PROTOCOL_VIOLATION connection error, so the caller checks `has_unconsumed_input` and closes.
    /// Calling again in that state is refused.
    ///
    /// UnexpectedMessage for data not at the current receive level, or when bytes of the previous
    /// level remain.
    pub fn provide(&mut self, level: Level, data: &[u8]) -> Result<(), TlsError> {
        if !server_config_wire_is_valid(&self.cfg) || self.local_tp.len() > u16::MAX as usize {
            return Err(TlsError::Internal);
        }
        if self.stranded_input || level != self.receive_level() {
            return Err(TlsError::UnexpectedMessage);
        }
        self.hr.feed(data);
        while let Some(msg) = self.hr.next_message(self.state.accepts())? {
            match self.state {
                SState::ExpectClientHello => self.on_client_hello(&msg)?,
                SState::ExpectClientCertificate => self.on_client_certificate(&msg)?,
                SState::ExpectClientCertVerify => self.on_client_cert_verify(&msg)?,
                SState::ExpectClientFinished => self.on_client_finished(&msg)?,
                SState::Done => return Err(TlsError::UnexpectedMessage),
            }
            if self.receive_level() != level {
                self.stranded_input = self.hr.has_pending();
                break;
            }
        }
        Ok(())
    }

    pub fn receive_level(&self) -> Level {
        match self.state {
            SState::ExpectClientHello => Level::Initial,
            SState::ExpectClientCertificate
            | SState::ExpectClientCertVerify
            | SState::ExpectClientFinished => Level::Handshake,
            SState::Done => Level::Application,
        }
    }

    pub fn has_unconsumed_input(&self) -> bool {
        self.hr.has_pending()
    }

    /// `suite` is the suite chosen now. RFC 8446 lets suites with the same hash share a PSK, but
    /// early data is accepted only with the ticket's own suite. Returns the accepted ticket and
    /// whether early data can be accepted.
    ///
    /// The binder is verified; without that, mimicking a ticket would resume someone else's
    /// session.
    fn try_accept_psk(
        &self,
        ch: &ClientHello,
        ch_msg: &HandshakeMsg,
        suite: u16,
        negotiated_alpn: &Option<Vec<u8>>,
        binder_prefix: &[u8],
    ) -> Result<Option<(crate::session::ResumptionState, bool)>, TlsError> {
        let Some(res) = &self.cfg.resumption else {
            return Ok(None);
        };
        let (hash, _) = suite_params(suite).ok_or(TlsError::Internal)?;
        if self.cfg.client_ca.is_some() {
            return Ok(None);
        }

        let modes_ok = ch
            .ext(EXT_PSK_KEY_EXCHANGE_MODES)
            .and_then(|e| e.as_psk_modes())
            .is_some_and(|m| m.contains(&PSK_DHE_KE));
        let Some(ext) = ch.ext(EXT_PRE_SHARED_KEY) else {
            return Ok(None);
        };
        if !modes_ok {
            return Ok(None);
        }
        let Some((ids, binders)) = ext.as_pre_shared_key_client() else {
            return Ok(None);
        };
        let (Some((identity, obf_age)), Some(binder)) = (ids.first(), binders.first()) else {
            return Ok(None);
        };

        let Some(state) = res.ticketer.open(identity) else {
            return Ok(None);
        };
        if state.server_name != ch.ext(EXT_SERVER_NAME).and_then(Extension::as_server_name)
            || state.alpn != *negotiated_alpn
            || state.hash() != Some(hash)
        {
            return Ok(None);
        }

        let full = ch_msg.encode();
        let binders_len = 2 + binders.iter().map(|b| 1 + b.len()).sum::<usize>();
        if full.len() <= binders_len {
            return Ok(None);
        }
        let truncated = &full[..full.len() - binders_len];
        let mut binder_transcript = Transcript::new(hash);
        binder_transcript.update(binder_prefix);
        binder_transcript.update(truncated);
        let ks_early = KeySchedule::new_with_psk(hash, &state.psk);
        let expect = ks_early.psk_binder(&binder_transcript.hash());
        if !crate::keyschedule::ct_eq(&expect, binder) {
            return Err(TlsError::BadSignature);
        }

        let server_age = onetdns_core::unix_now_ms().saturating_sub(state.issued_ms);
        let client_age = obf_age.wrapping_sub(state.age_add) as u64;
        if server_age > state.lifetime_secs as u64 * 1000
            || client_age.abs_diff(server_age) > 10_000
        {
            return Ok(None);
        }

        let early_ok = ch.ext(EXT_EARLY_DATA).is_some()
            && res.max_early_data > 0
            && state.max_early_data > 0
            && state.suite == suite
            && self.cfg.key_exchange.allows_classical();
        Ok(Some((state, early_ok)))
    }

    /// Sends HelloRetryRequest only when the retried hello can finish the handshake. A retried
    /// hello cannot change supported groups or ALPN, so a hello with no common group or with
    /// mismatched ALPN is refused at the first hello. When the client's signature algorithms omit
    /// this side's scheme, the handshake continues with the certificate at hand, as RFC 8446
    /// allows.
    fn on_client_hello(&mut self, ch_msg: &HandshakeMsg) -> Result<(), TlsError> {
        let retry = self.retry.take();
        let (ch, alpn) = self.read_client_hello(ch_msg, retry.as_ref())?;
        let (group, client_share) = match &retry {
            Some(retry) => (retry.group, retry_key_share(&ch, retry.group)?),
            None => match choose_server_key_share(&ch, self.cfg.key_exchange.groups())? {
                ServerKeyShare::Offered { group, public } => (group, public),
                ServerKeyShare::Retry(group) => return self.send_hello_retry(ch_msg, ch, group),
            },
        };
        let (suite, prefix) = match retry {
            Some(retry) => (retry.suite, retry.prefix),
            None => {
                let suite = choose_suite(&ch.cipher_suites).ok_or(TlsError::HandshakeFailure)?;
                (suite, Vec::new())
            }
        };
        let (hash, _) = suite_params(suite).ok_or(TlsError::Internal)?;
        self.alpn = alpn;
        self.client_allows_resumption = ch
            .ext(EXT_PSK_KEY_EXCHANGE_MODES)
            .and_then(Extension::as_psk_modes)
            .is_some_and(|modes| modes.contains(&PSK_DHE_KE));
        let psk = self.try_accept_psk(&ch, ch_msg, suite, &self.alpn, &prefix)?;
        let resumed = psk.is_some();
        if !resumed && ch.ext(EXT_SIGNATURE_ALGORITHMS).is_none() {
            return Err(TlsError::MissingExtension);
        }

        let mut transcript = Transcript::new(hash);
        transcript.update(&prefix);
        transcript.update(&ch_msg.encode());
        let mut ks = match &psk {
            Some((state, early_ok)) => {
                let ks = KeySchedule::new_with_psk(hash, &state.psk);
                if *early_ok {
                    let secret = ks.client_early_traffic_secret(&transcript.hash());
                    self.early_secret_out = Some(Secret { suite, secret });
                    self.early_accepted = true;
                }
                ks
            }
            None => KeySchedule::new(hash),
        };
        let (reply, shared) = server_hello(&ch, suite, group, &client_share, resumed)?;
        send(&mut self.out_initial, &mut transcript, &reply);
        ks.enter_handshake(&shared);
        self.hash = hash;
        self.suite = suite;
        self.resumed = resumed;
        self.send_flight(ks, transcript);
        Ok(())
    }

    /// Checks the hello, against the first one when it answers HelloRetryRequest, and keeps the
    /// client's name and transport parameters. Returns it with the agreed ALPN protocol, or
    /// NoApplicationProtocol when this side uses ALPN and nothing was agreed; RFC 9001 makes ALPN
    /// mandatory for QUIC.
    fn read_client_hello(
        &mut self,
        ch_msg: &HandshakeMsg,
        retry: Option<&HelloRetry>,
    ) -> Result<(ClientHello, Option<Vec<u8>>), TlsError> {
        let ch = ClientHello::from_handshake(ch_msg)?;
        ch.validate_tls13()?;
        if ch.ext(EXT_QUIC_TRANSPORT_PARAMETERS).is_none() {
            return Err(TlsError::MissingExtension);
        }
        match retry {
            Some(retry) => check_retried_hello(&ch, &retry.first, &retry.cookie)?,
            None if ch.ext(EXT_COOKIE).is_some() => return Err(TlsError::IllegalParameter),
            None => {}
        }
        self.server_name = ch.ext(EXT_SERVER_NAME).and_then(Extension::as_server_name);
        self.peer_tp = ch
            .ext(EXT_QUIC_TRANSPORT_PARAMETERS)
            .map(|e| e.data.clone());
        let alpn = ch.select_alpn(&self.cfg.alpn)?;
        if !self.cfg.alpn.is_empty() && alpn.is_none() {
            return Err(TlsError::NoApplicationProtocol);
        }
        Ok((ch, alpn))
    }

    /// Asks for a key share in `group` and keeps what the retried hello is checked against.
    fn send_hello_retry(
        &mut self,
        ch_msg: &HandshakeMsg,
        first: ClientHello,
        group: u16,
    ) -> Result<(), TlsError> {
        let suite = choose_suite(&first.cipher_suites).ok_or(TlsError::HandshakeFailure)?;
        let (hash, _) = suite_params(suite).ok_or(TlsError::Internal)?;
        let cookie = random_32();
        let mut transcript = Transcript::new(hash);
        transcript.update(&ch_msg.encode());
        transcript.replace_with_message_hash();
        let request = hello_retry_request(&first, suite, group, &cookie);
        send(&mut self.out_initial, &mut transcript, &request);
        self.retry = Some(HelloRetry {
            first,
            cookie,
            suite,
            group,
            prefix: transcript.as_bytes().to_vec(),
        });
        Ok(())
    }

    /// Queues EncryptedExtensions through Finished, and derives the keys that protect them and the
    /// application keys after them. `ks` has entered the handshake and `transcript` ends at
    /// ServerHello.
    fn send_flight(&mut self, mut ks: KeySchedule, mut transcript: Transcript) {
        let (hash, suite) = (self.hash, self.suite);
        let th = transcript.hash();
        let client_secret = ks.client_handshake_traffic_secret(&th);
        let server_secret = Zeroizing::new(ks.server_handshake_traffic_secret(&th));
        self.pending_secrets.push(SecretPair {
            level: Level::Handshake,
            client: Secret {
                suite,
                secret: client_secret.clone(),
            },
            server: Secret {
                suite,
                secret: server_secret.to_vec(),
            },
        });

        let request_certificate = !self.resumed && self.cfg.client_ca.is_some();
        let out = &mut self.out_handshake;
        let extensions =
            encrypted_extensions(self.alpn.as_deref(), &self.local_tp, self.early_accepted);
        let extensions = HandshakeMsg::new(HandshakeType::EncryptedExtensions, extensions);
        send(out, &mut transcript, &extensions);
        if request_certificate {
            send(out, &mut transcript, &certificate_request_message());
        }
        if !self.resumed {
            let cfg = &self.cfg;
            send(out, &mut transcript, &certificate_message(&cfg.cert_chain));
            let verify =
                certificate_verify_message(&transcript.hash(), true, cfg.sign_scheme, &*cfg.sign);
            send(out, &mut transcript, &verify);
        }
        let key = Zeroizing::new(finished_key(hash, &server_secret));
        let finished = finished_verify_data(hash, &key, &transcript.hash());
        let finished = HandshakeMsg::new(HandshakeType::Finished, finished);
        send(out, &mut transcript, &finished);

        ks.enter_master();
        let th = transcript.hash();
        self.pending_secrets.push(SecretPair {
            level: Level::Application,
            client: Secret {
                suite,
                secret: ks.client_application_traffic_secret(&th),
            },
            server: Secret {
                suite,
                secret: ks.server_application_traffic_secret(&th),
            },
        });
        self.client_hs_secret = client_secret;
        self.transcript = Some(transcript);
        self.ks = Some(ks);
        self.state = if request_certificate {
            SState::ExpectClientCertificate
        } else {
            SState::ExpectClientFinished
        };
    }

    fn on_client_certificate(&mut self, msg: &HandshakeMsg) -> Result<(), TlsError> {
        let ccert = CertificateMsg::parse(&msg.body)?;

        if ccert.entries.is_empty() {
            return Err(TlsError::CertificateRequired);
        }
        let chain: Vec<X509> = ccert
            .entries
            .iter()
            .map(|e| X509::parse(&e.cert_data))
            .collect::<Result<_, _>>()?;
        let store = self.cfg.client_ca.as_ref().ok_or(TlsError::Internal)?;
        crate::trust::verify_client_chain(&chain, store, now_epoch())?;
        self.client_cert = Some(chain.first().ok_or(TlsError::Internal)?.clone());
        let transcript = self.transcript.as_mut().ok_or(TlsError::Internal)?;
        transcript.update(&msg.encode());
        self.state = SState::ExpectClientCertVerify;
        Ok(())
    }

    fn on_client_cert_verify(&mut self, msg: &HandshakeMsg) -> Result<(), TlsError> {
        let transcript = self.transcript.as_mut().ok_or(TlsError::Internal)?;
        let th_before_cv = transcript.hash();
        let cv = CertificateVerify::parse(&msg.body)?;
        let certificate = self.client_cert.as_ref().ok_or(TlsError::Internal)?;
        let cv_content = certificate_verify_content(&th_before_cv, false);
        cv.verify_tls13(certificate, &REQUESTED_SIGNATURE_SCHEMES, &cv_content)?;
        transcript.update(&msg.encode());
        self.state = SState::ExpectClientFinished;
        Ok(())
    }

    /// The last check against a forged handshake; compared in constant time.
    fn on_client_finished(&mut self, fin_msg: &HandshakeMsg) -> Result<(), TlsError> {
        let transcript = self.transcript.as_mut().ok_or(TlsError::Internal)?;
        let cfk = Zeroizing::new(finished_key(self.hash, &self.client_hs_secret));
        fin_msg.verify_finished(&finished_verify_data(self.hash, &cfk, &transcript.hash()))?;
        transcript.update(&fin_msg.encode());
        self.state = SState::Done;

        if let Some(res) = self.cfg.resumption.clone() {
            if self.cfg.client_ca.is_none()
                && self.client_allows_resumption
                && res.lifetime_secs > 0
            {
                let th_fin = self.transcript.as_ref().ok_or(TlsError::Internal)?.hash();
                let ks = self.ks.as_ref().ok_or(TlsError::Internal)?;
                let res_master = Zeroizing::new(ks.resumption_master_secret(&th_fin));
                let mut nonce = [0u8; 8];
                fill_random(&mut nonce);
                let psk = crate::keyschedule::resumption_psk(self.hash, &res_master, &nonce);
                let mut age4 = [0u8; 4];
                fill_random(&mut age4);
                let age_add = u32::from_be_bytes(age4);
                let state = crate::session::ResumptionState {
                    server_name: self.server_name.clone(),
                    suite: self.suite,
                    psk,
                    alpn: self.alpn.clone(),
                    issued_ms: onetdns_core::unix_now_ms(),
                    age_add,
                    lifetime_secs: res.lifetime_secs,
                    max_early_data: res.max_early_data,
                };
                let ticket = res.ticketer.seal(&state).ok_or(TlsError::Internal)?;
                let mut extensions = Vec::new();
                if res.max_early_data > 0 {
                    extensions.push(Extension::early_data_nst(res.max_early_data));
                }
                let nst = crate::msg::NewSessionTicket {
                    lifetime_secs: res.lifetime_secs,
                    age_add,
                    nonce: nonce.to_vec(),
                    ticket,
                    extensions,
                };
                let msg = HandshakeMsg::new(HandshakeType::NewSessionTicket, nst.encode());
                self.out_application.extend_from_slice(&msg.encode());
            }
        }
        Ok(())
    }

    pub fn take_crypto(&mut self) -> Vec<(Level, Vec<u8>)> {
        let mut out = Vec::new();
        if !self.out_initial.is_empty() {
            out.push((Level::Initial, std::mem::take(&mut self.out_initial)));
        }
        if !self.out_handshake.is_empty() {
            out.push((Level::Handshake, std::mem::take(&mut self.out_handshake)));
        }
        if !self.out_application.is_empty() {
            out.push((
                Level::Application,
                std::mem::take(&mut self.out_application),
            ));
        }
        out
    }

    pub fn take_secrets(&mut self) -> Vec<SecretPair> {
        std::mem::take(&mut self.pending_secrets)
    }

    pub fn take_early_secret(&mut self) -> Option<Secret> {
        self.early_secret_out.take()
    }

    pub fn is_resumed(&self) -> bool {
        self.resumed
    }

    pub fn early_data_accepted(&self) -> bool {
        self.early_accepted
    }

    pub fn peer_transport_params(&self) -> Option<&[u8]> {
        self.peer_tp.as_deref()
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// Some only once the handshake is done and the client proved a certificate from the client CA.
    pub fn client_auth_identity(&self) -> Option<String> {
        if self.state != SState::Done {
            return None;
        }
        self.client_cert.as_ref().map(crate::trust::client_identity)
    }

    pub fn is_complete(&self) -> bool {
        self.state == SState::Done
    }
}

#[cfg(test)]
mod tests;
