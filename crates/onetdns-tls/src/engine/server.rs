//! The server's side of the handshake.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::{Level, Secret, SecretPair, EXT_QUIC_TRANSPORT_PARAMETERS};
use crate::cert::{
    certificate_verify_content, CertEntry, CertificateMsg, CertificateVerify,
    REQUESTED_SIGNATURE_SCHEMES,
};
use crate::config::{server_config_wire_is_valid, ServerConfig};
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::keyschedule::{
    finished_key, finished_verify_data, suite_params, Hash, KeySchedule, Transcript,
};
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, ServerHello};
use crate::negotiate::{
    choose_server_key_share, choose_suite, respond_key_exchange, retry_key_share, ServerKeyShare,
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

    /// Sent with HelloRetryRequest, so the server need not keep state.
    hrr_cookie: Option<Vec<u8>>,
    /// Transcript prefix up to the retry.
    hrr_prefix: Option<Vec<u8>>,
    hrr_suite: Option<u16>,
    hrr_group: Option<u16>,
    hrr_client_hello: Option<ClientHello>,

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
            hrr_cookie: None,
            hrr_prefix: None,
            hrr_suite: None,
            hrr_group: None,
            hrr_client_hello: None,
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
            .saturating_add(self.hrr_cookie.as_ref().map_or(0, Vec::capacity))
            .saturating_add(self.hrr_prefix.as_ref().map_or(0, Vec::capacity))
            .saturating_add(
                self.hrr_client_hello
                    .as_ref()
                    .map_or(0, ClientHello::retained_payload_bytes),
            )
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
        while let Some(msg) = self.hr.next_message()? {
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
            && state.suite == suite;
        Ok(Some((state, early_ok)))
    }

    /// Sends HelloRetryRequest only when the retried hello can finish the handshake. A retried
    /// hello cannot change supported groups or ALPN, so a hello with no common group or with
    /// mismatched ALPN is refused at the first hello. When the client's signature algorithms omit
    /// this side's scheme, the handshake continues with the certificate at hand, as RFC 8446
    /// allows.
    ///
    /// NoApplicationProtocol when this side uses ALPN and nothing was agreed; RFC 9001 makes ALPN
    /// mandatory for QUIC.
    #[expect(clippy::too_many_lines)]
    fn on_client_hello(&mut self, ch_msg: &HandshakeMsg) -> Result<(), TlsError> {
        let ch = ClientHello::from_handshake(ch_msg)?;
        ch.validate_tls13()?;
        if ch.ext(EXT_QUIC_TRANSPORT_PARAMETERS).is_none() {
            return Err(TlsError::MissingExtension);
        }
        let server_name = ch.ext(EXT_SERVER_NAME).and_then(Extension::as_server_name);
        if self
            .server_name
            .as_ref()
            .is_some_and(|expected| Some(expected) != server_name.as_ref())
        {
            return Err(TlsError::IllegalParameter);
        }
        self.server_name = server_name;
        if let Some(first) = self.hrr_client_hello.take() {
            if !ch.is_valid_retry_of(&first) {
                return Err(TlsError::IllegalParameter);
            }
        } else if ch.ext(EXT_COOKIE).is_some() {
            return Err(TlsError::IllegalParameter);
        }
        self.peer_tp = ch
            .ext(EXT_QUIC_TRANSPORT_PARAMETERS)
            .map(|e| e.data.clone());
        let negotiated_alpn = ch.select_alpn(&self.cfg.alpn)?;
        if !self.cfg.alpn.is_empty() && negotiated_alpn.is_none() {
            return Err(TlsError::NoApplicationProtocol);
        }

        let (group, client_pub) = match self.hrr_group.take() {
            Some(group) => {
                let echoed = ch
                    .ext(EXT_COOKIE)
                    .ok_or(TlsError::MissingExtension)?
                    .as_cookie()
                    .ok_or(TlsError::Decode)?;
                if self.hrr_cookie.as_deref() != Some(&echoed[..]) {
                    return Err(TlsError::IllegalParameter);
                }
                (group, retry_key_share(&ch, group)?)
            }
            None => match choose_server_key_share(&ch)? {
                ServerKeyShare::Offered { group, public } => (group, public),
                ServerKeyShare::Retry(group) => {
                    let suite =
                        choose_suite(&ch.cipher_suites).ok_or(TlsError::HandshakeFailure)?;
                    let (hash, _) = suite_params(suite).ok_or(TlsError::Internal)?;
                    let cookie = random_32().to_vec();
                    let mut t = Transcript::new(hash);
                    t.update(&ch_msg.encode());
                    t.replace_with_message_hash();
                    let hrr = ServerHello {
                        legacy_version: TLS12,
                        random: crate::msg::HRR_RANDOM,
                        session_id_echo: ch.session_id.clone(),
                        cipher_suite: suite,
                        extensions: vec![
                            Extension::supported_versions_server(TLS13),
                            Extension::key_share_hrr(group),
                            Extension::cookie(&cookie),
                        ],
                    };
                    let hrr_msg = hrr.to_handshake();
                    self.out_initial.extend_from_slice(&hrr_msg.encode());
                    t.update(&hrr_msg.encode());
                    self.hrr_prefix = Some(t.as_bytes().to_vec());
                    self.hrr_suite = Some(suite);
                    self.hrr_group = Some(group);
                    self.hrr_cookie = Some(cookie);
                    self.hrr_client_hello = Some(ch);
                    return Ok(());
                }
            },
        };

        self.alpn = negotiated_alpn.clone();
        self.client_allows_resumption = ch
            .ext(EXT_PSK_KEY_EXCHANGE_MODES)
            .and_then(Extension::as_psk_modes)
            .is_some_and(|modes| modes.contains(&PSK_DHE_KE));

        let suite = self
            .hrr_suite
            .or_else(|| choose_suite(&ch.cipher_suites))
            .ok_or(TlsError::HandshakeFailure)?;
        let (hash, _key_len) = suite_params(suite).ok_or(TlsError::Internal)?;
        let psk = self.try_accept_psk(
            &ch,
            ch_msg,
            suite,
            &negotiated_alpn,
            self.hrr_prefix.as_deref().unwrap_or_default(),
        )?;
        let resumed = psk.is_some();
        if !resumed && ch.ext(EXT_SIGNATURE_ALGORITHMS).is_none() {
            return Err(TlsError::MissingExtension);
        }

        let mut transcript = Transcript::new(hash);
        if let Some(prefix) = self.hrr_prefix.take() {
            transcript.update(&prefix);
        }
        transcript.update(&ch_msg.encode());

        if let Some((state, early_ok)) = &psk {
            if *early_ok {
                let ks_early = KeySchedule::new_with_psk(hash, &state.psk);
                let cets = ks_early.client_early_traffic_secret(&transcript.hash());
                self.early_secret_out = Some(Secret {
                    suite,
                    secret: cets,
                });
                self.early_accepted = true;
            }
        }

        let (server_share, shared) = respond_key_exchange(group, &client_pub)?;
        let mut sh_extensions = vec![
            Extension::supported_versions_server(TLS13),
            Extension::key_share_server(group, &server_share),
        ];
        if resumed {
            sh_extensions.push(Extension::pre_shared_key_server(0));
        }
        let sh = ServerHello {
            legacy_version: TLS12,
            random: random_32(),
            session_id_echo: ch.session_id.clone(),
            cipher_suite: suite,
            extensions: sh_extensions,
        };
        let sh_msg = sh.to_handshake();
        self.out_initial.extend_from_slice(&sh_msg.encode());
        transcript.update(&sh_msg.encode());

        let mut ks = match &psk {
            Some((state, _)) => KeySchedule::new_with_psk(hash, &state.psk),
            None => KeySchedule::new(hash),
        };
        ks.enter_handshake(&shared);
        let th = transcript.hash();
        let chs = ks.client_handshake_traffic_secret(&th);
        let shs = Zeroizing::new(ks.server_handshake_traffic_secret(&th));
        self.pending_secrets.push(SecretPair {
            level: Level::Handshake,
            client: Secret {
                suite,
                secret: chs.clone(),
            },
            server: Secret {
                suite,
                secret: shs.to_vec(),
            },
        });

        let ee = HandshakeMsg::new(
            HandshakeType::EncryptedExtensions,
            encrypted_extensions(
                negotiated_alpn.as_deref(),
                &self.local_tp,
                self.early_accepted,
            ),
        );
        self.out_handshake.extend_from_slice(&ee.encode());
        transcript.update(&ee.encode());

        if !resumed {
            if self.cfg.client_ca.is_some() {
                let cr = HandshakeMsg::new(
                    HandshakeType::CertificateRequest,
                    crate::cert::CertificateRequestMsg::standard().encode(),
                );
                self.out_handshake.extend_from_slice(&cr.encode());
                transcript.update(&cr.encode());
            }

            let cert = CertificateMsg {
                request_context: vec![],
                entries: self
                    .cfg
                    .cert_chain
                    .iter()
                    .map(|der| CertEntry {
                        cert_data: der.clone(),
                        extensions: vec![],
                    })
                    .collect(),
            };
            let cert_msg = HandshakeMsg::new(HandshakeType::Certificate, cert.encode());
            self.out_handshake.extend_from_slice(&cert_msg.encode());
            transcript.update(&cert_msg.encode());

            let cv_content = certificate_verify_content(&transcript.hash(), true);
            let cv = CertificateVerify {
                algorithm: self.cfg.sign_scheme,
                signature: (self.cfg.sign)(&cv_content),
            };
            let cv_msg = HandshakeMsg::new(HandshakeType::CertificateVerify, cv.encode());
            self.out_handshake.extend_from_slice(&cv_msg.encode());
            transcript.update(&cv_msg.encode());
        }

        let sfk = Zeroizing::new(finished_key(hash, &shs));
        let sfin = finished_verify_data(hash, &sfk, &transcript.hash());
        let fin_msg = HandshakeMsg::new(HandshakeType::Finished, sfin);
        self.out_handshake.extend_from_slice(&fin_msg.encode());
        transcript.update(&fin_msg.encode());

        ks.enter_master();
        let th_after = transcript.hash();
        let cap = ks.client_application_traffic_secret(&th_after);
        let sap = ks.server_application_traffic_secret(&th_after);
        self.pending_secrets.push(SecretPair {
            level: Level::Application,
            client: Secret { suite, secret: cap },
            server: Secret { suite, secret: sap },
        });

        self.hash = hash;
        self.suite = suite;
        self.resumed = resumed;
        self.client_hs_secret = chs;
        self.transcript = Some(transcript);
        self.ks = Some(ks);
        self.state = if !resumed && self.cfg.client_ca.is_some() {
            SState::ExpectClientCertificate
        } else {
            SState::ExpectClientFinished
        };
        Ok(())
    }

    fn on_client_certificate(&mut self, msg: &HandshakeMsg) -> Result<(), TlsError> {
        if msg.msg_type != HandshakeType::Certificate {
            return Err(TlsError::UnexpectedMessage);
        }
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
        if msg.msg_type != HandshakeType::CertificateVerify {
            return Err(TlsError::UnexpectedMessage);
        }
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
