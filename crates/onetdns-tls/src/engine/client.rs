//! The client's side of the handshake.

use zeroize::Zeroizing;

use super::{Level, Secret, SecretPair, EXT_QUIC_TRANSPORT_PARAMETERS};
use crate::cert::{
    certificate_verify_content, tls13_signature_scheme_allowed, CertEntry, CertificateMsg,
    CertificateVerify,
};
use crate::config::{client_config_wire_is_valid, ClientConfig};
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::keyschedule::{
    finished_key, finished_verify_data, suite_params, Hash, KeySchedule, Transcript,
};
use crate::kx::KeyExchange;
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, ServerHello};
use crate::negotiate::{
    client_key_shares, client_shared_secret, new_key_exchange, CLIENT_SIGNATURE_SCHEMES,
    TLS13_GROUPS, TLS13_SUITES,
};
use crate::sys::{now_epoch, random_32};
use crate::x509::X509;
use crate::TlsError;

#[derive(PartialEq, Eq)]
enum CState {
    ExpectServerHello,
    ExpectFlight,
    Done,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CFlightState {
    EncryptedExtensions,
    CertificateOrRequest,
    Certificate,
    CertificateVerify,
    Finished,
}

pub struct ClientHandshake {
    cfg: ClientConfig,
    /// The key shares the last hello sent.
    shares: Vec<KeyExchange>,
    /// The transcript up to the ServerHello. After a HelloRetryRequest it holds the first hello's
    /// hash, the request, and the second hello.
    ch_wire: Vec<u8>,
    /// The last hello sent; the server's reply is checked against it.
    hello: ClientHello,
    hr: HandshakeReader,
    /// Bytes of the previous level were left when the receive level changed; they cannot be read at
    /// the new level.
    stranded_input: bool,
    state: CState,
    flight_state: CFlightState,
    transcript: Option<Transcript>,
    ks: Option<KeySchedule>,
    hash: Hash,
    suite: u16,
    client_hs_secret: Vec<u8>,
    server_hs_secret: Vec<u8>,
    leaf_cert: Option<X509>,

    /// Schemes the server accepts when it asks for a client certificate; None when it did not ask.
    requested_schemes: Option<Vec<u16>>,

    seen_cert_verify: bool,

    psk_session: Option<crate::session::TlsSession>,
    psk_accepted: bool,
    early_offered: bool,
    early_accepted: bool,

    early_secret_out: Option<Secret>,

    res_master: Vec<u8>,

    new_sessions: Vec<crate::session::TlsSession>,

    /// A second HelloRetryRequest would loop forever.
    hrr_done: bool,
    out_initial: Vec<u8>,
    out_handshake: Vec<u8>,
    pending_secrets: Vec<SecretPair>,
    peer_tp: Option<Vec<u8>>,
    alpn: Option<Vec<u8>>,
    verified_chain: Vec<X509>,
}

impl Drop for ClientHandshake {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.client_hs_secret.zeroize();
        self.server_hs_secret.zeroize();
        self.res_master.zeroize();
    }
}

impl ClientHandshake {
    #[expect(clippy::too_many_lines)]
    pub fn new(cfg: ClientConfig, local_transport_params: Vec<u8>) -> Result<Self, TlsError> {
        if !client_config_wire_is_valid(&cfg) || local_transport_params.len() > u16::MAX as usize {
            return Err(TlsError::Internal);
        }
        let shares = client_key_shares(cfg.send_key_share)?;
        let now = onetdns_core::unix_now_ms();
        let session = cfg
            .session
            .clone()
            .filter(|s| s.is_fresh(now) && suite_params(s.suite).is_some());

        let key_shares: Vec<(u16, Vec<u8>)> = shares
            .iter()
            .map(|kx| (kx.group(), kx.public_bytes()))
            .collect();
        let mut extensions = vec![
            Extension::supported_versions_client(&[TLS13]),
            Extension::supported_groups(&TLS13_GROUPS),
            Extension::signature_algorithms(&CLIENT_SIGNATURE_SCHEMES),
            Extension::key_share_client(&key_shares),
        ];
        if let Some(host) = cfg.sni() {
            extensions.push(Extension::server_name(host));
        }
        extensions.push(Extension::new(
            EXT_QUIC_TRANSPORT_PARAMETERS,
            local_transport_params,
        ));
        extensions.push(Extension::psk_key_exchange_modes(&[PSK_DHE_KE]));
        if !cfg.alpn.is_empty() {
            let protos: Vec<&[u8]> = cfg.alpn.iter().map(|v| v.as_slice()).collect();
            extensions.push(Extension::alpn(&protos));
        }

        let mut early_offered = false;
        if let Some(s) = &session {
            let alpn_same = s.alpn.is_none() || cfg.alpn.first() == s.alpn.as_ref();
            if cfg.enable_early_data && s.max_early_data > 0 && alpn_same {
                extensions.push(Extension::early_data());
                early_offered = true;
            }
            let (h, _) = suite_params(s.suite).ok_or(TlsError::Internal)?;
            extensions.push(Extension::pre_shared_key_client(
                &s.ticket,
                s.obfuscated_age(now),
                h.len(),
            ));
        }

        let mut cipher_suites = TLS13_SUITES.to_vec();
        if let Some(s) = &session {
            cipher_suites.retain(|cs| *cs != s.suite);
            cipher_suites.insert(0, s.suite);
        }
        let ch = ClientHello {
            legacy_version: TLS12,
            random: random_32(),

            session_id: Vec::new(),

            cipher_suites,
            compression_methods: vec![0],
            extensions,
        };
        let mut ch_wire = ch.to_handshake().encode();

        let mut early_secret_out = None;
        if let Some(s) = &session {
            let (h, _) = suite_params(s.suite).ok_or(TlsError::Internal)?;
            let binders_len = 2 + 1 + h.len();
            if ch_wire.len() <= binders_len {
                return Err(TlsError::Internal);
            }
            let truncated_hash = h.digest(&ch_wire[..ch_wire.len() - binders_len]);
            let ks_early = KeySchedule::new_with_psk(h, &s.psk);
            let binder = ks_early.psk_binder(&truncated_hash);
            let at = ch_wire.len() - h.len();
            ch_wire[at..].copy_from_slice(&binder);

            if early_offered {
                let cets = ks_early.client_early_traffic_secret(&h.digest(&ch_wire));
                early_secret_out = Some(Secret {
                    suite: s.suite,
                    secret: cets,
                });
            }
        }

        Ok(Self {
            cfg,
            shares,
            out_initial: ch_wire.clone(),
            ch_wire,
            hello: ch,
            hr: HandshakeReader::new(),
            stranded_input: false,
            state: CState::ExpectServerHello,
            flight_state: CFlightState::EncryptedExtensions,
            transcript: None,
            ks: None,
            hash: Hash::Sha256,
            suite: 0,
            client_hs_secret: Vec::new(),
            server_hs_secret: Vec::new(),
            leaf_cert: None,
            requested_schemes: None,
            seen_cert_verify: false,
            psk_session: session,
            psk_accepted: false,
            early_offered,
            early_accepted: false,
            early_secret_out,
            res_master: Vec::new(),
            new_sessions: Vec::new(),
            hrr_done: false,
            out_handshake: Vec::new(),
            pending_secrets: Vec::new(),
            peer_tp: None,
            alpn: None,
            verified_chain: Vec::new(),
        })
    }

    /// Same rules as the server's `provide`: bytes left after a message that changes the receive
    /// level stay unprocessed, and the caller checks `has_unconsumed_input` and closes.
    ///
    /// UnexpectedMessage for data not at the current receive level, or when bytes of the previous
    /// level remain.
    pub fn provide(&mut self, level: Level, data: &[u8]) -> Result<(), TlsError> {
        if self.stranded_input || level != self.receive_level() {
            return Err(TlsError::UnexpectedMessage);
        }
        self.hr.feed(data);
        while let Some(msg) = self.hr.next_message()? {
            match self.state {
                CState::ExpectServerHello => self.on_server_hello(&msg)?,
                CState::ExpectFlight => self.on_flight_msg(&msg)?,
                CState::Done => self.on_post_handshake(&msg)?,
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
            CState::ExpectServerHello => Level::Initial,
            CState::ExpectFlight => Level::Handshake,
            CState::Done => Level::Application,
        }
    }

    pub fn has_unconsumed_input(&self) -> bool {
        self.hr.has_pending()
    }

    /// A request naming a group gets a new key share for it; a cookie-only request keeps the
    /// earlier key shares and adds the cookie. PSK offers whose hash differs from the chosen suite
    /// are dropped.
    ///
    /// Accepted only once; a second one is rejected, so a server cannot make the client retry
    /// forever. The transcript is replaced with its hash as the spec requires.
    fn on_hello_retry(&mut self, hrr: &HandshakeMsg, sh: &ServerHello) -> Result<(), TlsError> {
        if self.hrr_done {
            return Err(TlsError::UnexpectedMessage);
        }
        let retry_group = sh.validate_retry_request(&self.hello)?;
        let cookie = match sh.ext(EXT_COOKIE) {
            Some(extension) => Some(extension.as_cookie().ok_or(TlsError::Decode)?),
            None => None,
        };
        let (hash, _) = suite_params(sh.cipher_suite).ok_or(TlsError::IllegalParameter)?;
        let first_ch = &self.hello;
        if !first_ch.cipher_suites.contains(&sh.cipher_suite) {
            return Err(TlsError::IllegalParameter);
        }

        let mut t = Transcript::new(hash);
        t.update(&self.ch_wire);
        t.replace_with_message_hash();
        t.update(&hrr.encode());

        if self
            .psk_session
            .as_ref()
            .is_some_and(|session| session.hash() != Some(hash))
        {
            self.psk_session = None;
        }
        if let Some(group) = retry_group {
            self.shares = vec![new_key_exchange(group)?];
        }
        let key_shares: Vec<(u16, Vec<u8>)> = self
            .shares
            .iter()
            .map(|kx| (kx.group(), kx.public_bytes()))
            .collect();
        let mut extensions = Vec::with_capacity(first_ch.extensions.len() + 1);
        for extension in &first_ch.extensions {
            match extension.ext_type {
                EXT_KEY_SHARE => extensions.push(Extension::key_share_client(&key_shares)),
                EXT_EARLY_DATA | EXT_COOKIE | EXT_PRE_SHARED_KEY => {}
                _ => extensions.push(extension.clone()),
            }
        }
        if let Some(c) = &cookie {
            extensions.push(Extension::cookie(c));
        }
        if let Some(session) = &self.psk_session {
            extensions.push(Extension::pre_shared_key_client(
                &session.ticket,
                session.obfuscated_age(onetdns_core::unix_now_ms()),
                hash.len(),
            ));
        }
        let ch2 = ClientHello {
            legacy_version: first_ch.legacy_version,
            random: first_ch.random,
            session_id: first_ch.session_id.clone(),
            cipher_suites: first_ch.cipher_suites.clone(),
            compression_methods: first_ch.compression_methods.clone(),
            extensions,
        };
        let mut ch2_wire = ch2.to_handshake().encode();
        if let Some(session) = &self.psk_session {
            let binders_len = 2 + 1 + hash.len();
            if ch2_wire.len() <= binders_len {
                return Err(TlsError::Internal);
            }
            let mut binder_transcript = Transcript::new(hash);
            binder_transcript.update(t.as_bytes());
            binder_transcript.update(&ch2_wire[..ch2_wire.len() - binders_len]);
            let schedule = KeySchedule::new_with_psk(hash, &session.psk);
            let binder = schedule.psk_binder(&binder_transcript.hash());
            let at = ch2_wire.len() - hash.len();
            ch2_wire[at..].copy_from_slice(&binder);
        }
        t.update(&ch2_wire);

        self.ch_wire = t.as_bytes().to_vec();
        self.out_initial.extend_from_slice(&ch2_wire);
        self.hello = ch2;

        self.early_offered = false;
        self.early_secret_out = None;
        self.hrr_done = true;
        self.suite = sh.cipher_suite;
        Ok(())
    }

    fn on_server_hello(&mut self, sh_msg: &HandshakeMsg) -> Result<(), TlsError> {
        let sh = ServerHello::from_handshake(sh_msg)?;

        if sh.random == crate::msg::HRR_RANDOM {
            return self.on_hello_retry(sh_msg, &sh);
        }
        sh.validate_tls13(&self.hello, false)?;
        let suite = sh.cipher_suite;
        if self.hrr_done && self.suite != suite {
            return Err(TlsError::IllegalParameter);
        }
        let (hash, _key_len) = suite_params(suite).ok_or(TlsError::IllegalParameter)?;
        let shared = client_shared_secret(&self.shares, &sh)?;

        let psk_accepted = match sh.ext(EXT_PRE_SHARED_KEY) {
            None => false,
            Some(extension) => {
                let selected = extension
                    .as_pre_shared_key_server()
                    .ok_or(TlsError::Decode)?;
                let session = self
                    .psk_session
                    .as_ref()
                    .ok_or(TlsError::UnsupportedExtension)?;
                if selected != 0 || session.hash() != Some(hash) {
                    return Err(TlsError::IllegalParameter);
                }
                true
            }
        };

        let mut transcript = Transcript::new(hash);
        transcript.update(&self.ch_wire);
        transcript.update(&sh_msg.encode());

        let mut ks = if psk_accepted {
            let psk = &self.psk_session.as_ref().ok_or(TlsError::Internal)?.psk;
            KeySchedule::new_with_psk(hash, psk)
        } else {
            KeySchedule::new(hash)
        };
        ks.enter_handshake(&shared);
        let th = transcript.hash();
        let chs = ks.client_handshake_traffic_secret(&th);
        let shs = ks.server_handshake_traffic_secret(&th);
        self.pending_secrets.push(SecretPair {
            level: Level::Handshake,
            client: Secret {
                suite,
                secret: chs.clone(),
            },
            server: Secret {
                suite,
                secret: shs.clone(),
            },
        });

        self.hash = hash;
        self.suite = suite;
        self.psk_accepted = psk_accepted;
        self.client_hs_secret = chs;
        self.server_hs_secret = shs;
        self.transcript = Some(transcript);
        self.ks = Some(ks);
        self.state = CState::ExpectFlight;
        Ok(())
    }

    #[expect(clippy::too_many_lines)]
    fn on_flight_msg(&mut self, msg: &HandshakeMsg) -> Result<(), TlsError> {
        let transcript = self.transcript.as_mut().ok_or(TlsError::Internal)?;
        match msg.msg_type {
            HandshakeType::EncryptedExtensions => {
                if self.flight_state != CFlightState::EncryptedExtensions {
                    return Err(TlsError::UnexpectedMessage);
                }
                let mut peer_tp = None;
                for extension in Extension::parse_vector(&msg.body)? {
                    match extension.ext_type {
                        EXT_QUIC_TRANSPORT_PARAMETERS => peer_tp = Some(extension.data),
                        EXT_ALPN => self.alpn = Some(extension.selected_alpn(&self.cfg.alpn)?),
                        EXT_EARLY_DATA => {
                            if !self.early_offered {
                                return Err(TlsError::UnsupportedExtension);
                            }
                            if !extension.data.is_empty() {
                                return Err(TlsError::Decode);
                            }
                            self.early_accepted = true;
                        }
                        EXT_SERVER_NAME => {
                            if self.hello.ext(EXT_SERVER_NAME).is_none() {
                                return Err(TlsError::UnsupportedExtension);
                            }
                            if !extension.data.is_empty() {
                                return Err(TlsError::Decode);
                            }
                        }
                        EXT_SUPPORTED_GROUPS => {
                            extension.as_supported_groups().ok_or(TlsError::Decode)?;
                        }
                        other if self.hello.ext(other).is_some() => {
                            return Err(TlsError::IllegalParameter)
                        }
                        _ => return Err(TlsError::UnsupportedExtension),
                    }
                }
                if !self.cfg.alpn.is_empty() && self.alpn.is_none() {
                    return Err(TlsError::NoApplicationProtocol);
                }
                // A resumed session must use the same application protocol as when it was first
                // made. Early data can be accepted only when resuming with the ticket's own suite,
                // as RFC 8446 requires.
                let session = self.psk_session.as_ref().filter(|_| self.psk_accepted);
                if session.is_some_and(|session| session.alpn != self.alpn)
                    || (self.early_accepted
                        && session.is_none_or(|session| session.suite != self.suite))
                {
                    return Err(TlsError::IllegalParameter);
                }
                self.peer_tp = Some(peer_tp.ok_or(TlsError::MissingExtension)?);
                self.flight_state = if self.psk_accepted {
                    CFlightState::Finished
                } else {
                    CFlightState::CertificateOrRequest
                };
                transcript.update(&msg.encode());
                Ok(())
            }
            HandshakeType::CertificateRequest => {
                if self.flight_state != CFlightState::CertificateOrRequest {
                    return Err(TlsError::UnexpectedMessage);
                }
                let request = crate::cert::CertificateRequestMsg::parse(&msg.body)?;
                self.requested_schemes = Some(request.handshake_signature_algorithms()?);
                self.flight_state = CFlightState::Certificate;
                transcript.update(&msg.encode());
                Ok(())
            }
            HandshakeType::Certificate => {
                if !matches!(
                    self.flight_state,
                    CFlightState::CertificateOrRequest | CFlightState::Certificate
                ) {
                    return Err(TlsError::UnexpectedMessage);
                }
                let cert = CertificateMsg::parse(&msg.body)?;
                let leaf = cert.leaf().ok_or(TlsError::Decode)?;
                let x = X509::parse(leaf)?;

                self.verified_chain = match &self.cfg.roots {
                    Some(store) => {
                        let chain: Vec<X509> = cert
                            .entries
                            .iter()
                            .map(|e| X509::parse(&e.cert_data))
                            .collect::<Result<_, _>>()?;
                        crate::trust::verify_chain(
                            &chain,
                            store,
                            &self.cfg.server_name,
                            now_epoch(),
                        )?
                    }
                    None => {
                        if self.cfg.insecure_verifier.is_none() {
                            return Err(TlsError::BadCert);
                        }
                        if self.cfg.verify_name && !x.matches_hostname(&self.cfg.server_name) {
                            return Err(TlsError::BadCert);
                        }
                        Vec::new()
                    }
                };
                self.leaf_cert = Some(x);
                self.flight_state = CFlightState::CertificateVerify;
                transcript.update(&msg.encode());
                Ok(())
            }
            HandshakeType::CertificateVerify => {
                if self.flight_state != CFlightState::CertificateVerify {
                    return Err(TlsError::UnexpectedMessage);
                }
                let th_before_cv = transcript.hash();
                let cv = CertificateVerify::parse(&msg.body)?;
                let certificate = self.leaf_cert.as_ref().ok_or(TlsError::Internal)?;
                let cv_content = certificate_verify_content(&th_before_cv, true);
                cv.verify_tls13(certificate, &self.hello.signature_algorithms(), &cv_content)?;
                self.seen_cert_verify = true;
                self.flight_state = CFlightState::Finished;
                transcript.update(&msg.encode());
                Ok(())
            }
            HandshakeType::Finished => {
                if self.flight_state != CFlightState::Finished
                    || (!self.psk_accepted && !self.seen_cert_verify)
                {
                    return Err(TlsError::UnexpectedMessage);
                }
                let sfk = Zeroizing::new(finished_key(self.hash, &self.server_hs_secret));
                msg.verify_finished(&finished_verify_data(self.hash, &sfk, &transcript.hash()))?;
                transcript.update(&msg.encode());
                let th_after = transcript.hash();

                if let Some(requested) = &self.requested_schemes {
                    // If the key's scheme is one the server does not accept, reply with an empty
                    // Certificate instead. RFC 8446 has clients without a suitable certificate do
                    // this, and the server decides whether to continue.
                    let client_cert = self
                        .cfg
                        .client_cert
                        .as_ref()
                        .filter(|cc| tls13_signature_scheme_allowed(cc.sign_scheme, requested));
                    let entries: Vec<CertEntry> = client_cert
                        .map(|cc| {
                            cc.chain
                                .iter()
                                .map(|c| CertEntry {
                                    cert_data: c.clone(),
                                    extensions: vec![],
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let cmsg = CertificateMsg {
                        request_context: vec![],
                        entries,
                    };
                    let cert_hs = HandshakeMsg::new(HandshakeType::Certificate, cmsg.encode());
                    self.out_handshake.extend_from_slice(&cert_hs.encode());
                    transcript.update(&cert_hs.encode());
                    if let Some(cc) = client_cert {
                        let content = certificate_verify_content(&transcript.hash(), false);
                        let cv = CertificateVerify {
                            algorithm: cc.sign_scheme,
                            signature: (cc.sign)(&content),
                        };
                        let cv_hs =
                            HandshakeMsg::new(HandshakeType::CertificateVerify, cv.encode());
                        self.out_handshake.extend_from_slice(&cv_hs.encode());
                        transcript.update(&cv_hs.encode());
                    }
                }

                let cfk = Zeroizing::new(finished_key(self.hash, &self.client_hs_secret));
                let cfin = finished_verify_data(self.hash, &cfk, &transcript.hash());
                let fin_msg = HandshakeMsg::new(HandshakeType::Finished, cfin);
                self.out_handshake.extend_from_slice(&fin_msg.encode());
                transcript.update(&fin_msg.encode());
                let th_client_fin = transcript.hash();

                let ks = self.ks.as_mut().ok_or(TlsError::Internal)?;
                ks.enter_master();
                let cap = ks.client_application_traffic_secret(&th_after);
                let sap = ks.server_application_traffic_secret(&th_after);

                self.res_master = ks.resumption_master_secret(&th_client_fin);
                self.pending_secrets.push(SecretPair {
                    level: Level::Application,
                    client: Secret {
                        suite: self.suite,
                        secret: cap,
                    },
                    server: Secret {
                        suite: self.suite,
                        secret: sap,
                    },
                });
                self.state = CState::Done;
                Ok(())
            }
            _ => Err(TlsError::UnexpectedMessage),
        }
    }

    /// Session tickets arrive here.
    fn on_post_handshake(&mut self, msg: &HandshakeMsg) -> Result<(), TlsError> {
        match msg.msg_type {
            HandshakeType::NewSessionTicket => {
                let nst = crate::msg::NewSessionTicket::parse(&msg.body)?;
                if self.res_master.is_empty() || nst.lifetime_secs == 0 {
                    return Ok(());
                }
                let psk =
                    crate::keyschedule::resumption_psk(self.hash, &self.res_master, &nst.nonce);
                self.new_sessions.push(crate::session::TlsSession {
                    server_name: self.cfg.server_name.clone(),
                    suite: self.suite,
                    psk,
                    ticket: nst.ticket.clone(),
                    lifetime_secs: nst
                        .lifetime_secs
                        .min(crate::session::MAX_TICKET_LIFETIME_SECS),
                    age_add: nst.age_add,
                    max_early_data: nst.max_early_data(),
                    alpn: self.alpn.clone(),
                    server_transport_params: self.peer_tp.clone().unwrap_or_default(),
                    obtained_at_ms: onetdns_core::unix_now_ms(),
                });
                Ok(())
            }
            _ => Err(TlsError::UnexpectedMessage),
        }
    }

    pub fn take_crypto(&mut self) -> Vec<(Level, Vec<u8>)> {
        let mut out = Vec::new();
        if !self.out_initial.is_empty() {
            out.push((Level::Initial, std::mem::take(&mut self.out_initial)));
        }
        if !self.out_handshake.is_empty() {
            out.push((Level::Handshake, std::mem::take(&mut self.out_handshake)));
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
        self.psk_accepted
    }

    pub fn early_data_accepted(&self) -> bool {
        self.early_accepted
    }

    pub fn take_sessions(&mut self) -> Vec<crate::session::TlsSession> {
        std::mem::take(&mut self.new_sessions)
    }

    pub fn peer_transport_params(&self) -> Option<&[u8]> {
        self.peer_tp.as_deref()
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// From the leaf to this side's stored root. Empty for resumed connections and when the
    /// certificate was not verified. Take the leaf's issuer from this path, not from the chain the
    /// server sent.
    pub fn verified_chain(&self) -> &[X509] {
        &self.verified_chain
    }

    pub fn is_complete(&self) -> bool {
        self.state == CState::Done
    }
}

#[cfg(test)]
mod tests;
