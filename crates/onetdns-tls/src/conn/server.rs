//! The server side of the handshake, TLS 1.3 and 1.2.

use zeroize::Zeroizing;

use super::io::{
    ccs_record, expect_ccs, iv12, read_tls12_finished, write_record, EncReader, HandshakeWrite,
    PlainHsReader, RecordLayer,
};
use super::resume::accept_client_psk;
use super::{
    scheme_is_ecdsa, Consecutive, ReadWrite, Tls13Traffic, TlsConnection, DOWNGRADE_TLS12,
};
use crate::aead::{aead_for_suite, Aead, RecordCrypto};
use crate::cert::{certificate_verify_content, CertEntry, CertificateMsg, CertificateVerify};
use crate::config::{server_config_wire_is_valid, ServerConfig};
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::keyschedule::{
    finished_key, finished_verify_data, suite_params, traffic_keys, Hash, KeySchedule, Transcript,
};
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, ServerHello};
use crate::negotiate::{
    choose_server_key_share, choose_suite, new_key_exchange, respond_key_exchange, retry_key_share,
    ServerKeyShare,
};
use crate::sys::{fill_random, now_epoch, random_32};
use crate::tls12::{self, Tls12RecordCrypto};
use crate::wire::{Reader, Writer};
use crate::x509::X509;
use crate::TlsError;

/// The compression list need only contain null, which RFC 5246 requires and the server picks.
/// Renegotiation info on a first connection may come as an empty extension or the SCSV (RFC 5746).
/// A point format list without uncompressed is refused, as RFC 8422 requires. Without extended
/// master secret or renegotiation info nothing here is acceptable. The client must offer a scheme
/// this side's certificate can sign with, and ML-DSA is not defined for TLS 1.2.
fn validate_tls12_client_hello(ch: &ClientHello, sign_scheme: u16) -> Result<(), TlsError> {
    if !ch.compression_methods.contains(&0) {
        return Err(TlsError::IllegalParameter);
    }
    let secure_renegotiation = match ch.ext(tls12::EXT_RENEGOTIATION_INFO) {
        Some(extension) => {
            let mut reader = Reader::new(&extension.data);
            let renegotiated_connection = reader.vec8()?;
            if !reader.is_empty() {
                return Err(TlsError::Decode);
            }
            if !renegotiated_connection.is_empty() {
                return Err(TlsError::HandshakeFailure);
            }
            true
        }
        None => ch
            .cipher_suites
            .contains(&tls12::TLS_EMPTY_RENEGOTIATION_INFO_SCSV),
    };
    if !secure_renegotiation
        || !ch
            .ext(tls12::EXT_EXTENDED_MASTER_SECRET)
            .is_some_and(|extension| extension.data.is_empty())
    {
        return Err(TlsError::HandshakeFailure);
    }
    if ch
        .ext(tls12::EXT_EC_POINT_FORMATS)
        .and_then(Extension::as_ec_point_formats)
        .is_some_and(|formats| !formats.contains(&tls12::EC_POINT_FORMAT_UNCOMPRESSED))
    {
        return Err(TlsError::IllegalParameter);
    }
    if sign_scheme == MLDSA44 || !ch.offers_signature_scheme(sign_scheme) {
        return Err(TlsError::HandshakeFailure);
    }
    Ok(())
}

/// A failure sends a fatal alert under the current write protection. A retry is requested only
/// when the retried hello can finish the handshake; since it cannot change the supported groups, a
/// hello with no common group is refused at once. In 1.3 the handshake proceeds with this side's
/// chain even if the client did not list its scheme, as RFC 8446 suggests; the client decides.
/// `Internal` when the configuration does not fit the wire, and then nothing is sent.
pub fn server_handshake(
    s: &mut dyn ReadWrite,
    cfg: &ServerConfig,
) -> Result<TlsConnection, TlsError> {
    if !server_config_wire_is_valid(cfg) {
        return Err(TlsError::Internal);
    }
    HandshakeWrite::Plain.run(s, |s, w| run_server_handshake(s, cfg, w))
}

/// Everything sent goes through `w`.
fn run_server_handshake(
    s: &mut dyn ReadWrite,
    cfg: &ServerConfig,
    w: &mut HandshakeWrite,
) -> Result<TlsConnection, TlsError> {
    let ch_msg = PlainHsReader::new(false).next_at_boundary(s)?;
    let ch = ClientHello::from_handshake(&ch_msg)?;

    let offers_13 = ch.offers_version(TLS13)?;
    if offers_13 {
        ch.validate_tls13()?;
        if ch.ext(EXT_COOKIE).is_some() {
            return Err(TlsError::IllegalParameter);
        }
    }
    if !(offers_13 && choose_suite(&ch.cipher_suites).is_some()) {
        if cfg.client_ca.is_some() || !ch.offers_version(TLS12)? {
            return Err(if offers_13 {
                TlsError::HandshakeFailure
            } else {
                TlsError::ProtocolVersion
            });
        }
        return server_handshake_tls12(s, cfg, ch_msg, ch, w);
    }
    let mut hs = Tls13Server::start(s, cfg, w, ch_msg, ch)?;
    hs.send_extensions(s, w)?;
    if !hs.resumed {
        hs.send_certificate(s, w)?;
    }
    let (client_application, server_application) = hs.send_finished(s, w)?;
    let identity = if hs.wants_client_certificate() {
        Some(hs.authenticate_client(s)?)
    } else {
        None
    };
    hs.client_finished(s)?;
    hs.send_ticket(s, w)?;
    hs.connection(w, client_application, server_application, identity)
}

/// Sends a HelloRetryRequest for a key share in `group` and reads the second ClientHello, which
/// must differ from `first` only as a retry may and echo the cookie.
fn retry(
    s: &mut dyn ReadWrite,
    w: &mut HandshakeWrite,
    transcript: &mut Transcript,
    first: &ClientHello,
    suite: u16,
    group: u16,
) -> Result<(HandshakeMsg, ClientHello), TlsError> {
    let cookie = random_32().to_vec();
    let hrr = ServerHello {
        legacy_version: TLS12,
        random: crate::msg::HRR_RANDOM,
        session_id_echo: first.session_id.clone(),
        cipher_suite: suite,
        extensions: vec![
            Extension::supported_versions_server(TLS13),
            Extension::key_share_hrr(group),
            Extension::cookie(&cookie),
        ],
    };
    let encoded = hrr.to_handshake().encode();
    w.send(s, &encoded)?;
    transcript.update(&encoded);

    let message = PlainHsReader::new(true).next_at_boundary(s)?;
    let hello = ClientHello::from_handshake(&message)?;
    hello.validate_tls13()?;
    if !hello.is_valid_retry_of(first) {
        return Err(TlsError::IllegalParameter);
    }
    let echoed = hello
        .ext(EXT_COOKIE)
        .ok_or(TlsError::MissingExtension)?
        .as_cookie()
        .ok_or(TlsError::Decode)?;
    if echoed != cookie {
        return Err(TlsError::IllegalParameter);
    }
    Ok((message, hello))
}

/// A TLS 1.3 server handshake from the ServerHello on.
struct Tls13Server<'c> {
    cfg: &'c ServerConfig,
    /// The ClientHello the ServerHello answered.
    hello: ClientHello,
    alpn: Option<Vec<u8>>,
    /// The client's PSK was accepted.
    resumed: bool,
    suite: u16,
    hash: Hash,
    key_len: usize,
    aead: Aead,
    ks: KeySchedule,
    transcript: Transcript,
    client_secret: Zeroizing<Vec<u8>>,
    server_secret: Zeroizing<Vec<u8>>,
    read: RecordCrypto,
    reader: EncReader,
}

impl<'c> Tls13Server<'c> {
    /// Answers the ClientHello, first asking for another when none of its key shares fits, and
    /// switches `w` to the server handshake key.
    fn start(
        s: &mut dyn ReadWrite,
        cfg: &'c ServerConfig,
        w: &mut HandshakeWrite,
        mut ch_msg: HandshakeMsg,
        mut ch: ClientHello,
    ) -> Result<Self, TlsError> {
        let alpn = ch.select_alpn(&cfg.alpn)?;
        let suite = choose_suite(&ch.cipher_suites).ok_or(TlsError::Internal)?;
        let (hash, key_len) = suite_params(suite).ok_or(TlsError::Internal)?;
        let aead = aead_for_suite(suite).ok_or(TlsError::Internal)?;

        let mut transcript = Transcript::new(hash);
        let mut binder_prefix = Vec::new();
        let (group, client_public) = match choose_server_key_share(&ch)? {
            ServerKeyShare::Offered { group, public } => (group, public),
            ServerKeyShare::Retry(group) => {
                transcript.update(&ch_msg.encode());
                transcript.replace_with_message_hash();
                (ch_msg, ch) = retry(s, w, &mut transcript, &ch, suite, group)?;
                binder_prefix.extend_from_slice(transcript.as_bytes());
                (group, retry_key_share(&ch, group)?)
            }
        };
        transcript.update(&ch_msg.encode());

        let psk = accept_client_psk(cfg, &ch, &ch_msg, hash, &alpn, &binder_prefix)?;
        let resumed = psk.is_some();
        if !resumed && ch.ext(EXT_SIGNATURE_ALGORITHMS).is_none() {
            return Err(TlsError::MissingExtension);
        }
        let (server_public, shared) = respond_key_exchange(group, &client_public)?;
        let mut extensions = vec![
            Extension::supported_versions_server(TLS13),
            Extension::key_share_server(group, &server_public),
        ];
        if resumed {
            extensions.push(Extension::pre_shared_key_server(0));
        }
        let sh = ServerHello {
            legacy_version: TLS12,
            random: random_32(),
            session_id_echo: ch.session_id.clone(),
            cipher_suite: suite,
            extensions,
        };
        let encoded = sh.to_handshake().encode();
        w.send(s, &encoded)?;
        transcript.update(&encoded);

        let mut ks = match &psk {
            Some(state) => KeySchedule::new_with_psk(hash, &state.psk),
            None => KeySchedule::new(hash),
        };
        ks.enter_handshake(&shared);
        let th = transcript.hash();
        let client_secret = Zeroizing::new(ks.client_handshake_traffic_secret(&th));
        let server_secret = Zeroizing::new(ks.server_handshake_traffic_secret(&th));
        let (ck, civ) = traffic_keys(hash, &client_secret, key_len);
        let (sk, siv) = traffic_keys(hash, &server_secret, key_len);
        w.protect(RecordLayer::Tls13(RecordCrypto::new(aead, sk, iv12(siv))));
        Ok(Self {
            cfg,
            hello: ch,
            alpn,
            resumed,
            suite,
            hash,
            key_len,
            aead,
            ks,
            transcript,
            client_secret,
            server_secret,
            read: RecordCrypto::new(aead, ck, iv12(civ)),
            reader: EncReader::new(),
        })
    }

    fn wants_client_certificate(&self) -> bool {
        self.cfg.client_ca.is_some() && !self.resumed
    }

    fn next(&mut self, s: &mut dyn ReadWrite) -> Result<HandshakeMsg, TlsError> {
        self.reader.next(s, &mut self.read)
    }

    /// Sends `message` and adds it to the transcript.
    fn send(
        &mut self,
        s: &mut dyn ReadWrite,
        w: &mut HandshakeWrite,
        message: &HandshakeMsg,
    ) -> Result<(), TlsError> {
        let encoded = message.encode();
        w.send(s, &encoded)?;
        self.transcript.update(&encoded);
        Ok(())
    }

    /// EncryptedExtensions, then a CertificateRequest when this side wants the client's
    /// certificate.
    fn send_extensions(
        &mut self,
        s: &mut dyn ReadWrite,
        w: &mut HandshakeWrite,
    ) -> Result<(), TlsError> {
        let extensions = encrypted_extensions(self.alpn.as_deref());
        self.send(
            s,
            w,
            &HandshakeMsg::new(HandshakeType::EncryptedExtensions, extensions),
        )?;
        if self.wants_client_certificate() {
            let request = crate::cert::CertificateRequestMsg::standard().encode();
            self.send(
                s,
                w,
                &HandshakeMsg::new(HandshakeType::CertificateRequest, request),
            )?;
        }
        Ok(())
    }

    /// This side's chain and its signature over the transcript.
    fn send_certificate(
        &mut self,
        s: &mut dyn ReadWrite,
        w: &mut HandshakeWrite,
    ) -> Result<(), TlsError> {
        let cfg = self.cfg;
        let certificate = CertificateMsg {
            request_context: vec![],
            entries: cfg
                .cert_chain
                .iter()
                .map(|der| CertEntry {
                    cert_data: der.clone(),
                    extensions: vec![],
                })
                .collect(),
        };
        self.send(
            s,
            w,
            &HandshakeMsg::new(HandshakeType::Certificate, certificate.encode()),
        )?;
        let content = certificate_verify_content(&self.transcript.hash(), true);
        let cv = CertificateVerify {
            algorithm: cfg.sign_scheme,
            signature: (cfg.sign)(&content),
        };
        self.send(
            s,
            w,
            &HandshakeMsg::new(HandshakeType::CertificateVerify, cv.encode()),
        )
    }

    /// After this side's Finished the server writes with application keys, and alerts rejecting
    /// the client's certificate or Finished must use them for the client to read. Returns the
    /// client's and the server's application secrets.
    fn send_finished(
        &mut self,
        s: &mut dyn ReadWrite,
        w: &mut HandshakeWrite,
    ) -> Result<(Vec<u8>, Vec<u8>), TlsError> {
        let key = Zeroizing::new(finished_key(self.hash, &self.server_secret));
        let verify_data = finished_verify_data(self.hash, &key, &self.transcript.hash());
        self.send(
            s,
            w,
            &HandshakeMsg::new(HandshakeType::Finished, verify_data),
        )?;

        self.ks.enter_master();
        let application = self.transcript.hash();
        let client = self.ks.client_application_traffic_secret(&application);
        let server = self.ks.server_application_traffic_secret(&application);
        let (key, iv) = traffic_keys(self.hash, &server, self.key_len);
        w.protect(RecordLayer::Tls13(RecordCrypto::new(
            self.aead,
            key,
            iv12(iv),
        )));
        Ok((client, server))
    }

    /// Reads the client's certificate and its signature over the transcript; returns the client's
    /// identity.
    fn authenticate_client(&mut self, s: &mut dyn ReadWrite) -> Result<String, TlsError> {
        let message = self.next(s)?;
        if message.msg_type != HandshakeType::Certificate {
            return Err(TlsError::UnexpectedMessage);
        }
        let certificate = CertificateMsg::parse(&message.body)?;
        if certificate.entries.is_empty() {
            return Err(TlsError::CertificateRequired);
        }
        let chain: Vec<X509> = certificate
            .entries
            .iter()
            .map(|e| X509::parse(&e.cert_data))
            .collect::<Result<_, _>>()?;
        let store = self.cfg.client_ca.as_ref().ok_or(TlsError::Internal)?;
        crate::trust::verify_client_chain(&chain, store, now_epoch())?;
        let leaf = chain.first().ok_or(TlsError::Internal)?;
        let identity = crate::trust::client_identity(leaf);
        self.transcript.update(&message.encode());

        let signed = self.transcript.hash();
        let message = self.next(s)?;
        if message.msg_type != HandshakeType::CertificateVerify {
            return Err(TlsError::UnexpectedMessage);
        }
        let cv = CertificateVerify::parse(&message.body)?;
        let content = certificate_verify_content(&signed, false);
        cv.verify_tls13(leaf, &crate::cert::REQUESTED_SIGNATURE_SCHEMES, &content)?;
        self.transcript.update(&message.encode());
        Ok(identity)
    }

    fn client_finished(&mut self, s: &mut dyn ReadWrite) -> Result<(), TlsError> {
        let signed = self.transcript.hash();
        let message = self.reader.next_at_boundary(s, &mut self.read)?;
        let key = Zeroizing::new(finished_key(self.hash, &self.client_secret));
        message.verify_finished(&finished_verify_data(self.hash, &key, &signed))?;
        self.transcript.update(&message.encode());
        Ok(())
    }

    /// A ticket the client can resume with, when this side issues them and the client takes them.
    fn send_ticket(&self, s: &mut dyn ReadWrite, w: &mut HandshakeWrite) -> Result<(), TlsError> {
        let Some(resumption) = &self.cfg.resumption else {
            return Ok(());
        };
        let client_allows_resumption = self
            .hello
            .ext(EXT_PSK_KEY_EXCHANGE_MODES)
            .and_then(Extension::as_psk_modes)
            .is_some_and(|modes| modes.contains(&PSK_DHE_KE));
        if self.cfg.client_ca.is_some()
            || !client_allows_resumption
            || resumption.lifetime_secs == 0
        {
            return Ok(());
        }
        let master = Zeroizing::new(self.ks.resumption_master_secret(&self.transcript.hash()));
        let mut nonce = [0u8; 8];
        fill_random(&mut nonce);
        let psk = crate::keyschedule::resumption_psk(self.hash, &master, &nonce);
        let mut age = [0u8; 4];
        fill_random(&mut age);
        let age_add = u32::from_be_bytes(age);
        let state = crate::session::ResumptionState {
            server_name: self
                .hello
                .ext(EXT_SERVER_NAME)
                .and_then(Extension::as_server_name),
            suite: self.suite,
            psk,
            alpn: self.alpn.clone(),
            issued_ms: onetdns_core::unix_now_ms(),
            age_add,
            lifetime_secs: resumption.lifetime_secs,
            max_early_data: 0,
        };
        let ticket = resumption.ticketer.seal(&state).ok_or(TlsError::Internal)?;
        let message = HandshakeMsg::new(
            HandshakeType::NewSessionTicket,
            crate::msg::NewSessionTicket {
                lifetime_secs: resumption.lifetime_secs,
                age_add,
                nonce: nonce.to_vec(),
                ticket,
                extensions: Vec::new(),
            }
            .encode(),
        );
        w.send(s, &message.encode())
    }

    fn connection(
        self,
        w: &mut HandshakeWrite,
        client_application: Vec<u8>,
        server_application: Vec<u8>,
        client_auth_identity: Option<String>,
    ) -> Result<TlsConnection, TlsError> {
        let (hash, key_len, aead) = (self.hash, self.key_len, self.aead);
        let (key, iv) = traffic_keys(hash, &client_application, key_len);
        Ok(TlsConnection {
            read: RecordLayer::Tls13(RecordCrypto::new(aead, key, iv12(iv))),
            write: w.take_layer()?,
            version: TLS13,
            alpn: self.alpn,
            client_auth_identity,
            verified_chain: Vec::new(),
            is_client: false,
            post_handshake: HandshakeReader::new(),
            traffic: Some(Tls13Traffic {
                aead,
                hash,
                key_len,
                read_secret: client_application,
                write_secret: server_application,
                write_updates: 0,
            }),
            resumed: self.resumed,
            resumption: None,
            new_sessions: Vec::new(),
            failed: None,
            consecutive: Consecutive::default(),
        })
    }
}

/// Alerts go out in plaintext until this side's ChangeCipherSpec, which switches the write key
/// in 1.2.
#[expect(clippy::too_many_lines)]
fn server_handshake_tls12(
    s: &mut dyn ReadWrite,
    cfg: &ServerConfig,
    ch_msg: HandshakeMsg,
    ch: ClientHello,
    w: &mut HandshakeWrite,
) -> Result<TlsConnection, TlsError> {
    validate_tls12_client_hello(&ch, cfg.sign_scheme)?;
    let server_ecdsa = scheme_is_ecdsa(cfg.sign_scheme);
    let suite = tls12::choose_server_suite(&ch.cipher_suites, server_ecdsa)
        .ok_or(TlsError::HandshakeFailure)?;
    let info = tls12::suite_info(suite).ok_or(TlsError::Internal)?;

    let client_groups = ch
        .ext(EXT_SUPPORTED_GROUPS)
        .and_then(|e| e.as_supported_groups())
        .unwrap_or_default();
    let group = tls12::supported_groups()
        .into_iter()
        .find(|g| client_groups.contains(g))
        .ok_or(TlsError::HandshakeFailure)?;

    let use_ems = ch.ext(tls12::EXT_EXTENDED_MASTER_SECRET).is_some();
    let client_random = ch.random;
    let negotiated_alpn = ch.select_alpn(&cfg.alpn)?;

    let mut transcript = ch_msg.encode();

    let mut server_random = random_32();
    server_random[24..].copy_from_slice(&DOWNGRADE_TLS12);
    let mut sh_exts = Vec::new();
    if use_ems {
        sh_exts.push(tls12::ext_extended_master_secret());
    }
    sh_exts.push(tls12::ext_renegotiation_info());
    if ch.ext(tls12::EXT_EC_POINT_FORMATS).is_some() {
        sh_exts.push(tls12::ext_ec_point_formats());
    }
    if let Some(a) = &negotiated_alpn {
        sh_exts.push(Extension::alpn(&[a]));
    }
    let sh = ServerHello {
        legacy_version: TLS12,
        random: server_random,
        session_id_echo: Vec::new(),
        cipher_suite: suite,
        extensions: sh_exts,
    };
    let sh_msg = sh.to_handshake();
    w.send(s, &sh_msg.encode())?;
    transcript.extend_from_slice(&sh_msg.encode());

    let cert_msg = HandshakeMsg::new(
        HandshakeType::Certificate,
        tls12::certificate(&cfg.cert_chain),
    );
    w.send(s, &cert_msg.encode())?;
    transcript.extend_from_slice(&cert_msg.encode());

    let kx = new_key_exchange(group)?;
    let params = tls12::ecdh_params(group, &kx.public_bytes());
    let signed = tls12::ske_signed_content(&client_random, &server_random, &params);
    let signature = (cfg.sign)(&signed);
    let ske_msg = HandshakeMsg::new(
        HandshakeType::ServerKeyExchange,
        tls12::server_key_exchange(&params, cfg.sign_scheme, &signature),
    );
    w.send(s, &ske_msg.encode())?;
    transcript.extend_from_slice(&ske_msg.encode());

    let shd_msg = HandshakeMsg::new(HandshakeType::ServerHelloDone, Vec::new());
    w.send(s, &shd_msg.encode())?;
    transcript.extend_from_slice(&shd_msg.encode());

    let cke = PlainHsReader::new(false).next_at_boundary(s)?;
    if cke.msg_type != HandshakeType::ClientKeyExchange {
        return Err(TlsError::UnexpectedMessage);
    }
    let client_pub = tls12::parse_client_key_exchange(&cke.body)?;
    transcript.extend_from_slice(&cke.encode());
    let shared = Zeroizing::new(
        kx.shared_secret(&client_pub)
            .ok_or(TlsError::IllegalParameter)?,
    );

    let master = Zeroizing::new(if use_ems {
        tls12::extended_master_secret(info.hash, &shared, &info.hash.digest(&transcript))
    } else {
        tls12::master_secret(info.hash, &shared, &client_random, &server_random)
    });
    let km = tls12::key_material(&info, &master, &client_random, &server_random);
    let mut read_c = Tls12RecordCrypto::new(info.aead, km.client_key, km.client_iv)?;
    let write_c = Tls12RecordCrypto::new(info.aead, km.server_key, km.server_iv)?;

    expect_ccs(s)?;
    let cfin = read_tls12_finished(s, &mut read_c)?;
    cfin.verify_finished(&tls12::finished_verify_data(
        info.hash,
        &master,
        "client finished",
        &transcript,
    ))?;
    transcript.extend_from_slice(&cfin.encode());

    write_record(s, &ccs_record())?;
    w.protect(RecordLayer::Tls12(write_c));
    let sfin = tls12::finished_verify_data(info.hash, &master, "server finished", &transcript);
    w.send(
        s,
        &HandshakeMsg::new(HandshakeType::Finished, sfin).encode(),
    )?;

    Ok(TlsConnection {
        read: RecordLayer::Tls12(read_c),
        write: w.take_layer()?,
        version: TLS12,
        alpn: negotiated_alpn,
        client_auth_identity: None,
        verified_chain: Vec::new(),
        is_client: false,
        post_handshake: HandshakeReader::new(),
        traffic: None,
        resumed: false,
        resumption: None,
        new_sessions: Vec::new(),
        failed: None,
        consecutive: Consecutive::default(),
    })
}

fn encrypted_extensions(alpn: Option<&[u8]>) -> Vec<u8> {
    let mut w = Writer::new();
    w.vec16(|w| {
        if let Some(proto) = alpn {
            Extension::alpn(&[proto]).encode_into(w);
        }
    });
    w.buf
}

#[cfg(test)]
mod tests;
