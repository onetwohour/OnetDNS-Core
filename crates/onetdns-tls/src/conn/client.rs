//! The client side of the handshake, TLS 1.3 and 1.2.

use zeroize::Zeroizing;

use super::io::{
    ccs_record, expect_ccs, iv12, read_tls12_finished, write_record, EncReader, HandshakeWrite,
    PlainHsReader, RecordLayer,
};
use super::resume::{encode_client_hello, fresh_client_session};
use super::{
    scheme_is_ecdsa, ClientResumption, Consecutive, ReadWrite, Tls13Traffic, TlsConnection,
    DOWNGRADE_TLS11, DOWNGRADE_TLS12,
};
use crate::aead::{aead_for_suite, Aead, RecordCrypto};
use crate::cert::{certificate_verify_content, CertEntry, CertificateMsg, CertificateVerify};
use crate::config::{client_config_wire_is_valid, ClientConfig};
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::keyschedule::{
    finished_key, finished_verify_data, suite_params, traffic_keys, Hash, KeySchedule, Transcript,
};
use crate::kx::KeyExchange;
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, ServerHello};
use crate::negotiate::{
    client_key_shares, client_shared_secret, new_key_exchange, server_resumes,
    CLIENT_SIGNATURE_SCHEMES, TLS13_GROUPS, TLS13_SUITES,
};
use crate::session::TlsSession;
use crate::sys::{now_epoch, random_32};
use crate::tls12::{self, Tls12RecordCrypto};
use crate::wire::Reader;
use crate::x509::X509;
use crate::TlsError;

/// A server may confirm the sent name with an empty server_name extension (RFC 6066), as many
/// load balancers do. A point format list is fine if it contains uncompressed. An offered extension
/// that cannot appear in a 1.2 ServerHello is `IllegalParameter`. Accepting a suite or extension
/// this side did not offer would allow a downgrade. Returns the server's ALPN choice.
pub(super) fn validate_tls12_server_hello(
    cfg: &ClientConfig,
    ch: &ClientHello,
    sh: &ServerHello,
) -> Result<Option<Vec<u8>>, TlsError> {
    if sh.legacy_version != TLS12 {
        return Err(TlsError::ProtocolVersion);
    }
    if !ch.cipher_suites.contains(&sh.cipher_suite)
        || !tls12::client_suites().contains(&sh.cipher_suite)
    {
        return Err(TlsError::IllegalParameter);
    }
    for extension in &sh.extensions {
        if ch.ext(extension.ext_type).is_none() {
            return Err(TlsError::UnsupportedExtension);
        }
        match extension.ext_type {
            tls12::EXT_EXTENDED_MASTER_SECRET | EXT_SERVER_NAME => {
                if !extension.data.is_empty() {
                    return Err(TlsError::Decode);
                }
            }
            tls12::EXT_RENEGOTIATION_INFO => {
                let mut reader = Reader::new(&extension.data);
                let renegotiated_connection = reader.vec8()?;
                if !reader.is_empty() {
                    return Err(TlsError::Decode);
                }
                if !renegotiated_connection.is_empty() {
                    return Err(TlsError::HandshakeFailure);
                }
            }
            tls12::EXT_EC_POINT_FORMATS => {
                let formats = extension.as_ec_point_formats().ok_or(TlsError::Decode)?;
                if !formats.contains(&tls12::EC_POINT_FORMAT_UNCOMPRESSED) {
                    return Err(TlsError::IllegalParameter);
                }
            }
            EXT_ALPN => {}
            _ => return Err(TlsError::IllegalParameter),
        }
    }
    if sh.ext(tls12::EXT_EXTENDED_MASTER_SECRET).is_none()
        || sh.ext(tls12::EXT_RENEGOTIATION_INFO).is_none()
    {
        return Err(TlsError::HandshakeFailure);
    }
    sh.ext(EXT_ALPN)
        .map(|extension| extension.selected_alpn(&cfg.alpn))
        .transpose()
}

pub(super) fn build_client_hello(
    cfg: &ClientConfig,
    shares: &[KeyExchange],
    cookie: Option<&[u8]>,
    session: Option<&crate::session::TlsSession>,
) -> ClientHello {
    let key_shares: Vec<(u16, Vec<u8>)> = shares
        .iter()
        .map(|kx| (kx.group(), kx.public_bytes()))
        .collect();
    let mut extensions = vec![
        Extension::supported_versions_client(&[TLS13, TLS12]),
        Extension::supported_groups(&TLS13_GROUPS),
        Extension::signature_algorithms(&CLIENT_SIGNATURE_SCHEMES),
        Extension::key_share_client(&key_shares),
    ];
    if let Some(host) = cfg.sni() {
        extensions.push(Extension::server_name(host));
    }
    if let Some(c) = cookie {
        extensions.push(Extension::cookie(c));
    }
    if !cfg.alpn.is_empty() {
        let protos: Vec<&[u8]> = cfg.alpn.iter().map(|v| v.as_slice()).collect();
        extensions.push(Extension::alpn(&protos));
    }

    extensions.push(tls12::ext_extended_master_secret());
    extensions.push(tls12::ext_ec_point_formats());
    extensions.push(tls12::ext_renegotiation_info());
    extensions.push(Extension::psk_key_exchange_modes(&[PSK_DHE_KE]));

    if let Some(session) = session {
        let (hash, _) = suite_params(session.suite).expect("Validated TLS 1.3 session suite");
        extensions.push(Extension::pre_shared_key_client(
            &session.ticket,
            session.obfuscated_age(onetdns_core::unix_now_ms()),
            hash.len(),
        ));
    }

    let mut cipher_suites = TLS13_SUITES.to_vec();
    if let Some(session) = session {
        cipher_suites.retain(|suite| *suite != session.suite);
        cipher_suites.insert(0, session.suite);
    }
    cipher_suites.extend_from_slice(&tls12::client_suites());

    ClientHello {
        legacy_version: TLS12,
        random: random_32(),
        session_id: random_32().to_vec(),
        cipher_suites,
        compression_methods: vec![0],
        extensions,
    }
}

/// A failure sends a fatal alert under the current write protection. After the ServerHello that
/// is the client handshake key; this side sends no early data, so the server reads with it.
/// `Internal` when the configuration does not fit the wire, and then nothing is sent.
pub fn client_handshake(
    s: &mut dyn ReadWrite,
    cfg: &ClientConfig,
) -> Result<TlsConnection, TlsError> {
    if !client_config_wire_is_valid(cfg) {
        return Err(TlsError::Internal);
    }
    HandshakeWrite::Silent.run(s, |s, w| run_client_handshake(s, cfg, w))
}

/// Everything sent goes through `w`.
fn run_client_handshake(
    s: &mut dyn ReadWrite,
    cfg: &ClientConfig,
    w: &mut HandshakeWrite,
) -> Result<TlsConnection, TlsError> {
    let shares = client_key_shares(cfg.send_key_share)?;
    let session = fresh_client_session(cfg);
    let ch = build_client_hello(cfg, &shares, None, session);
    let ch_bytes = encode_client_hello(&ch, session, &[])?;
    w.send(s, &ch_bytes)?;

    let mut server_hs = PlainHsReader::new(true);
    let sh_msg = server_hs.next(s)?;
    let sh = ServerHello::from_handshake(&sh_msg)?;

    let server_chose_13 = sh
        .ext(EXT_SUPPORTED_VERSIONS)
        .and_then(|e| e.as_supported_versions_server())
        == Some(TLS13);
    if sh.random != crate::msg::HRR_RANDOM && !server_chose_13 {
        if sh.random[24..32] == DOWNGRADE_TLS12 || sh.random[24..32] == DOWNGRADE_TLS11 {
            return Err(TlsError::IllegalParameter);
        }
        return client_handshake_tls12(s, cfg, ch, ch_bytes, sh, sh_msg, server_hs, w);
    }
    server_hs.ensure_boundary()?;

    let mut hellos = Hellos {
        hello: ch,
        hello_bytes: ch_bytes,
        shares,
        session,
        server: sh,
        server_msg: sh_msg,
        retried: None,
    };
    if hellos.server.random == crate::msg::HRR_RANDOM {
        hellos = hellos.retry(s, cfg, w)?;
    }
    let mut hs = Tls13Client::start(cfg, hellos, w)?;
    let alpn = hs.encrypted_extensions(s)?;
    let (verified_chain, requested) = if hs.resumed {
        (Vec::new(), None)
    } else {
        hs.authenticate_server(s)?
    };
    let application = hs.server_finished(s)?;
    if let Some(requested) = requested {
        hs.send_certificate(s, w, &requested)?;
    }
    hs.send_finished(s, w)?;
    Ok(hs.connection(&application, alpn, verified_chain))
}

/// The hellos a TLS 1.3 handshake goes on from.
struct Hellos<'c> {
    /// The last ClientHello sent, and its encoding.
    hello: ClientHello,
    hello_bytes: Vec<u8>,
    shares: Vec<KeyExchange>,
    session: Option<&'c TlsSession>,
    server: ServerHello,
    server_msg: HandshakeMsg,
    /// After a HelloRetryRequest, the suite it chose and the transcript through the second hello.
    retried: Option<(u16, Transcript)>,
}

impl<'c> Hellos<'c> {
    /// Answers a HelloRetryRequest with a second hello and reads the ServerHello that follows.
    fn retry(
        self,
        s: &mut dyn ReadWrite,
        cfg: &'c ClientConfig,
        w: &mut HandshakeWrite,
    ) -> Result<Self, TlsError> {
        let Self {
            hello: first,
            hello_bytes,
            mut shares,
            mut session,
            server: hrr,
            server_msg,
            ..
        } = self;
        let retry_group = hrr.validate_retry_request(&first)?;
        let cookie = match hrr.ext(EXT_COOKIE) {
            Some(extension) => Some(extension.as_cookie().ok_or(TlsError::Decode)?),
            None => None,
        };
        let (hash, _) = suite_params(hrr.cipher_suite).ok_or(TlsError::IllegalParameter)?;
        if !first.cipher_suites.contains(&hrr.cipher_suite) {
            return Err(TlsError::IllegalParameter);
        }
        let mut transcript = Transcript::new(hash);
        transcript.update(&hello_bytes);
        transcript.replace_with_message_hash();
        transcript.update(&server_msg.encode());

        if session.is_some_and(|session| session.hash() != Some(hash)) {
            session = None;
        }
        if let Some(group) = retry_group {
            shares = vec![new_key_exchange(group)?];
        }
        let mut hello = build_client_hello(cfg, &shares, cookie.as_deref(), session);
        hello.random = first.random;
        hello.session_id = first.session_id;
        hello.cipher_suites = first.cipher_suites;
        let hello_bytes = encode_client_hello(&hello, session, transcript.as_bytes())?;
        w.send(s, &hello_bytes)?;
        transcript.update(&hello_bytes);

        let server_msg = PlainHsReader::new(true).next_at_boundary(s)?;
        let server = ServerHello::from_handshake(&server_msg)?;
        if server.random == crate::msg::HRR_RANDOM {
            return Err(TlsError::UnexpectedMessage);
        }
        Ok(Self {
            hello,
            hello_bytes,
            shares,
            session,
            server,
            server_msg,
            retried: Some((hrr.cipher_suite, transcript)),
        })
    }
}

/// A TLS 1.3 client handshake from the ServerHello on.
struct Tls13Client<'c> {
    cfg: &'c ClientConfig,
    /// The ClientHello the ServerHello answered.
    hello: ClientHello,
    session: Option<&'c TlsSession>,
    /// The server accepted `session`.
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

impl<'c> Tls13Client<'c> {
    /// Checks the ServerHello and switches `w` to the client handshake key.
    fn start(
        cfg: &'c ClientConfig,
        hellos: Hellos<'c>,
        w: &mut HandshakeWrite,
    ) -> Result<Self, TlsError> {
        let Hellos {
            hello,
            hello_bytes,
            shares,
            session,
            server: sh,
            server_msg,
            retried,
        } = hellos;
        sh.validate_tls13(&hello, false)?;
        let suite = sh.cipher_suite;
        if retried
            .as_ref()
            .is_some_and(|(selected, _)| *selected != suite)
        {
            return Err(TlsError::IllegalParameter);
        }
        let (hash, key_len) = suite_params(suite).ok_or(TlsError::IllegalParameter)?;
        let aead = aead_for_suite(suite).ok_or(TlsError::Internal)?;
        let shared = client_shared_secret(&shares, &sh)?;
        let resumed = server_resumes(&sh, session, hash)?;

        let mut transcript = match retried {
            Some((_, transcript)) => transcript,
            None => {
                let mut transcript = Transcript::new(hash);
                transcript.update(&hello_bytes);
                transcript
            }
        };
        transcript.update(&server_msg.encode());

        let mut ks = match session.filter(|_| resumed) {
            Some(session) => KeySchedule::new_with_psk(hash, &session.psk),
            None => KeySchedule::new(hash),
        };
        ks.enter_handshake(&shared);
        let th = transcript.hash();
        let client_secret = Zeroizing::new(ks.client_handshake_traffic_secret(&th));
        let server_secret = Zeroizing::new(ks.server_handshake_traffic_secret(&th));
        let (ck, civ) = traffic_keys(hash, &client_secret, key_len);
        let (sk, siv) = traffic_keys(hash, &server_secret, key_len);
        w.protect(RecordLayer::Tls13(RecordCrypto::new(aead, ck, iv12(civ))));
        Ok(Self {
            cfg,
            hello,
            session,
            resumed,
            suite,
            hash,
            key_len,
            aead,
            ks,
            transcript,
            client_secret,
            server_secret,
            read: RecordCrypto::new(aead, sk, iv12(siv)),
            reader: EncReader::new(),
        })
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

    /// Returns the server's ALPN choice, which a resumed session must repeat.
    fn encrypted_extensions(&mut self, s: &mut dyn ReadWrite) -> Result<Option<Vec<u8>>, TlsError> {
        let ee = self.next(s)?;
        if ee.msg_type != HandshakeType::EncryptedExtensions {
            return Err(TlsError::UnexpectedMessage);
        }
        let mut alpn = None;
        for extension in Extension::parse_vector(&ee.body)? {
            match extension.ext_type {
                EXT_ALPN => alpn = Some(extension.selected_alpn(&self.cfg.alpn)?),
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
                other if self.hello.ext(other).is_some() => return Err(TlsError::IllegalParameter),
                _ => return Err(TlsError::UnsupportedExtension),
            }
        }
        if self.resumed && self.session.is_none_or(|session| session.alpn != alpn) {
            return Err(TlsError::IllegalParameter);
        }
        self.transcript.update(&ee.encode());
        Ok(alpn)
    }

    /// Reads the server's certificate and its signature over the transcript. Returns the verified
    /// chain, and the signature schemes of a certificate request if the server sent one.
    fn authenticate_server(
        &mut self,
        s: &mut dyn ReadWrite,
    ) -> Result<(Vec<X509>, Option<Vec<u16>>), TlsError> {
        let mut message = self.next(s)?;
        let mut requested = None;
        if message.msg_type == HandshakeType::CertificateRequest {
            let request = crate::cert::CertificateRequestMsg::parse(&message.body)?;
            requested = Some(request.handshake_signature_algorithms()?);
            self.transcript.update(&message.encode());
            message = self.next(s)?;
        }
        if message.msg_type != HandshakeType::Certificate {
            return Err(TlsError::UnexpectedMessage);
        }
        let certificate = CertificateMsg::parse(&message.body)?;
        let (leaf, verified_chain) = server_certificate(self.cfg, &certificate)?;
        self.transcript.update(&message.encode());

        let signed = self.transcript.hash();
        let message = self.next(s)?;
        if message.msg_type != HandshakeType::CertificateVerify {
            return Err(TlsError::UnexpectedMessage);
        }
        let cv = CertificateVerify::parse(&message.body)?;
        let content = certificate_verify_content(&signed, true);
        cv.verify_tls13(&leaf, &self.hello.signature_algorithms(), &content)?;
        self.transcript.update(&message.encode());
        Ok((verified_chain, requested))
    }

    /// Returns the transcript hash through the server's Finished, which the application secrets
    /// come from.
    fn server_finished(&mut self, s: &mut dyn ReadWrite) -> Result<Vec<u8>, TlsError> {
        let signed = self.transcript.hash();
        let message = self.reader.next_at_boundary(s, &mut self.read)?;
        let key = Zeroizing::new(finished_key(self.hash, &self.server_secret));
        message.verify_finished(&finished_verify_data(self.hash, &key, &signed))?;
        self.transcript.update(&message.encode());
        Ok(self.transcript.hash())
    }

    /// With a key the server does not accept, the Certificate is empty; RFC 8446 has the server
    /// decide whether to continue.
    fn send_certificate(
        &mut self,
        s: &mut dyn ReadWrite,
        w: &mut HandshakeWrite,
        requested: &[u16],
    ) -> Result<(), TlsError> {
        let cfg = self.cfg;
        let client_cert = cfg
            .client_cert
            .as_ref()
            .filter(|cc| crate::cert::tls13_signature_scheme_allowed(cc.sign_scheme, requested));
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
        let certificate = CertificateMsg {
            request_context: vec![],
            entries,
        };
        self.send(
            s,
            w,
            &HandshakeMsg::new(HandshakeType::Certificate, certificate.encode()),
        )?;
        if let Some(cc) = client_cert {
            let content = certificate_verify_content(&self.transcript.hash(), false);
            let cv = CertificateVerify {
                algorithm: cc.sign_scheme,
                signature: (cc.sign)(&content),
            };
            self.send(
                s,
                w,
                &HandshakeMsg::new(HandshakeType::CertificateVerify, cv.encode()),
            )?;
        }
        Ok(())
    }

    fn send_finished(
        &mut self,
        s: &mut dyn ReadWrite,
        w: &mut HandshakeWrite,
    ) -> Result<(), TlsError> {
        let key = Zeroizing::new(finished_key(self.hash, &self.client_secret));
        let verify_data = finished_verify_data(self.hash, &key, &self.transcript.hash());
        self.send(
            s,
            w,
            &HandshakeMsg::new(HandshakeType::Finished, verify_data),
        )
    }

    /// The application keys come from `application`, the transcript hash through the server's
    /// Finished.
    fn connection(
        mut self,
        application: &[u8],
        alpn: Option<Vec<u8>>,
        verified_chain: Vec<X509>,
    ) -> TlsConnection {
        let (hash, key_len, aead) = (self.hash, self.key_len, self.aead);
        self.ks.enter_master();
        let cap = self.ks.client_application_traffic_secret(application);
        let sap = self.ks.server_application_traffic_secret(application);
        let master = self.ks.resumption_master_secret(&self.transcript.hash());
        let (cak, caiv) = traffic_keys(hash, &cap, key_len);
        let (sak, saiv) = traffic_keys(hash, &sap, key_len);
        TlsConnection {
            read: RecordLayer::Tls13(RecordCrypto::new(aead, sak, iv12(saiv))),
            write: RecordLayer::Tls13(RecordCrypto::new(aead, cak, iv12(caiv))),
            version: TLS13,
            alpn,
            client_auth_identity: None,
            verified_chain,
            is_client: true,
            post_handshake: HandshakeReader::new(),
            traffic: Some(Tls13Traffic {
                aead,
                hash,
                key_len,
                read_secret: sap,
                write_secret: cap,
                write_updates: 0,
            }),
            resumed: self.resumed,
            resumption: Some(ClientResumption {
                server_name: self.cfg.server_name.clone(),
                hash,
                suite: self.suite,
                master,
            }),
            new_sessions: Vec::new(),
            failed: None,
            consecutive: Consecutive::default(),
        }
    }
}

/// The server's leaf, and its chain verified to a root in this side's store; empty without a
/// store, which only the insecure verifier allows.
fn server_certificate(
    cfg: &ClientConfig,
    certificate: &CertificateMsg,
) -> Result<(X509, Vec<X509>), TlsError> {
    let leaf = X509::parse(certificate.leaf().ok_or(TlsError::Decode)?)?;
    let verified_chain = match &cfg.roots {
        Some(store) => {
            let chain: Vec<X509> = certificate
                .entries
                .iter()
                .map(|e| X509::parse(&e.cert_data))
                .collect::<Result<_, _>>()?;
            crate::trust::verify_chain(&chain, store, &cfg.server_name, now_epoch())?
        }
        None => {
            if cfg.insecure_verifier.is_none() {
                return Err(TlsError::BadCert);
            }
            if cfg.verify_name && !leaf.matches_hostname(&cfg.server_name) {
                return Err(TlsError::BadCert);
            }
            Vec::new()
        }
    };
    Ok((leaf, verified_chain))
}

#[allow(clippy::too_many_arguments)]
/// Alerts go out in plaintext until this side's ChangeCipherSpec, which switches the write key
/// in 1.2. A certificate is sent only when one matches the requested type and scheme; otherwise
/// an empty Certificate, as RFC 5246 says.
#[expect(clippy::too_many_lines)]
pub(super) fn client_handshake_tls12(
    s: &mut dyn ReadWrite,
    cfg: &ClientConfig,
    ch: ClientHello,
    ch_bytes: Vec<u8>,
    sh: ServerHello,
    sh_msg: HandshakeMsg,
    mut phr: PlainHsReader,
    w: &mut HandshakeWrite,
) -> Result<TlsConnection, TlsError> {
    let client_random = ch.random;
    let negotiated_alpn = validate_tls12_server_hello(cfg, &ch, &sh)?;
    let suite = sh.cipher_suite;
    let info = tls12::suite_info(suite).ok_or(TlsError::Internal)?;
    let server_random = sh.random;

    let mut transcript = ch_bytes;
    transcript.extend_from_slice(&sh_msg.encode());
    phr.drop_ccs = false;

    let cert_message = phr.next(s)?;
    if cert_message.msg_type != HandshakeType::Certificate {
        return Err(TlsError::UnexpectedMessage);
    }
    let cert_chain = tls12::parse_certificate(&cert_message.body)?;
    transcript.extend_from_slice(&cert_message.encode());

    let ske_message = phr.next(s)?;
    if ske_message.msg_type != HandshakeType::ServerKeyExchange {
        return Err(TlsError::UnexpectedMessage);
    }
    let (group, server_pub, params_bytes, sig_scheme, signature) =
        tls12::parse_server_key_exchange(&ske_message.body)?;
    transcript.extend_from_slice(&ske_message.encode());

    let mut next = phr.next(s)?;
    let mut certificate_request = None;
    if next.msg_type == HandshakeType::CertificateRequest {
        certificate_request = Some(tls12::parse_certificate_request(&next.body)?);
        transcript.extend_from_slice(&next.encode());
        next = phr.next(s)?;
    }
    if next.msg_type != HandshakeType::ServerHelloDone {
        return Err(TlsError::UnexpectedMessage);
    }
    if !next.body.is_empty() {
        return Err(TlsError::Decode);
    }
    phr.ensure_boundary()?;
    transcript.extend_from_slice(&next.encode());
    if !tls12::group_supported(group)
        || !ch
            .ext(EXT_SUPPORTED_GROUPS)
            .and_then(Extension::as_supported_groups)
            .is_some_and(|groups| groups.contains(&group))
        || info.ecdsa != scheme_is_ecdsa(sig_scheme)
        || sig_scheme == MLDSA44
        || !ch
            .ext(EXT_SIGNATURE_ALGORITHMS)
            .and_then(Extension::as_signature_algorithms)
            .is_some_and(|algorithms| algorithms.contains(&sig_scheme))
    {
        return Err(TlsError::IllegalParameter);
    }

    let leaf = cert_chain.first().ok_or(TlsError::Decode)?;
    let x = X509::parse(leaf)?;
    let verified_chain = match &cfg.roots {
        Some(store) => {
            let chain: Vec<X509> = cert_chain
                .iter()
                .map(|d| X509::parse(d))
                .collect::<Result<_, _>>()?;
            crate::trust::verify_chain(&chain, store, &cfg.server_name, now_epoch())?
        }
        None => {
            if cfg.insecure_verifier.is_none() {
                return Err(TlsError::BadCert);
            }
            if cfg.verify_name && !x.matches_hostname(&cfg.server_name) {
                return Err(TlsError::BadCert);
            }
            Vec::new()
        }
    };

    let signed = tls12::ske_signed_content(&client_random, &server_random, &params_bytes);
    x.verify_tls_signature(sig_scheme, &signed, &signature)?;

    let kx = new_key_exchange(group)?;
    let shared = Zeroizing::new(
        kx.shared_secret(&server_pub)
            .ok_or(TlsError::IllegalParameter)?,
    );

    let client_cert = certificate_request.as_ref().map(|request| {
        cfg.client_cert
            .as_ref()
            .filter(|cc| cc.sign_scheme != MLDSA44 && request.accepts(cc.sign_scheme))
    });
    if let Some(client_cert) = client_cert {
        let chain = client_cert.map_or(&[][..], |cc| cc.chain.as_slice());
        let cert_msg = HandshakeMsg::new(HandshakeType::Certificate, tls12::certificate(chain));
        w.send(s, &cert_msg.encode())?;
        transcript.extend_from_slice(&cert_msg.encode());
    }

    let cke_msg = HandshakeMsg::new(
        HandshakeType::ClientKeyExchange,
        tls12::client_key_exchange(&kx.public_bytes()),
    );
    w.send(s, &cke_msg.encode())?;
    transcript.extend_from_slice(&cke_msg.encode());

    // The RFC 7627 session hash ends at ClientKeyExchange. CertificateVerify comes after it and
    // signs every handshake message before it.
    let master = Zeroizing::new(tls12::extended_master_secret(
        info.hash,
        &shared,
        &info.hash.digest(&transcript),
    ));
    if let Some(Some(cc)) = client_cert {
        let cv = CertificateVerify {
            algorithm: cc.sign_scheme,
            signature: (cc.sign)(&transcript),
        };
        let cv_msg = HandshakeMsg::new(HandshakeType::CertificateVerify, cv.encode());
        w.send(s, &cv_msg.encode())?;
        transcript.extend_from_slice(&cv_msg.encode());
    }
    let km = tls12::key_material(&info, &master, &client_random, &server_random);
    let write_c = Tls12RecordCrypto::new(info.aead, km.client_key, km.client_iv)?;
    let mut read_c = Tls12RecordCrypto::new(info.aead, km.server_key, km.server_iv)?;

    write_record(s, &ccs_record())?;
    w.protect(RecordLayer::Tls12(write_c));
    let cfin = tls12::finished_verify_data(info.hash, &master, "client finished", &transcript);
    let cfin_msg = HandshakeMsg::new(HandshakeType::Finished, cfin);
    w.send(s, &cfin_msg.encode())?;
    transcript.extend_from_slice(&cfin_msg.encode());

    expect_ccs(s)?;
    let sfin = read_tls12_finished(s, &mut read_c)?;
    sfin.verify_finished(&tls12::finished_verify_data(
        info.hash,
        &master,
        "server finished",
        &transcript,
    ))?;

    Ok(TlsConnection {
        read: RecordLayer::Tls12(read_c),
        write: w.take_layer()?,
        version: TLS12,
        alpn: negotiated_alpn,
        client_auth_identity: None,
        verified_chain,
        is_client: true,
        post_handshake: HandshakeReader::new(),
        traffic: None,
        resumed: false,
        resumption: None,
        new_sessions: Vec::new(),
        failed: None,
        consecutive: Consecutive::default(),
    })
}

#[cfg(test)]
mod tests;
