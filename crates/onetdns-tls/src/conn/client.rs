//! The client side of the handshake, TLS 1.3 and 1.2.

use std::io::{Read, Write};

use zeroize::Zeroizing;

use super::io::{
    ccs_record, expect_ccs, iv12, read_tls12_finished, write_record, EncReader, HandshakeWrite,
    PlainHsReader, RecordLayer,
};
use super::resume::{encode_client_hello, fresh_client_session};
use super::{
    scheme_is_ecdsa, ClientResumption, Consecutive, Tls13Traffic, TlsConnection, DOWNGRADE_TLS11,
    DOWNGRADE_TLS12,
};
use crate::aead::{aead_for_suite, RecordCrypto};
use crate::cert::{certificate_verify_content, CertEntry, CertificateMsg, CertificateVerify};
use crate::config::{client_config_wire_is_valid, ClientConfig};
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::keyschedule::{
    finished_key, finished_verify_data, suite_params, traffic_keys, KeySchedule, Transcript,
};
use crate::kx::KeyExchange;
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, ServerHello};
use crate::negotiate::{
    client_key_shares, client_shared_secret, new_key_exchange, CLIENT_SIGNATURE_SCHEMES,
    TLS13_GROUPS, TLS13_SUITES,
};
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
pub fn client_handshake<S: Read + Write>(
    s: &mut S,
    cfg: &ClientConfig,
) -> Result<TlsConnection, TlsError> {
    if !client_config_wire_is_valid(cfg) {
        return Err(TlsError::Internal);
    }
    HandshakeWrite::Silent.run(s, |s, w| run_client_handshake(s, cfg, w))
}

/// Everything sent goes through `w`.
fn run_client_handshake<S: Read + Write>(
    s: &mut S,
    cfg: &ClientConfig,
    w: &mut HandshakeWrite,
) -> Result<TlsConnection, TlsError> {
    let mut shares = client_key_shares(cfg.send_key_share)?;

    let mut offered_session = fresh_client_session(cfg);
    let ch = build_client_hello(cfg, &shares, None, offered_session);
    let mut ch_bytes = encode_client_hello(&ch, offered_session, &[])?;
    w.send(s, &ch_bytes)?;

    let mut server_hs = PlainHsReader::new(true);
    let mut sh_msg = server_hs.next(s)?;
    let mut sh = ServerHello::from_handshake(&sh_msg)?;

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

    let mut hrr_transcript: Option<Transcript> = None;
    let mut hrr_suite = None;
    let mut retry_hello: Option<ClientHello> = None;
    if sh.random == crate::msg::HRR_RANDOM {
        let retry_group = sh.validate_retry_request(&ch)?;
        let cookie = match sh.ext(EXT_COOKIE) {
            Some(extension) => Some(extension.as_cookie().ok_or(TlsError::Decode)?),
            None => None,
        };
        let (hash, _) = suite_params(sh.cipher_suite).ok_or(TlsError::IllegalParameter)?;
        if !ch.cipher_suites.contains(&sh.cipher_suite) {
            return Err(TlsError::IllegalParameter);
        }
        hrr_suite = Some(sh.cipher_suite);

        let mut t = Transcript::new(hash);
        t.update(&ch_bytes);
        t.replace_with_message_hash();
        t.update(&sh_msg.encode());

        if offered_session.is_some_and(|session| session.hash() != Some(hash)) {
            offered_session = None;
        }
        if let Some(group) = retry_group {
            shares = vec![new_key_exchange(group)?];
        }
        let mut ch2 = build_client_hello(cfg, &shares, cookie.as_deref(), offered_session);
        ch2.random = ch.random;
        ch2.session_id.clone_from(&ch.session_id);
        ch2.cipher_suites.clone_from(&ch.cipher_suites);
        ch_bytes = encode_client_hello(&ch2, offered_session, t.as_bytes())?;
        w.send(s, &ch_bytes)?;
        t.update(&ch_bytes);
        hrr_transcript = Some(t);
        retry_hello = Some(ch2);

        sh_msg = PlainHsReader::new(true).next_at_boundary(s)?;
        sh = ServerHello::from_handshake(&sh_msg)?;
        if sh.random == crate::msg::HRR_RANDOM {
            return Err(TlsError::UnexpectedMessage);
        }
    }
    let hello = retry_hello.as_ref().unwrap_or(&ch);
    sh.validate_tls13(hello, false)?;
    let suite = sh.cipher_suite;
    if hrr_suite.is_some_and(|selected| selected != suite) {
        return Err(TlsError::IllegalParameter);
    }
    let (hash, key_len) = suite_params(suite).ok_or(TlsError::IllegalParameter)?;
    let aead = aead_for_suite(suite).ok_or(TlsError::Internal)?;
    let shared = client_shared_secret(&shares, &sh)?;
    let psk_accepted = match sh.ext(EXT_PRE_SHARED_KEY) {
        None => false,
        Some(extension) => {
            let selected = extension
                .as_pre_shared_key_server()
                .ok_or(TlsError::Decode)?;
            let Some(session) = offered_session else {
                return Err(TlsError::UnsupportedExtension);
            };
            if selected != 0 || session.hash() != Some(hash) {
                return Err(TlsError::IllegalParameter);
            }
            true
        }
    };

    let mut transcript = match hrr_transcript {
        Some(t) => t,
        None => {
            let mut t = Transcript::new(hash);
            t.update(&ch_bytes);
            t
        }
    };
    transcript.update(&sh_msg.encode());

    let mut ks = match offered_session.filter(|_| psk_accepted) {
        Some(session) => KeySchedule::new_with_psk(hash, &session.psk),
        None => KeySchedule::new(hash),
    };
    ks.enter_handshake(&shared);
    let th = transcript.hash();
    let chs = Zeroizing::new(ks.client_handshake_traffic_secret(&th));
    let shs = Zeroizing::new(ks.server_handshake_traffic_secret(&th));
    let (ck, civ) = traffic_keys(hash, &chs, key_len);
    let (sk, siv) = traffic_keys(hash, &shs, key_len);
    let mut read_c = RecordCrypto::new(aead, sk, iv12(siv));
    w.protect(RecordLayer::Tls13(RecordCrypto::new(aead, ck, iv12(civ))));

    let mut er = EncReader::new();
    let ee = er.next(s, &mut read_c)?;
    if ee.msg_type != HandshakeType::EncryptedExtensions {
        return Err(TlsError::UnexpectedMessage);
    }

    let mut negotiated_alpn = None;
    for extension in Extension::parse_vector(&ee.body)? {
        match extension.ext_type {
            EXT_ALPN => negotiated_alpn = Some(extension.selected_alpn(&cfg.alpn)?),
            EXT_SERVER_NAME => {
                if hello.ext(EXT_SERVER_NAME).is_none() {
                    return Err(TlsError::UnsupportedExtension);
                }
                if !extension.data.is_empty() {
                    return Err(TlsError::Decode);
                }
            }
            EXT_SUPPORTED_GROUPS => {
                extension.as_supported_groups().ok_or(TlsError::Decode)?;
            }
            other if hello.ext(other).is_some() => return Err(TlsError::IllegalParameter),
            _ => return Err(TlsError::UnsupportedExtension),
        }
    }
    if psk_accepted && offered_session.is_none_or(|session| session.alpn != negotiated_alpn) {
        return Err(TlsError::IllegalParameter);
    }
    transcript.update(&ee.encode());

    if psk_accepted {
        let fin_m = er.next_at_boundary(s, &mut read_c)?;
        let sfk = Zeroizing::new(finished_key(hash, &shs));
        fin_m.verify_finished(&finished_verify_data(hash, &sfk, &transcript.hash()))?;
        transcript.update(&fin_m.encode());
        let application_transcript = transcript.hash();

        let cfk = Zeroizing::new(finished_key(hash, &chs));
        let cfin_msg = HandshakeMsg::new(
            HandshakeType::Finished,
            finished_verify_data(hash, &cfk, &application_transcript),
        );
        w.send(s, &cfin_msg.encode())?;
        transcript.update(&cfin_msg.encode());

        ks.enter_master();
        let cap = ks.client_application_traffic_secret(&application_transcript);
        let sap = ks.server_application_traffic_secret(&application_transcript);
        let master = ks.resumption_master_secret(&transcript.hash());
        let (cak, caiv) = traffic_keys(hash, &cap, key_len);
        let (sak, saiv) = traffic_keys(hash, &sap, key_len);
        return Ok(TlsConnection {
            read: RecordLayer::Tls13(RecordCrypto::new(aead, sak, iv12(saiv))),
            write: RecordLayer::Tls13(RecordCrypto::new(aead, cak, iv12(caiv))),
            version: TLS13,
            alpn: negotiated_alpn,
            client_authenticated: false,
            client_auth_identity: None,
            verified_chain: Vec::new(),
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
            resumed: true,
            resumption: Some(ClientResumption {
                server_name: cfg.server_name.clone(),
                hash,
                suite,
                master,
            }),
            new_sessions: Vec::new(),
            failed: None,
            consecutive: Consecutive::default(),
        });
    }

    let mut next_m = er.next(s, &mut read_c)?;
    let mut requested_schemes = None;
    if next_m.msg_type == HandshakeType::CertificateRequest {
        let request = crate::cert::CertificateRequestMsg::parse(&next_m.body)?;
        requested_schemes = Some(request.handshake_signature_algorithms()?);
        transcript.update(&next_m.encode());
        next_m = er.next(s, &mut read_c)?;
    }
    let cert_m = next_m;
    if cert_m.msg_type != HandshakeType::Certificate {
        return Err(TlsError::UnexpectedMessage);
    }
    let cert = CertificateMsg::parse(&cert_m.body)?;
    let leaf = cert.leaf().ok_or(TlsError::Decode)?;
    let x = X509::parse(leaf)?;
    let verified_chain = match &cfg.roots {
        Some(store) => {
            let chain: Vec<X509> = cert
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
            if cfg.verify_name && !x.matches_hostname(&cfg.server_name) {
                return Err(TlsError::BadCert);
            }
            Vec::new()
        }
    };
    transcript.update(&cert_m.encode());

    let th_before_cv = transcript.hash();
    let cv_m = er.next(s, &mut read_c)?;
    if cv_m.msg_type != HandshakeType::CertificateVerify {
        return Err(TlsError::UnexpectedMessage);
    }
    let cv = CertificateVerify::parse(&cv_m.body)?;
    let cv_content = certificate_verify_content(&th_before_cv, true);
    cv.verify_tls13(&x, &hello.signature_algorithms(), &cv_content)?;
    transcript.update(&cv_m.encode());

    let th_before_fin = transcript.hash();
    let fin_m = er.next_at_boundary(s, &mut read_c)?;
    let sfk = Zeroizing::new(finished_key(hash, &shs));
    fin_m.verify_finished(&finished_verify_data(hash, &sfk, &th_before_fin))?;
    transcript.update(&fin_m.encode());
    let th_after = transcript.hash();

    let mut th_for_fin = th_after.clone();
    if let Some(requested) = &requested_schemes {
        // With a key the server does not accept, send an empty Certificate; RFC 8446 has the server
        // decide whether to continue.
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
        let cmsg = CertificateMsg {
            request_context: vec![],
            entries,
        };
        let cert_hs = HandshakeMsg::new(HandshakeType::Certificate, cmsg.encode());
        w.send(s, &cert_hs.encode())?;
        transcript.update(&cert_hs.encode());
        if let Some(cc) = client_cert {
            let content = certificate_verify_content(&transcript.hash(), false);
            let cv = CertificateVerify {
                algorithm: cc.sign_scheme,
                signature: (cc.sign)(&content),
            };
            let cv_hs = HandshakeMsg::new(HandshakeType::CertificateVerify, cv.encode());
            w.send(s, &cv_hs.encode())?;
            transcript.update(&cv_hs.encode());
        }
        th_for_fin = transcript.hash();
    }
    let cfk = Zeroizing::new(finished_key(hash, &chs));
    let cfin = finished_verify_data(hash, &cfk, &th_for_fin);
    let cfin_msg = HandshakeMsg::new(HandshakeType::Finished, cfin);
    w.send(s, &cfin_msg.encode())?;
    transcript.update(&cfin_msg.encode());

    ks.enter_master();
    let cap = ks.client_application_traffic_secret(&th_after);
    let sap = ks.server_application_traffic_secret(&th_after);
    let resumption_master = ks.resumption_master_secret(&transcript.hash());
    let (cak, caiv) = traffic_keys(hash, &cap, key_len);
    let (sak, saiv) = traffic_keys(hash, &sap, key_len);
    Ok(TlsConnection {
        read: RecordLayer::Tls13(RecordCrypto::new(aead, sak, iv12(saiv))),
        write: RecordLayer::Tls13(RecordCrypto::new(aead, cak, iv12(caiv))),
        version: TLS13,
        alpn: negotiated_alpn,
        client_authenticated: false,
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
        resumed: false,
        resumption: Some(ClientResumption {
            server_name: cfg.server_name.clone(),
            hash,
            suite,
            master: resumption_master,
        }),
        new_sessions: Vec::new(),
        failed: None,
        consecutive: Consecutive::default(),
    })
}

#[allow(clippy::too_many_arguments)]
/// Alerts go out in plaintext until this side's ChangeCipherSpec, which switches the write key
/// in 1.2. A certificate is sent only when one matches the requested type and scheme; otherwise
/// an empty Certificate, as RFC 5246 says.
pub(super) fn client_handshake_tls12<S: Read + Write>(
    s: &mut S,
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
        client_authenticated: false,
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
