//! The client's side of the handshake.

use super::{psk_binder, Common, Keys, Level, Output, Secret, EXT_QUIC_TRANSPORT_PARAMETERS};
use crate::aead;
use crate::cert::{
    certificate_message, certificate_verify_content, certificate_verify_message,
    server_certificate, tls13_signature_scheme_allowed, CertificateList, CertificateRequestMsg,
    CertificateVerify,
};
use crate::config::ClientConfig;
use crate::handshake::{HandshakeMsg, HandshakeType};
use crate::keyschedule::{suite_params, KeySchedule, Transcript};
use crate::kx::KeyExchange;
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, NewSessionTicket, ServerHello, HRR_RANDOM};
use crate::negotiate::{
    client_key_shares, client_shared_secret, new_key_exchange, server_resumes,
    CLIENT_SIGNATURE_SCHEMES, TLS13_SUITES,
};
use crate::session::{ClientResumption, TlsSession};
use crate::sys::random_32;
use crate::tls12;
use crate::x509::X509;
use crate::TlsError;

pub(super) struct Client {
    cfg: ClientConfig,
    state: State,
    /// Empty when the certificate was not verified.
    verified_chain: Vec<X509>,
}

/// What this side waits for, with what it needs then. From the certificate on, a CertificateRequest
/// left the signature schemes the server takes.
enum State {
    ServerHello(Offer),
    /// With the types of the extensions the server may answer, and the session it resumes.
    EncryptedExtensions(Keys, Vec<u16>, Option<TlsSession>),
    Certificate(Keys, Option<Vec<u16>>),
    /// With the server's chain, leaf first.
    CertificateVerify(Keys, Option<Vec<u16>>, Vec<X509>),
    Finished(Keys, Option<Vec<u16>>),
    /// The handshake is done; a server may send these whenever it likes.
    Tickets(ClientResumption),
    Failed,
}

/// The hello sent last, and what goes on from it once the server answers.
struct Offer {
    hello: ClientHello,
    shares: Vec<KeyExchange>,
    session: Option<OfferedSession>,
    sent: Sent,
}

/// A session, and the key schedule its PSK starts.
struct OfferedSession {
    session: TlsSession,
    schedule: KeySchedule,
}

enum Sent {
    /// As sent: the transcript starts from it once the server chooses the hash.
    First(HandshakeMsg),
    /// The suite the HelloRetryRequest chose, and the transcript through the second hello.
    Retried(u16, Box<Transcript>),
}

impl Client {
    pub(super) fn new(
        mut cfg: ClientConfig,
        transport_params: Option<Vec<u8>>,
        common: &mut Common,
    ) -> Result<Self, TlsError> {
        let now = onetdns_core::unix_now_ms();
        let session = cfg.session.take().filter(|session| session.is_fresh(now));
        let shares = client_key_shares(cfg.send_key_share, cfg.key_exchange)?;
        let mut hello = first_hello(&cfg, transport_params, &shares, session.as_ref());
        let session = session.map(OfferedSession::new).transpose()?;
        let message = hello_message(&mut hello, session.as_ref(), None)?;
        if let Some(offered) = &session {
            if hello.ext(EXT_EARLY_DATA).is_some() {
                let mut transcript = Transcript::new(offered.schedule.hash());
                transcript.add(&message);
                let hash = transcript.hash();
                common.early_secret = Some(Secret {
                    suite: offered.session.suite,
                    secret: offered.schedule.client_early_traffic_secret(&hash),
                });
            }
        }
        common.send(Level::Initial, &message);
        Ok(Self {
            cfg,
            state: State::ServerHello(Offer {
                hello,
                shares,
                session,
                sent: Sent::First(message),
            }),
            verified_chain: Vec::new(),
        })
    }

    pub(super) fn accepts(&self) -> &'static [HandshakeType] {
        match &self.state {
            State::ServerHello(_) => &[HandshakeType::ServerHello],
            State::EncryptedExtensions(..) => &[HandshakeType::EncryptedExtensions],
            State::Certificate(_, None) => &[
                HandshakeType::CertificateRequest,
                HandshakeType::Certificate,
            ],
            State::Certificate(..) => &[HandshakeType::Certificate],
            State::CertificateVerify(..) => &[HandshakeType::CertificateVerify],
            State::Finished(..) => &[HandshakeType::Finished],
            State::Tickets(_) => &[HandshakeType::NewSessionTicket],
            State::Failed => &[],
        }
    }

    pub(super) fn on_message(
        &mut self,
        message: &HandshakeMsg,
        common: &mut Common,
    ) -> Result<(), TlsError> {
        self.state = match std::mem::replace(&mut self.state, State::Failed) {
            State::ServerHello(offer) => {
                offer.on_server_hello(message, &ServerHello::from_handshake(message)?, common)?
            }
            State::EncryptedExtensions(keys, offered, session) => {
                self.on_extensions(message, keys, &offered, session.as_ref(), common)?
            }
            State::Certificate(mut keys, None)
                if message.msg_type == HandshakeType::CertificateRequest =>
            {
                let request = CertificateRequestMsg::parse(&message.body)?;
                let requested = request.handshake_signature_algorithms()?;
                keys.transcript.add(message);
                State::Certificate(keys, Some(requested))
            }
            State::Certificate(mut keys, requested) => {
                let certificates = CertificateList::tls13(&message.body)?;
                let chain = server_certificate(&self.cfg, certificates)?;
                keys.transcript.add(message);
                State::CertificateVerify(keys, requested, chain)
            }
            State::CertificateVerify(mut keys, requested, chain) => {
                let content = certificate_verify_content(&keys.transcript.hash(), true);
                CertificateVerify::parse(&message.body)?.verify_tls13(
                    chain.first().ok_or(TlsError::Internal)?,
                    &CLIENT_SIGNATURE_SCHEMES,
                    &content,
                )?;
                if self.cfg.roots.is_some() {
                    self.verified_chain = chain;
                }
                keys.transcript.add(message);
                State::Finished(keys, requested)
            }
            State::Finished(keys, requested) => {
                self.on_finished(message, keys, requested, common)?
            }
            State::Tickets(mut resumption) => {
                resumption.receive(NewSessionTicket::parse(&message.body)?);
                State::Tickets(resumption)
            }
            State::Failed => return Err(TlsError::UnexpectedMessage),
        };
        Ok(())
    }

    /// `on_message` for a ServerHello already parsed.
    pub(super) fn on_server_hello(
        &mut self,
        message: &HandshakeMsg,
        hello: &ServerHello,
        common: &mut Common,
    ) -> Result<(), TlsError> {
        let State::ServerHello(offer) = std::mem::replace(&mut self.state, State::Failed) else {
            return Err(TlsError::Internal);
        };
        self.state = offer.on_server_hello(message, hello, common)?;
        Ok(())
    }

    /// `offered` lists the types this side sent, and `session` is the one the server resumes. It
    /// keeps its application protocol, and early data goes only with the suite of its ticket.
    fn on_extensions(
        &self,
        message: &HandshakeMsg,
        mut keys: Keys,
        offered: &[u16],
        session: Option<&TlsSession>,
        common: &mut Common,
    ) -> Result<State, TlsError> {
        for extension in Extension::parse_vector(&message.body)? {
            if !offered.contains(&extension.ext_type) {
                return Err(TlsError::UnsupportedExtension);
            }
            match extension.ext_type {
                EXT_ALPN => common.alpn = Some(extension.selected_alpn(&self.cfg.alpn)?),
                EXT_QUIC_TRANSPORT_PARAMETERS => {
                    common.peer_transport_params = Some(extension.data);
                }
                EXT_SUPPORTED_GROUPS => {
                    extension.as_supported_groups().ok_or(TlsError::Decode)?;
                }
                EXT_EARLY_DATA | EXT_SERVER_NAME if !extension.data.is_empty() => {
                    return Err(TlsError::Decode);
                }
                EXT_EARLY_DATA => common.early_accepted = true,
                EXT_SERVER_NAME => {}
                _ => return Err(TlsError::IllegalParameter),
            }
        }
        if offered.contains(&EXT_QUIC_TRANSPORT_PARAMETERS) {
            if !self.cfg.alpn.is_empty() && common.alpn.is_none() {
                return Err(TlsError::NoApplicationProtocol);
            }
            if common.peer_transport_params.is_none() {
                return Err(TlsError::MissingExtension);
            }
        }
        if session.is_some_and(|session| session.alpn != common.alpn)
            || (common.early_accepted && session.is_none_or(|session| session.suite != keys.suite))
        {
            return Err(TlsError::IllegalParameter);
        }
        keys.transcript.add(message);
        Ok(if common.resumed {
            State::Finished(keys, None)
        } else {
            State::Certificate(keys, None)
        })
    }

    /// Checks the server's Finished and answers with this side's. A server that asked for a
    /// certificate this side has none for gets an empty one, as RFC 8446 says, and decides whether
    /// to go on.
    fn on_finished(
        &mut self,
        message: &HandshakeMsg,
        mut keys: Keys,
        requested: Option<Vec<u16>>,
        common: &mut Common,
    ) -> Result<State, TlsError> {
        message.verify_finished(&keys.verify_data(&keys.handshake.server))?;
        keys.transcript.add(message);
        let application = keys.application_secrets();
        if let Some(requested) = requested {
            let own = self.cfg.client_cert.as_ref();
            let own = own.filter(|own| tls13_signature_scheme_allowed(own.sign_scheme, &requested));
            let chain = own.map_or(&[][..], |own| own.chain.as_slice());
            keys.send(&certificate_message(chain), common);
            if let Some(own) = own {
                let hash = keys.transcript.hash();
                let verify = certificate_verify_message(&hash, false, own.sign_scheme, &*own.sign);
                keys.send(&verify, common);
            }
        }
        let finished = keys.verify_data(&keys.handshake.client);
        let finished = HandshakeMsg::new(HandshakeType::Finished, finished);
        keys.send(&finished, common);
        common.output.push(Output::Secrets(application));
        common.receive_level = Level::Application;
        Ok(State::Tickets(ClientResumption::new(
            std::mem::take(&mut self.cfg.server_name),
            keys.schedule.hash(),
            keys.suite,
            keys.schedule
                .resumption_master_secret(&keys.transcript.hash()),
        )))
    }

    pub(super) fn verified_chain(&self) -> &[X509] {
        &self.verified_chain
    }

    /// Some once the handshake is done.
    pub(super) fn resumption(&mut self) -> Option<&mut ClientResumption> {
        match &mut self.state {
            State::Tickets(resumption) => Some(resumption),
            _ => None,
        }
    }

    pub(super) fn into_parts(self) -> (Vec<X509>, Option<ClientResumption>) {
        let resumption = match self.state {
            State::Tickets(resumption) => Some(resumption),
            _ => None,
        };
        (self.verified_chain, resumption)
    }

    pub(super) fn into_offer(self) -> Result<(ClientConfig, ClientHello, HandshakeMsg), TlsError> {
        match self.state {
            State::ServerHello(Offer {
                hello,
                sent: Sent::First(message),
                ..
            }) => Ok((self.cfg, hello, message)),
            _ => Err(TlsError::Internal),
        }
    }
}

impl Offer {
    fn on_server_hello(
        self,
        message: &HandshakeMsg,
        hello: &ServerHello,
        common: &mut Common,
    ) -> Result<State, TlsError> {
        if hello.random == HRR_RANDOM {
            return Ok(State::ServerHello(self.retry(message, hello, common)?));
        }
        hello.validate_tls13(&self.hello, false)?;
        let suite = hello.cipher_suite;
        let (hash, _) = suite_params(suite).ok_or(TlsError::IllegalParameter)?;
        let mut transcript = match self.sent {
            Sent::First(first) => {
                let mut transcript = Transcript::new(hash);
                transcript.add(&first);
                transcript
            }
            Sent::Retried(chosen, transcript) if chosen == suite => *transcript,
            Sent::Retried(..) => return Err(TlsError::IllegalParameter),
        };
        let exchanged = client_shared_secret(&self.shares, hello)?;
        let session = self.session.as_ref().map(|offered| &offered.session);
        common.resumed = server_resumes(hello, session, hash)?;
        let (schedule, session) = match self.session.filter(|_| common.resumed) {
            Some(offered) => (offered.schedule, Some(offered.session)),
            None => (KeySchedule::new(hash), None),
        };
        transcript.add(message);
        let keys = Keys::new(suite, schedule, transcript, &exchanged, common);
        let offered = self.hello.extensions.iter();
        let offered = offered.map(|extension| extension.ext_type).collect();
        Ok(State::EncryptedExtensions(keys, offered, session))
    }

    /// Answers a HelloRetryRequest. One naming a group gets a new key share for it; one with only a
    /// cookie gets the earlier key shares again. A session whose hash the chosen suite does not
    /// share is dropped. A second request is refused, or a server could ask forever.
    fn retry(
        mut self,
        message: &HandshakeMsg,
        request: &ServerHello,
        common: &mut Common,
    ) -> Result<Self, TlsError> {
        let Sent::First(first) = &self.sent else {
            return Err(TlsError::UnexpectedMessage);
        };
        let group = request.validate_retry_request(&self.hello)?;
        let suite = request.cipher_suite;
        let (hash, _) = suite_params(suite).ok_or(TlsError::IllegalParameter)?;
        let mut transcript = Transcript::new(hash);
        transcript.add(first);
        transcript.replace_with_message_hash();
        transcript.add(message);

        if let Some(group) = group {
            self.shares = vec![new_key_exchange(group)?];
        }
        self.session = self
            .session
            .filter(|offered| offered.schedule.hash() == hash);
        let extensions = &mut self.hello.extensions;
        extensions.retain(|e| !matches!(e.ext_type, EXT_EARLY_DATA | EXT_PRE_SHARED_KEY));
        for extension in extensions.iter_mut() {
            if extension.ext_type == EXT_KEY_SHARE {
                *extension = key_share(&self.shares);
            }
        }
        if let Some(cookie) = request.ext(EXT_COOKIE) {
            cookie.as_cookie().ok_or(TlsError::Decode)?;
            extensions.push(cookie.clone());
        }
        common.early_secret = None;

        let second = hello_message(&mut self.hello, self.session.as_ref(), Some(&transcript))?;
        common.send(Level::Initial, &second);
        transcript.add(&second);
        self.sent = Sent::Retried(suite, Box::new(transcript));
        Ok(self)
    }
}

impl OfferedSession {
    fn new(session: TlsSession) -> Result<Self, TlsError> {
        let hash = session.hash().ok_or(TlsError::Internal)?;
        let schedule = KeySchedule::new_with_psk(hash, &session.psk);
        Ok(Self { session, schedule })
    }
}

/// Everything of the first hello but the PSK offer. QUIC sends its transport parameters and no
/// session ID; over records a session ID makes middleboxes take the handshake for TLS 1.2, and TLS
/// 1.2 is offered too unless the policy asks for a hybrid group, which no TLS 1.2 server has.
fn first_hello(
    cfg: &ClientConfig,
    transport_params: Option<Vec<u8>>,
    shares: &[KeyExchange],
    session: Option<&TlsSession>,
) -> ClientHello {
    let quic = transport_params.is_some();
    let tls12 = !quic && cfg.key_exchange.allows_classical();
    let versions: &[u16] = if tls12 { &[TLS13, TLS12] } else { &[TLS13] };
    let mut extensions = vec![
        Extension::supported_versions_client(versions),
        Extension::supported_groups(cfg.key_exchange.groups()),
        Extension::signature_algorithms(&CLIENT_SIGNATURE_SCHEMES),
        key_share(shares),
    ];
    extensions.extend(cfg.sni().map(Extension::server_name));
    extensions.extend(
        transport_params.map(|params| Extension::new(EXT_QUIC_TRANSPORT_PARAMETERS, params)),
    );
    if !cfg.alpn.is_empty() {
        let protocols: Vec<&[u8]> = cfg.alpn.iter().map(Vec::as_slice).collect();
        extensions.push(Extension::alpn(&protocols));
    }
    if tls12 {
        extensions.push(tls12::ext_extended_master_secret());
        extensions.push(tls12::ext_ec_point_formats());
        extensions.push(tls12::ext_renegotiation_info());
    }
    extensions.push(Extension::psk_key_exchange_modes(&[PSK_DHE_KE]));
    let early_data = quic
        && cfg.enable_early_data
        && cfg.key_exchange.allows_classical()
        && session.is_some_and(|session| {
            session.max_early_data > 0
                && (session.alpn.is_none() || session.alpn.as_ref() == cfg.alpn.first())
        });
    if early_data {
        extensions.push(Extension::early_data());
    }

    let mut cipher_suites = aead::preferred(TLS13_SUITES).to_vec();
    if let Some(session) = session {
        cipher_suites.sort_by_key(|suite| *suite != session.suite);
    }
    if tls12 {
        cipher_suites.extend(aead::preferred(tls12::SUITES));
    }
    ClientHello {
        legacy_version: TLS12,
        random: random_32(),
        session_id: if quic {
            Vec::new()
        } else {
            random_32().to_vec()
        },
        cipher_suites,
        compression_methods: vec![0],
        extensions,
    }
}

fn key_share(shares: &[KeyExchange]) -> Extension {
    let shares: Vec<(u16, Vec<u8>)> = shares
        .iter()
        .map(|share| (share.group(), share.public_bytes()))
        .collect();
    Extension::key_share_client(&shares)
}

/// Offers the session in `hello`'s last extension, as RFC 8446 requires, and encodes the hello.
/// `before` is the transcript up to it, for a second hello.
fn hello_message(
    hello: &mut ClientHello,
    offered: Option<&OfferedSession>,
    before: Option<&Transcript>,
) -> Result<HandshakeMsg, TlsError> {
    let Some(OfferedSession { session, schedule }) = offered else {
        return Ok(hello.to_handshake());
    };
    let hash = schedule.hash();
    let age = session.obfuscated_age(onetdns_core::unix_now_ms());
    hello.extensions.push(Extension::pre_shared_key_client(
        &session.ticket,
        age,
        hash.len(),
    ));
    let mut message = hello.to_handshake();
    let before = before.cloned().unwrap_or_else(|| Transcript::new(hash));
    let binder = psk_binder(schedule, before, &message, 2 + 1 + hash.len())?;
    let at = message.body.len() - binder.len();
    message.body[at..].copy_from_slice(&binder);
    Ok(message)
}

#[cfg(test)]
#[path = "../../tests/unit/engine/client.rs"]
mod tests;
