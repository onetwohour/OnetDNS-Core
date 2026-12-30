//! The server's side of the handshake.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::{psk_binder, Common, Keys, Level, Output, Secret, EXT_QUIC_TRANSPORT_PARAMETERS};
use crate::cert::{
    certificate_message, certificate_request_message, certificate_verify_content,
    certificate_verify_message, CertificateList, CertificateVerify, REQUESTED_SIGNATURE_SCHEMES,
};
use crate::config::ServerConfig;
use crate::handshake::{HandshakeMsg, HandshakeType};
use crate::keyschedule::{ct_eq, resumption_psk, suite_params, KeySchedule, Transcript};
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, NewSessionTicket};
use crate::negotiate::{
    choose_server_key_share, choose_suite, hello_retry_request, retry_key_share, server_hello,
    ServerKeyShare,
};
use crate::session::ResumptionState;
use crate::sys::{fill_random, now_epoch};
use crate::trust::{client_identity, verify_client_chain};
use crate::wire::Writer;
use crate::x509::X509;
use crate::TlsError;

pub(super) struct Server {
    /// Shared, so certificates and trust stores are not copied per connection.
    cfg: Arc<ServerConfig>,
    transport_params: Option<Vec<u8>>,
    state: State,
}

/// What this side waits for, with what it needs then.
enum State {
    /// With what this side asked for, after a HelloRetryRequest.
    ClientHello(Option<Retry>),
    Certificate(Answered),
    CertificateVerify(Answered, Box<X509>),
    /// With the identity the client proved, when this side asked for one.
    Finished(Answered, Option<String>),
    Done(Option<String>),
    Failed,
}

struct Retry {
    suite: u16,
    group: u16,
    /// Through the HelloRetryRequest.
    transcript: Transcript,
}

/// What the hello this side answered leaves for the end of the handshake.
struct Answered {
    keys: Keys,
    /// The client's SNI, which a ticket is bound to.
    server_name: Option<String>,
    takes_tickets: bool,
}

impl Server {
    pub(super) fn new(cfg: Arc<ServerConfig>, transport_params: Option<Vec<u8>>) -> Self {
        Self {
            cfg,
            transport_params,
            state: State::ClientHello(None),
        }
    }

    pub(super) fn accepts(&self) -> &'static [HandshakeType] {
        match &self.state {
            State::ClientHello(_) => &[HandshakeType::ClientHello],
            State::Certificate(_) => &[HandshakeType::Certificate],
            State::CertificateVerify(..) => &[HandshakeType::CertificateVerify],
            State::Finished(..) => &[HandshakeType::Finished],
            State::Done(_) | State::Failed => &[],
        }
    }

    pub(super) fn on_message(
        &mut self,
        message: &HandshakeMsg,
        common: &mut Common,
    ) -> Result<(), TlsError> {
        self.state = match std::mem::replace(&mut self.state, State::Failed) {
            State::ClientHello(retry) => self.answer(
                message,
                ClientHello::from_handshake(message)?,
                retry,
                common,
            )?,
            State::Certificate(mut answered) => {
                let certificates = CertificateList::tls13(&message.body)?;
                if certificates.is_empty() {
                    return Err(TlsError::CertificateRequired);
                }
                let store = self.cfg.client_ca.as_ref().ok_or(TlsError::Internal)?;
                let leaf = verify_client_chain(certificates.iter(), store, now_epoch())?;
                answered.keys.transcript.add(message);
                State::CertificateVerify(answered, Box::new(leaf))
            }
            State::CertificateVerify(mut answered, leaf) => {
                let transcript = &mut answered.keys.transcript;
                let content = certificate_verify_content(&transcript.hash(), false);
                CertificateVerify::parse(&message.body)?.verify_tls13(
                    &leaf,
                    &REQUESTED_SIGNATURE_SCHEMES,
                    &content,
                )?;
                transcript.add(message);
                State::Finished(answered, Some(client_identity(&leaf)))
            }
            State::Finished(mut answered, identity) => {
                let keys = &mut answered.keys;
                message.verify_finished(&keys.verify_data(&keys.handshake.client))?;
                keys.transcript.add(message);
                if let Some(ticket) = self.ticket(answered, common.alpn.as_deref())? {
                    common.send(Level::Application, &ticket);
                }
                common.receive_level = Level::Application;
                State::Done(identity)
            }
            State::Done(_) | State::Failed => return Err(TlsError::UnexpectedMessage),
        };
        Ok(())
    }

    /// `on_message` for a ClientHello already parsed.
    pub(super) fn on_client_hello(
        &mut self,
        message: &HandshakeMsg,
        hello: ClientHello,
        common: &mut Common,
    ) -> Result<(), TlsError> {
        let State::ClientHello(retry) = std::mem::replace(&mut self.state, State::Failed) else {
            return Err(TlsError::Internal);
        };
        self.state = self.answer(message, hello, retry, common)?;
        Ok(())
    }

    /// Answers with the whole flight, or asks for another hello when none of the key shares fits.
    /// It asks only when the retried hello can finish the handshake: a retry cannot change the
    /// groups or the application protocols, so a hello with none in common is refused at once. The
    /// retried hello is then answered on its own, and this side sends no cookie to check in it. A
    /// client that does not list the scheme of this side's certificate still gets it, as RFC 8446
    /// allows, and decides itself.
    fn answer(
        &self,
        message: &HandshakeMsg,
        hello: ClientHello,
        retry: Option<Retry>,
        common: &mut Common,
    ) -> Result<State, TlsError> {
        hello.validate_tls13()?;
        if hello.ext(EXT_COOKIE).is_some() {
            return Err(TlsError::IllegalParameter);
        }
        let alpn = self.agree_protocol(&hello)?;
        let suite = choose_suite(&hello.cipher_suites).ok_or(TlsError::HandshakeFailure)?;
        let (group, client_share, mut transcript) = match retry {
            Some(retry) => {
                if suite != retry.suite || hello.ext(EXT_EARLY_DATA).is_some() {
                    return Err(TlsError::IllegalParameter);
                }
                let share = retry_key_share(&hello, retry.group)?;
                (retry.group, share, retry.transcript)
            }
            None => {
                let (hash, _) = suite_params(suite).ok_or(TlsError::Internal)?;
                let transcript = Transcript::new(hash);
                match choose_server_key_share(&hello, self.cfg.key_exchange.groups())? {
                    ServerKeyShare::Offered { group, public } => (group, public, transcript),
                    ServerKeyShare::Retry(group) => {
                        let retry = Retry::ask(message, &hello, suite, group, transcript, common);
                        return Ok(State::ClientHello(Some(retry)));
                    }
                }
            }
        };
        common.alpn = alpn;
        common.peer_transport_params = hello
            .ext(EXT_QUIC_TRANSPORT_PARAMETERS)
            .map(|params| params.data.clone());

        let server_name = hello
            .ext(EXT_SERVER_NAME)
            .and_then(Extension::as_server_name);
        let takes_tickets = self.cfg.client_ca.is_none()
            && hello
                .ext(EXT_PSK_KEY_EXCHANGE_MODES)
                .and_then(Extension::as_psk_modes)
                .is_some_and(|modes| modes.contains(&PSK_DHE_KE));
        let session = if takes_tickets {
            let (name, alpn) = (server_name.as_deref(), common.alpn.as_deref());
            self.resume(&hello, message, &transcript, name, alpn)?
        } else {
            None
        };
        if session.is_none() && hello.ext(EXT_SIGNATURE_ALGORITHMS).is_none() {
            return Err(TlsError::MissingExtension);
        }
        common.resumed = session.is_some();
        transcript.add(message);
        let schedule = match session {
            Some((state, schedule)) => {
                if self.takes_early_data(&hello, &state, suite) {
                    let secret = schedule.client_early_traffic_secret(&transcript.hash());
                    common.early_secret = Some(Secret { suite, secret });
                    common.early_accepted = true;
                }
                schedule
            }
            None => KeySchedule::new(transcript.algorithm()),
        };

        let (reply, exchanged) = server_hello(&hello, suite, group, &client_share, common.resumed)?;
        common.send(Level::Initial, &reply);
        transcript.add(&reply);
        let mut keys = Keys::new(suite, schedule, transcript, &exchanged, common);
        self.send_flight(&mut keys, common);
        let answered = Answered {
            keys,
            server_name,
            takes_tickets,
        };
        Ok(if self.cfg.client_ca.is_some() {
            State::Certificate(answered)
        } else {
            State::Finished(answered, None)
        })
    }

    /// The application protocol of the handshake. RFC 9001 lets only QUIC carry transport
    /// parameters, and makes ALPN mandatory there.
    fn agree_protocol(&self, hello: &ClientHello) -> Result<Option<Vec<u8>>, TlsError> {
        let over_quic = hello.ext(EXT_QUIC_TRANSPORT_PARAMETERS).is_some();
        match (&self.transport_params, over_quic) {
            (Some(_), false) => return Err(TlsError::MissingExtension),
            (None, true) => return Err(TlsError::UnsupportedExtension),
            _ => {}
        }
        let alpn = hello.select_alpn(&self.cfg.alpn)?;
        if over_quic && !self.cfg.alpn.is_empty() && alpn.is_none() {
            return Err(TlsError::NoApplicationProtocol);
        }
        Ok(alpn)
    }

    /// The state in the client's first ticket and the key schedule its PSK starts, when this side
    /// resumes from it: the ticket is this server's, for this name and protocol, has not expired,
    /// and was made under the hash chosen now; RFC 8446 does not ask for the same suite. A binder
    /// that does not match fails the handshake, or a copied ticket would do.
    fn resume(
        &self,
        hello: &ClientHello,
        message: &HandshakeMsg,
        before: &Transcript,
        server_name: Option<&str>,
        alpn: Option<&[u8]>,
    ) -> Result<Option<(ResumptionState, KeySchedule)>, TlsError> {
        let offer = hello
            .ext(EXT_PRE_SHARED_KEY)
            .and_then(Extension::as_pre_shared_key_client);
        let (Some(resumption), Some((identities, binders))) = (&self.cfg.resumption, offer) else {
            return Ok(None);
        };
        let (Some((ticket, _)), Some(binder)) = (identities.first(), binders.first()) else {
            return Ok(None);
        };
        let Some(state) = resumption.ticketer.open(ticket) else {
            return Ok(None);
        };
        let hash = before.algorithm();
        if state.server_name.as_deref() != server_name
            || state.alpn.as_deref() != alpn
            || state.hash() != Some(hash)
        {
            return Ok(None);
        }
        let schedule = KeySchedule::new_with_psk(hash, &state.psk);
        let binders_len = 2 + binders.iter().map(|binder| 1 + binder.len()).sum::<usize>();
        let expected = psk_binder(&schedule, before.clone(), message, binders_len)?;
        if !ct_eq(&expected, binder) {
            return Err(TlsError::BadSignature);
        }
        let expired = state.expired(onetdns_core::unix_now_ms());
        Ok((!expired).then_some((state, schedule)))
    }

    /// Early data goes only with the suite of the ticket.
    fn takes_early_data(&self, hello: &ClientHello, state: &ResumptionState, suite: u16) -> bool {
        hello.ext(EXT_EARLY_DATA).is_some()
            && self.max_early_data() > 0
            && state.max_early_data > 0
            && state.suite == suite
            && self.cfg.key_exchange.allows_classical()
    }

    /// Zero over records, where this side reads no early data.
    fn max_early_data(&self) -> u32 {
        let resumption = self.cfg.resumption.as_ref();
        resumption
            .filter(|_| self.transport_params.is_some())
            .map_or(0, |resumption| resumption.max_early_data)
    }

    /// EncryptedExtensions through Finished, then the application secrets.
    fn send_flight(&self, keys: &mut Keys, common: &mut Common) {
        let cfg = &self.cfg;
        let extensions = encrypted_extensions(
            common.alpn.as_deref(),
            self.transport_params.as_deref(),
            common.early_accepted,
        );
        let extensions = HandshakeMsg::new(HandshakeType::EncryptedExtensions, extensions);
        keys.send(&extensions, common);
        if cfg.client_ca.is_some() {
            keys.send(&certificate_request_message(), common);
        }
        if !common.resumed {
            keys.send(&certificate_message(&cfg.cert_chain), common);
            let hash = keys.transcript.hash();
            let verify = certificate_verify_message(&hash, true, cfg.sign_scheme, &*cfg.sign);
            keys.send(&verify, common);
        }
        let finished = keys.verify_data(&keys.handshake.server);
        let finished = HandshakeMsg::new(HandshakeType::Finished, finished);
        keys.send(&finished, common);
        let application = keys.application_secrets();
        common.output.push(Output::Secrets(application));
    }

    /// The ticket to resume with, for a client that takes them; the transcript ends at its
    /// Finished.
    fn ticket(
        &self,
        answered: Answered,
        alpn: Option<&[u8]>,
    ) -> Result<Option<HandshakeMsg>, TlsError> {
        let resumption = self.cfg.resumption.as_ref();
        let Some(resumption) = resumption.filter(|_| answered.takes_tickets) else {
            return Ok(None);
        };
        let keys = &answered.keys;
        let master = keys
            .schedule
            .resumption_master_secret(&keys.transcript.hash());
        let mut nonce = [0u8; 8];
        fill_random(&mut nonce);
        let mut age_add = [0u8; 4];
        fill_random(&mut age_add);
        let state = ResumptionState {
            server_name: answered.server_name,
            suite: keys.suite,
            psk: resumption_psk(keys.schedule.hash(), &Zeroizing::new(master), &nonce),
            alpn: alpn.map(<[u8]>::to_vec),
            issued_ms: onetdns_core::unix_now_ms(),
            age_add: u32::from_be_bytes(age_add),
            lifetime_secs: resumption.lifetime_secs,
            max_early_data: self.max_early_data(),
        };
        let mut extensions = Vec::new();
        if state.max_early_data > 0 {
            extensions.push(Extension::early_data_nst(state.max_early_data));
        }
        let ticket = NewSessionTicket {
            lifetime_secs: state.lifetime_secs,
            age_add: state.age_add,
            nonce: nonce.to_vec(),
            ticket: resumption.ticketer.seal(&state).ok_or(TlsError::Internal)?,
            extensions,
        };
        Ok(Some(HandshakeMsg::new(
            HandshakeType::NewSessionTicket,
            ticket.encode(),
        )))
    }

    /// Some once the handshake is done and the client proved a certificate from the client CA.
    pub(super) fn client_identity(&self) -> Option<&str> {
        match &self.state {
            State::Done(identity) => identity.as_deref(),
            _ => None,
        }
    }

    pub(super) fn into_config(self) -> Arc<ServerConfig> {
        self.cfg
    }

    pub(super) fn retained_payload_bytes(&self) -> usize {
        let text = |text: &Option<String>| text.as_ref().map_or(0, String::capacity);
        let kept = |answered: &Answered| {
            answered.keys.retained_payload_bytes() + text(&answered.server_name)
        };
        let state = match &self.state {
            State::Certificate(answered) => kept(answered),
            State::CertificateVerify(answered, leaf) => {
                kept(answered) + size_of::<X509>() + leaf.retained_payload_bytes()
            }
            State::Finished(answered, identity) => kept(answered) + text(identity),
            State::Done(identity) => text(identity),
            State::ClientHello(_) | State::Failed => 0,
        };
        state + self.transport_params.as_ref().map_or(0, Vec::capacity)
    }
}

impl Retry {
    /// Asks the client that sent `hello`, which `message` holds, for a key share in `group`.
    fn ask(
        message: &HandshakeMsg,
        hello: &ClientHello,
        suite: u16,
        group: u16,
        mut transcript: Transcript,
        common: &mut Common,
    ) -> Self {
        let request = hello_retry_request(hello, suite, group);
        transcript.add(message);
        transcript.replace_with_message_hash();
        transcript.add(&request);
        common.send(Level::Initial, &request);
        Self {
            suite,
            group,
            transcript,
        }
    }
}

fn encrypted_extensions(
    alpn: Option<&[u8]>,
    transport_params: Option<&[u8]>,
    early_data: bool,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.vec16(|w| {
        if let Some(protocol) = alpn {
            Extension::alpn(&[protocol]).encode_into(w);
        }
        if early_data {
            Extension::early_data().encode_into(w);
        }
        if let Some(params) = transport_params {
            Extension::new(EXT_QUIC_TRANSPORT_PARAMETERS, params.to_vec()).encode_into(w);
        }
    });
    w.buf
}

#[cfg(test)]
#[path = "../../tests/unit/engine/server.rs"]
mod tests;
