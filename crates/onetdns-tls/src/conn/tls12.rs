//! The TLS 1.2 handshake after the hellos, for peers without TLS 1.3. ECDHE and extended master
//! secret only, without resumption or client certificates on the server.

use zeroize::Zeroizing;

use super::io::{
    alert_error, is_ccs, parse_exact_handshake, plain_data, seal, RecordLayer, CHANGE_CIPHER_SPEC,
};
use super::TlsConnection;
use crate::cert::{server_certificate, CertificateList, CertificateVerify};
use crate::config::{ClientConfig, ServerConfig};
use crate::engine::Outcome;
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::keyschedule::Transcript;
use crate::kx::KeyExchange;
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, ServerHello};
use crate::negotiate::{new_key_exchange, respond, CLIENT_SIGNATURE_SCHEMES};
use crate::record::{ContentType, TlsRecord, LEGACY_VERSION};
use crate::sys::random_32;
use crate::tls12::{self, CertificateRequest12, KeyType, Suite12, Tls12RecordCrypto};
use crate::wire::Reader;
use crate::x509::X509;
use crate::TlsError;

/// RFC 8446 requires a 1.3-capable server negotiating 1.2 to put this at the end of server
/// random, so a 1.3 client can detect a downgrade.
const DOWNGRADE_TLS12: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];

const DOWNGRADE_TLS11: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00];

/// Whether the server that sent `random` could have chosen TLS 1.3.
pub(super) fn marks_downgrade(random: &[u8; 32]) -> bool {
    random.ends_with(&DOWNGRADE_TLS12) || random.ends_with(&DOWNGRADE_TLS11)
}

pub(super) struct Tls12 {
    state: State,
    reader: HandshakeReader,
    is_client: bool,
    transcript: Transcript,
    /// The messages of the transcript, for a client that may have to sign them.
    signed: Option<Vec<u8>>,
    suite: Suite12,
    client_random: [u8; 32],
    server_random: [u8; 32],
    alpn: Option<Vec<u8>>,
    /// The server's, when a client verified it.
    verified_chain: Vec<X509>,
}

/// What this side waits for, with what it needs then.
enum State {
    Certificate(ClientConfig),
    /// With the server's chain, leaf first.
    ServerKeyExchange(ClientConfig, Vec<X509>),
    ServerHelloDone(ClientConfig, Agreed, Option<CertificateRequest12>),
    ClientKeyExchange(KeyExchange),
    ChangeCipherSpec(Keys),
    Finished(Keys),
    Done(Tls12RecordCrypto),
    Failed,
}

/// This side's half of the key exchange and the secret agreed.
struct Agreed {
    public: Vec<u8>,
    secret: Zeroizing<Vec<u8>>,
}

struct Keys {
    master: Zeroizing<Vec<u8>>,
    read: Tls12RecordCrypto,
    /// A server's, which it uses once the client's Finished is in.
    write: Option<Tls12RecordCrypto>,
}

impl Tls12 {
    /// The client's side after `reply`, the ServerHello in `message`, chose this version in answer
    /// to `hello`, sent as `sent`. `reader` holds what came behind it, for `advance` to take.
    pub(super) fn client(
        cfg: ClientConfig,
        hello: &ClientHello,
        sent: &HandshakeMsg,
        reply: &ServerHello,
        message: &HandshakeMsg,
        reader: HandshakeReader,
    ) -> Result<Self, TlsError> {
        let alpn = validate_server_hello(&cfg, hello, reply)?;
        let suite = tls12::suite_info(reply.cipher_suite).ok_or(TlsError::Internal)?;
        let mut client = Self {
            signed: cfg.client_cert.is_some().then(Vec::new),
            state: State::Certificate(cfg),
            reader,
            is_client: true,
            transcript: Transcript::new(suite.hash),
            suite,
            client_random: hello.random,
            server_random: reply.random,
            alpn,
            verified_chain: Vec::new(),
        };
        client.add(sent);
        client.add(message);
        Ok(client)
    }

    /// Answers `hello`, which came as `message`, with the server's first flight.
    pub(super) fn server(
        cfg: &ServerConfig,
        message: &HandshakeMsg,
        hello: &ClientHello,
        out: &mut Vec<u8>,
    ) -> Result<Self, TlsError> {
        validate_client_hello(hello, cfg.sign_scheme)?;
        let key_type = KeyType::of(cfg.sign_scheme).ok_or(TlsError::HandshakeFailure)?;
        let suite = tls12::choose_server_suite(&hello.cipher_suites, key_type)
            .ok_or(TlsError::HandshakeFailure)?;
        let offered = hello
            .ext(EXT_SUPPORTED_GROUPS)
            .and_then(Extension::as_supported_groups)
            .unwrap_or_default();
        let group = tls12::supported_groups()
            .into_iter()
            .find(|group| offered.contains(group))
            .ok_or(TlsError::HandshakeFailure)?;
        let alpn = hello.select_alpn(&cfg.alpn)?;

        let mut server_random = random_32();
        server_random[24..].copy_from_slice(&DOWNGRADE_TLS12);
        let mut extensions = vec![
            tls12::ext_extended_master_secret(),
            tls12::ext_renegotiation_info(),
        ];
        if hello.ext(tls12::EXT_EC_POINT_FORMATS).is_some() {
            extensions.push(tls12::ext_ec_point_formats());
        }
        extensions.extend(alpn.as_deref().map(|alpn| Extension::alpn(&[alpn])));
        let reply = ServerHello {
            legacy_version: TLS12,
            random: server_random,
            session_id_echo: Vec::new(),
            cipher_suite: suite,
            extensions,
        };
        let exchange = new_key_exchange(group)?;
        let params = tls12::ecdh_params(group, &exchange.public_bytes());
        let signed = tls12::ske_signed_content(&hello.random, &server_random, &params);
        let signature = (cfg.sign)(&signed);

        let mut flight = reply.to_handshake().encode();
        for (kind, body) in [
            (
                HandshakeType::Certificate,
                tls12::certificate(&cfg.cert_chain),
            ),
            (
                HandshakeType::ServerKeyExchange,
                tls12::server_key_exchange(&params, cfg.sign_scheme, &signature),
            ),
            (HandshakeType::ServerHelloDone, Vec::new()),
        ] {
            HandshakeMsg::new(kind, body).encode_into(&mut flight);
        }
        seal(&mut None, ContentType::Handshake, &flight, out)?;
        let suite = tls12::suite_info(suite).ok_or(TlsError::Internal)?;
        let mut transcript = Transcript::new(suite.hash);
        transcript.add(message);
        transcript.update(&flight);
        Ok(Self {
            state: State::ClientKeyExchange(exchange),
            reader: HandshakeReader::new(),
            is_client: false,
            transcript,
            signed: None,
            suite,
            client_random: hello.random,
            server_random,
            alpn,
            verified_chain: Vec::new(),
        })
    }

    /// Whether that was the last of the handshake.
    pub(super) fn read(
        &mut self,
        record: TlsRecord<'_>,
        write: &mut Option<RecordLayer>,
        out: &mut Vec<u8>,
    ) -> Result<bool, TlsError> {
        match std::mem::replace(&mut self.state, State::Failed) {
            State::ChangeCipherSpec(keys) => {
                let switched = is_ccs(&record);
                if plain_data(record, true)?.is_some() {
                    return Err(TlsError::UnexpectedMessage);
                }
                self.state = if switched {
                    State::Finished(keys)
                } else {
                    State::ChangeCipherSpec(keys)
                };
            }
            State::Finished(keys) => self.on_finished(record, keys, write, out)?,
            state => {
                self.state = state;
                if let Some(data) = plain_data(record, false)? {
                    self.reader.feed(data)?;
                    self.advance(write, out)?;
                }
            }
        }
        Ok(matches!(self.state, State::Done(_)))
    }

    /// Takes the messages that are whole. Behind one that ends a flight none is accepted.
    pub(super) fn advance(
        &mut self,
        write: &mut Option<RecordLayer>,
        out: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        while let Some(message) = self.reader.next_message(self.accepts())? {
            self.add(&message);
            self.state = match std::mem::replace(&mut self.state, State::Failed) {
                State::Certificate(cfg) => {
                    let certificates = CertificateList::tls12(&message.body)?;
                    let chain = server_certificate(&cfg, certificates)?;
                    State::ServerKeyExchange(cfg, chain)
                }
                State::ServerKeyExchange(cfg, chain) => {
                    let leaf = chain.first().ok_or(TlsError::Internal)?;
                    let agreed = self.agree(leaf, &message.body)?;
                    if cfg.roots.is_some() {
                        self.verified_chain = chain;
                    }
                    State::ServerHelloDone(cfg, agreed, None)
                }
                State::ServerHelloDone(cfg, agreed, None)
                    if message.msg_type == HandshakeType::CertificateRequest =>
                {
                    let request = tls12::parse_certificate_request(&message.body)?;
                    State::ServerHelloDone(cfg, agreed, Some(request))
                }
                State::ServerHelloDone(cfg, agreed, request) => {
                    self.send_client_flight(&cfg, &agreed, request.as_ref(), write, out)?
                }
                State::ClientKeyExchange(exchange) => {
                    let public = tls12::parse_client_key_exchange(&message.body)?;
                    let secret = exchange
                        .shared_secret(&public)
                        .ok_or(TlsError::IllegalParameter)?;
                    let master = self.master_secret(&secret);
                    let (read, write) = self.record_keys(&master)?;
                    State::ChangeCipherSpec(Keys {
                        master,
                        read,
                        write: Some(write),
                    })
                }
                _ => return Err(TlsError::UnexpectedMessage),
            };
        }
        Ok(())
    }

    fn accepts(&self) -> &'static [HandshakeType] {
        match &self.state {
            State::Certificate(_) => &[HandshakeType::Certificate],
            State::ServerKeyExchange(..) => &[HandshakeType::ServerKeyExchange],
            State::ServerHelloDone(_, _, None) => &[
                HandshakeType::CertificateRequest,
                HandshakeType::ServerHelloDone,
            ],
            State::ServerHelloDone(..) => &[HandshakeType::ServerHelloDone],
            State::ClientKeyExchange(_) => &[HandshakeType::ClientKeyExchange],
            State::ChangeCipherSpec(_) | State::Finished(_) | State::Done(_) | State::Failed => &[],
        }
    }

    /// Checks the ServerKeyExchange in `body`, which the key of `leaf` signs, and agrees on a
    /// secret with it.
    fn agree(&self, leaf: &X509, body: &[u8]) -> Result<Agreed, TlsError> {
        let (group, peer, params, scheme, signature) = tls12::parse_server_key_exchange(body)?;
        if !tls12::group_supported(group)
            || KeyType::of(scheme) != Some(self.suite.key_type)
            || !CLIENT_SIGNATURE_SCHEMES.contains(&scheme)
        {
            return Err(TlsError::IllegalParameter);
        }
        let signed = tls12::ske_signed_content(&self.client_random, &self.server_random, &params);
        leaf.verify_tls_signature(scheme, &signed, &signature)?;
        let (public, secret) = respond(group, &peer)?;
        Ok(Agreed { public, secret })
    }

    /// A server that asked for a certificate this side has none for gets an empty one, as RFC 5246
    /// says.
    fn send_client_flight(
        &mut self,
        cfg: &ClientConfig,
        agreed: &Agreed,
        request: Option<&CertificateRequest12>,
        write: &mut Option<RecordLayer>,
        out: &mut Vec<u8>,
    ) -> Result<State, TlsError> {
        let own = cfg.client_cert.as_ref();
        let own = own.filter(|own| request.is_some_and(|asked| asked.accepts(own.sign_scheme)));
        let mut flight = Vec::new();
        if request.is_some() {
            let chain = own.map_or(&[][..], |own| own.chain.as_slice());
            let certificate = tls12::certificate(chain);
            self.send(HandshakeType::Certificate, certificate, &mut flight);
        }
        let exchange = tls12::client_key_exchange(&agreed.public);
        self.send(HandshakeType::ClientKeyExchange, exchange, &mut flight);
        let master = self.master_secret(&agreed.secret);
        if let Some(own) = own {
            let signed = self.signed.take().ok_or(TlsError::Internal)?;
            let verify = CertificateVerify {
                algorithm: own.sign_scheme,
                signature: (own.sign)(&signed),
            };
            self.send(
                HandshakeType::CertificateVerify,
                verify.encode(),
                &mut flight,
            );
        }
        seal(&mut None, ContentType::Handshake, &flight, out)?;
        let (write_key, read) = self.record_keys(&master)?;
        self.send_finished(&master, write_key, write, out)?;
        Ok(State::ChangeCipherSpec(Keys {
            master,
            read,
            write: None,
        }))
    }

    /// The peer has switched keys, so every record here is protected, alerts included.
    fn on_finished(
        &mut self,
        record: TlsRecord<'_>,
        mut keys: Keys,
        write: &mut Option<RecordLayer>,
        out: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        if record.version != LEGACY_VERSION {
            return Err(TlsError::Decrypt);
        }
        match record.content_type {
            ContentType::Handshake => {}
            ContentType::Alert => {
                if let Some(error) = alert_error(keys.read.open(record)?) {
                    return Err(error);
                }
                self.state = State::Finished(keys);
                return Ok(());
            }
            _ => return Err(TlsError::UnexpectedMessage),
        }
        let message = parse_exact_handshake(keys.read.open(record)?)?;
        message.verify_finished(&self.verify_data(&keys.master, !self.is_client))?;
        self.add(&message);
        if let Some(write_key) = keys.write {
            self.send_finished(&keys.master, write_key, write, out)?;
        }
        self.state = State::Done(keys.read);
        Ok(())
    }

    /// Switches to `write_key` and ends this side's messages.
    fn send_finished(
        &mut self,
        master: &[u8],
        write_key: Tls12RecordCrypto,
        write: &mut Option<RecordLayer>,
        out: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        out.extend_from_slice(&CHANGE_CIPHER_SPEC);
        *write = Some(RecordLayer::Tls12(write_key));
        let verify_data = self.verify_data(master, self.is_client);
        let mut finished = Vec::new();
        self.send(HandshakeType::Finished, verify_data, &mut finished);
        seal(write, ContentType::Handshake, &finished, out)
    }

    /// Appends this side's next message to `flight`.
    fn send(&mut self, kind: HandshakeType, body: Vec<u8>, flight: &mut Vec<u8>) {
        let message = HandshakeMsg::new(kind, body);
        self.add(&message);
        message.encode_into(flight);
    }

    fn add(&mut self, message: &HandshakeMsg) {
        self.transcript.add(message);
        if let Some(signed) = &mut self.signed {
            message.encode_into(signed);
        }
    }

    fn verify_data(&self, master: &[u8], of_client: bool) -> Vec<u8> {
        let label = if of_client {
            "client finished"
        } else {
            "server finished"
        };
        tls12::finished_verify_data(self.suite.hash, master, label, &self.transcript.hash())
    }

    /// The transcript ends at ClientKeyExchange, as RFC 7627 asks.
    fn master_secret(&self, agreed: &[u8]) -> Zeroizing<Vec<u8>> {
        let (hash, session_hash) = (self.suite.hash, self.transcript.hash());
        Zeroizing::new(tls12::extended_master_secret(hash, agreed, &session_hash))
    }

    /// The client's and the server's.
    fn record_keys(
        &self,
        master: &[u8],
    ) -> Result<(Tls12RecordCrypto, Tls12RecordCrypto), TlsError> {
        let suite = &self.suite;
        let keys = tls12::key_material(suite, master, &self.client_random, &self.server_random);
        Ok((
            Tls12RecordCrypto::new(suite.aead, keys.client_key, keys.client_iv)?,
            Tls12RecordCrypto::new(suite.aead, keys.server_key, keys.server_iv)?,
        ))
    }

    pub(super) fn into_connection(self, write: RecordLayer) -> Result<TlsConnection, TlsError> {
        let State::Done(read) = self.state else {
            return Err(TlsError::Internal);
        };
        Ok(TlsConnection::new(
            self.is_client,
            RecordLayer::Tls12(read),
            write,
            None,
            Outcome {
                alpn: self.alpn,
                verified_chain: self.verified_chain,
                ..Outcome::default()
            },
        ))
    }
}

/// Whether a renegotiation_info extension names no connection before this one. `Decode` when it is
/// malformed; `HandshakeFailure` when it names one, since this side never renegotiates.
fn check_renegotiation_info(extension: &Extension) -> Result<(), TlsError> {
    let mut reader = Reader::new(&extension.data);
    let renegotiated_connection = reader.vec8()?;
    if !reader.is_empty() {
        return Err(TlsError::Decode);
    }
    if !renegotiated_connection.is_empty() {
        return Err(TlsError::HandshakeFailure);
    }
    Ok(())
}

/// A server may confirm the sent name with an empty server_name extension (RFC 6066), as many
/// load balancers do. A point format list is fine if it contains uncompressed. An offered extension
/// that cannot appear in a 1.2 ServerHello is `IllegalParameter`. Accepting a suite or extension
/// this side did not offer would allow a downgrade. Returns the server's ALPN choice.
fn validate_server_hello(
    cfg: &ClientConfig,
    hello: &ClientHello,
    reply: &ServerHello,
) -> Result<Option<Vec<u8>>, TlsError> {
    if reply.legacy_version != TLS12 {
        return Err(TlsError::ProtocolVersion);
    }
    if !tls12::client_suites().contains(&reply.cipher_suite) {
        return Err(TlsError::IllegalParameter);
    }
    for extension in &reply.extensions {
        if hello.ext(extension.ext_type).is_none() {
            return Err(TlsError::UnsupportedExtension);
        }
        match extension.ext_type {
            tls12::EXT_EXTENDED_MASTER_SECRET | EXT_SERVER_NAME => {
                if !extension.data.is_empty() {
                    return Err(TlsError::Decode);
                }
            }
            tls12::EXT_RENEGOTIATION_INFO => check_renegotiation_info(extension)?,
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
    if reply.ext(tls12::EXT_EXTENDED_MASTER_SECRET).is_none()
        || reply.ext(tls12::EXT_RENEGOTIATION_INFO).is_none()
    {
        return Err(TlsError::HandshakeFailure);
    }
    reply
        .ext(EXT_ALPN)
        .map(|extension| extension.selected_alpn(&cfg.alpn))
        .transpose()
}

/// The compression list need only contain null, which RFC 5246 requires and the server picks.
/// Renegotiation info on a first connection may come as an empty extension or the SCSV (RFC 5746).
/// A point format list without uncompressed is refused, as RFC 8422 requires. Without extended
/// master secret or renegotiation info nothing here is acceptable. The client must offer the scheme
/// this side's certificate signs with.
fn validate_client_hello(hello: &ClientHello, sign_scheme: u16) -> Result<(), TlsError> {
    if !hello.compression_methods.contains(&0) {
        return Err(TlsError::IllegalParameter);
    }
    let secure_renegotiation = match hello.ext(tls12::EXT_RENEGOTIATION_INFO) {
        Some(extension) => {
            check_renegotiation_info(extension)?;
            true
        }
        None => hello
            .cipher_suites
            .contains(&tls12::TLS_EMPTY_RENEGOTIATION_INFO_SCSV),
    };
    if !secure_renegotiation
        || !hello
            .ext(tls12::EXT_EXTENDED_MASTER_SECRET)
            .is_some_and(|extension| extension.data.is_empty())
    {
        return Err(TlsError::HandshakeFailure);
    }
    if hello
        .ext(tls12::EXT_EC_POINT_FORMATS)
        .and_then(Extension::as_ec_point_formats)
        .is_some_and(|formats| !formats.contains(&tls12::EC_POINT_FORMAT_UNCOMPRESSED))
    {
        return Err(TlsError::IllegalParameter);
    }
    if !hello.offers_signature_scheme(sign_scheme) {
        return Err(TlsError::HandshakeFailure);
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/conn/tls12.rs"]
mod tests;
