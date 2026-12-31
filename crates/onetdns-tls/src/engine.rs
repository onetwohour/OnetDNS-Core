mod client;
mod server;
#[cfg(test)]
#[path = "../tests/unit/engine/testing.rs"]
mod testing;

use std::fmt;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::config::{
    client_config_wire_is_valid, server_config_wire_is_valid, ClientConfig, ServerConfig,
};
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::keyschedule::{finished_key, finished_verify_data, KeySchedule, Transcript};
use crate::msg::{ClientHello, ServerHello};
use crate::session::{ClientResumption, TlsSession};
use crate::x509::X509;
use crate::TlsError;
use client::Client;
use server::Server;

pub const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
/// Over records, `Initial` is plaintext.
pub enum Level {
    Initial,
    Handshake,
    Application,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Secret {
    pub suite: u16,
    pub secret: Vec<u8>,
}

/// Leaves the secret out, so no log line or panic message carries it.
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretPair {
    pub level: Level,
    pub client: Secret,
    pub server: Secret,
}

impl SecretPair {
    fn new(level: Level, suite: u16, client: Vec<u8>, server: Vec<u8>) -> Self {
        let secret = |secret| Secret { suite, secret };
        Self {
            level,
            client: secret(client),
            server: secret(server),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Output {
    Send(Level, Vec<u8>),
    Secrets(SecretPair),
}

pub struct Handshake {
    side: Side,
    common: Common,
    reader: HandshakeReader,
    /// Bytes came behind a message that ends its flight; no key opens them.
    stranded_input: bool,
}

enum Side {
    Client(Box<Client>),
    Server(Box<Server>),
}

struct Common {
    receive_level: Level,
    output: Vec<Output>,
    early_secret: Option<Secret>,
    early_accepted: bool,
    alpn: Option<Vec<u8>>,
    peer_transport_params: Option<Vec<u8>>,
    resumed: bool,
}

impl Common {
    fn new() -> Self {
        Self {
            receive_level: Level::Initial,
            output: Vec::new(),
            early_secret: None,
            early_accepted: false,
            alpn: None,
            peer_transport_params: None,
            resumed: false,
        }
    }

    fn send(&mut self, level: Level, message: &HandshakeMsg) {
        match self.output.last_mut() {
            Some(Output::Send(last, data)) if *last == level => message.encode_into(data),
            _ => self.output.push(Output::Send(level, message.encode())),
        }
    }

    fn retained_payload_bytes(&self) -> usize {
        let output = self.output.iter().map(|output| match output {
            Output::Send(_, data) => data.capacity(),
            Output::Secrets(pair) => pair.client.secret.capacity() + pair.server.secret.capacity(),
        });
        self.output.capacity() * size_of::<Output>()
            + output.sum::<usize>()
            + self
                .early_secret
                .as_ref()
                .map_or(0, |early| early.secret.capacity())
            + self.alpn.as_ref().map_or(0, Vec::capacity)
            + self.peer_transport_params.as_ref().map_or(0, Vec::capacity)
    }
}

struct Keys {
    suite: u16,
    schedule: KeySchedule,
    transcript: Transcript,
    handshake: SecretPair,
}

impl Keys {
    fn new(
        suite: u16,
        mut schedule: KeySchedule,
        transcript: Transcript,
        exchanged: &[u8],
        common: &mut Common,
    ) -> Self {
        schedule.enter_handshake(exchanged);
        let hash = transcript.hash();
        let handshake = SecretPair::new(
            Level::Handshake,
            suite,
            schedule.client_handshake_traffic_secret(&hash),
            schedule.server_handshake_traffic_secret(&hash),
        );
        common.output.push(Output::Secrets(handshake.clone()));
        common.receive_level = Level::Handshake;
        Self {
            suite,
            schedule,
            transcript,
            handshake,
        }
    }

    fn send(&mut self, message: &HandshakeMsg, common: &mut Common) {
        common.send(Level::Handshake, message);
        self.transcript.add(message);
    }

    fn verify_data(&self, secret: &Secret) -> Vec<u8> {
        let hash = self.schedule.hash();
        let key = Zeroizing::new(finished_key(hash, &secret.secret));
        finished_verify_data(hash, &key, &self.transcript.hash())
    }

    fn application_secrets(&mut self) -> SecretPair {
        self.schedule.enter_master();
        let hash = self.transcript.hash();
        SecretPair::new(
            Level::Application,
            self.suite,
            self.schedule.client_application_traffic_secret(&hash),
            self.schedule.server_application_traffic_secret(&hash),
        )
    }

    fn retained_payload_bytes(&self) -> usize {
        self.schedule.retained_payload_bytes()
            + self.handshake.client.secret.capacity()
            + self.handshake.server.secret.capacity()
    }
}

#[derive(Default)]
pub(crate) struct Outcome {
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) resumed: bool,
    pub(crate) client_auth_identity: Option<String>,
    pub(crate) verified_chain: Vec<X509>,
    pub(crate) resumption: Option<ClientResumption>,
}

impl Handshake {
    /// `transport_params` are QUIC's; without them the handshake is over records.
    pub fn client(cfg: ClientConfig, transport_params: Option<Vec<u8>>) -> Result<Self, TlsError> {
        if !client_config_wire_is_valid(&cfg) || !fits_an_extension(transport_params.as_deref()) {
            return Err(TlsError::Internal);
        }
        let mut common = Common::new();
        let client = Client::new(cfg, transport_params, &mut common)?;
        Ok(Self::new(Side::Client(Box::new(client)), common))
    }

    pub fn server(
        cfg: Arc<ServerConfig>,
        transport_params: Option<Vec<u8>>,
    ) -> Result<Self, TlsError> {
        if !server_config_wire_is_valid(&cfg) || !fits_an_extension(transport_params.as_deref()) {
            return Err(TlsError::Internal);
        }
        let server = Box::new(Server::new(cfg, transport_params));
        Ok(Self::new(Side::Server(server), Common::new()))
    }

    fn new(side: Side, common: Common) -> Self {
        Self {
            side,
            common,
            reader: HandshakeReader::new(),
            stranded_input: false,
        }
    }

    /// RFC 9001 makes unread bytes here a PROTOCOL_VIOLATION, RFC 8446 unexpected_message.
    pub fn provide(&mut self, level: Level, data: &[u8]) -> Result<(), TlsError> {
        if self.stranded_input || level != self.receive_level() {
            return Err(TlsError::UnexpectedMessage);
        }
        self.reader.feed(data)?;
        while let Some(message) = self.reader.next_message(self.accepts())? {
            match &mut self.side {
                Side::Client(client) => client.on_message(&message, &mut self.common)?,
                Side::Server(server) => server.on_message(&message, &mut self.common)?,
            }
            if level == Level::Initial || level != self.receive_level() {
                self.stranded_input = self.reader.has_pending();
                break;
            }
        }
        Ok(())
    }

    pub fn has_unconsumed_input(&self) -> bool {
        self.stranded_input
    }

    pub(crate) fn is_client(&self) -> bool {
        matches!(self.side, Side::Client(_))
    }

    pub(crate) fn accepts(&self) -> &'static [HandshakeType] {
        match &self.side {
            Side::Client(client) => client.accepts(),
            Side::Server(server) => server.accepts(),
        }
    }

    pub(crate) fn on_client_hello(
        &mut self,
        message: &HandshakeMsg,
        hello: ClientHello,
    ) -> Result<(), TlsError> {
        match &mut self.side {
            Side::Server(server) => server.on_client_hello(message, hello, &mut self.common),
            Side::Client(_) => Err(TlsError::Internal),
        }
    }

    pub(crate) fn on_server_hello(
        &mut self,
        message: &HandshakeMsg,
        hello: &ServerHello,
    ) -> Result<(), TlsError> {
        match &mut self.side {
            Side::Client(client) => client.on_server_hello(message, hello, &mut self.common),
            Side::Server(_) => Err(TlsError::Internal),
        }
    }

    pub(crate) fn into_client_offer(
        self,
    ) -> Result<(ClientConfig, ClientHello, HandshakeMsg), TlsError> {
        match self.side {
            Side::Client(client) => client.into_offer(),
            Side::Server(_) => Err(TlsError::Internal),
        }
    }

    pub(crate) fn into_server_config(self) -> Result<Arc<ServerConfig>, TlsError> {
        match self.side {
            Side::Server(server) => Ok(server.into_config()),
            Side::Client(_) => Err(TlsError::Internal),
        }
    }

    pub(crate) fn into_outcome(self) -> Outcome {
        let outcome = Outcome {
            alpn: self.common.alpn,
            resumed: self.common.resumed,
            ..Outcome::default()
        };
        match self.side {
            Side::Client(client) => {
                let (verified_chain, resumption) = client.into_parts();
                Outcome {
                    verified_chain,
                    resumption,
                    ..outcome
                }
            }
            Side::Server(server) => Outcome {
                client_auth_identity: server.client_identity().map(str::to_string),
                ..outcome
            },
        }
    }

    pub fn receive_level(&self) -> Level {
        self.common.receive_level
    }

    pub fn is_complete(&self) -> bool {
        self.common.receive_level == Level::Application
    }

    pub fn take_output(&mut self) -> Vec<Output> {
        std::mem::take(&mut self.common.output)
    }

    pub fn take_early_secret(&mut self) -> Option<Secret> {
        self.common.early_secret.take()
    }

    pub fn early_data_accepted(&self) -> bool {
        self.common.early_accepted
    }

    pub fn is_resumed(&self) -> bool {
        self.common.resumed
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.common.alpn.as_deref()
    }

    pub fn peer_transport_params(&self) -> Option<&[u8]> {
        self.common.peer_transport_params.as_deref()
    }

    pub fn client_auth_identity(&self) -> Option<&str> {
        match &self.side {
            Side::Client(_) => None,
            Side::Server(server) => server.client_identity(),
        }
    }

    /// Take the leaf's issuer from here, not from the chain the server sent.
    pub fn verified_chain(&self) -> &[X509] {
        match &self.side {
            Side::Client(client) => client.verified_chain(),
            Side::Server(_) => &[],
        }
    }

    pub fn take_session(&mut self) -> Option<TlsSession> {
        let Side::Client(client) = &mut self.side else {
            return None;
        };
        client.resumption()?.take_session(
            self.common.alpn.as_deref(),
            self.common
                .peer_transport_params
                .as_deref()
                .unwrap_or_default(),
        )
    }

    pub fn retained_payload_bytes(&self) -> usize {
        match &self.side {
            Side::Client(_) => 0,
            Side::Server(server) => {
                size_of::<Server>()
                    + server.retained_payload_bytes()
                    + self.common.retained_payload_bytes()
                    + self.reader.retained_payload_bytes()
            }
        }
    }
}

fn fits_an_extension(data: Option<&[u8]>) -> bool {
    data.is_none_or(|data| data.len() <= usize::from(u16::MAX))
}

/// Covers the hello but for its list of binders, the last `binders_len` bytes.
fn psk_binder(
    schedule: &KeySchedule,
    mut transcript: Transcript,
    hello: &HandshakeMsg,
    binders_len: usize,
) -> Result<Vec<u8>, TlsError> {
    let covered = hello.body.len().checked_sub(binders_len);
    let covered = covered.ok_or(TlsError::Internal)?;
    transcript.update(&hello.header());
    transcript.update(&hello.body[..covered]);
    Ok(schedule.psk_binder(&transcript.hash()))
}

#[cfg(test)]
#[path = "../tests/unit/engine.rs"]
mod tests;
