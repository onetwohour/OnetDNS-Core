//! The handshake over records, without I/O. The first hellos settle the version, and then the
//! engine runs TLS 1.3 and [`Tls12`] the version before it.

use std::sync::Arc;

use super::io::{
    fatal_alert, plain_data, protected_data, record_crypto, seal, RecordLayer, CHANGE_CIPHER_SPEC,
};
use super::tls12::{marks_downgrade, Tls12};
use super::{Tls13Traffic, TlsConnection};
use crate::aead::RecordCrypto;
use crate::config::{ClientConfig, ServerConfig};
use crate::engine::{self, Level, Output, SecretPair};
use crate::handshake::{HandshakeMsg, HandshakeReader};
use crate::msg::consts::{EXT_SUPPORTED_VERSIONS, TLS12, TLS13};
use crate::msg::{ClientHello, Extension, ServerHello, HRR_RANDOM};
use crate::record::{ContentType, TlsRecord};
use crate::TlsError;

/// A handshake that takes the peer's records and leaves this side's in the caller's buffer.
pub struct TlsHandshake {
    stage: Stage,
    /// None while this side sends plaintext.
    write: Option<RecordLayer>,
}

enum Stage {
    /// Waiting for the peer's first hello.
    Hello(engine::Handshake, HandshakeReader),
    Tls13(Tls13),
    Tls12(Box<Tls12>),
    Over,
}

struct Tls13 {
    engine: engine::Handshake,
    /// None while the peer sends plaintext.
    read: Option<RecordCrypto>,
    application: Option<SecretPair>,
    /// The ChangeCipherSpec that makes middleboxes take this for TLS 1.2 is still to go out: from a
    /// client before its second flight, from a server after its first message.
    ccs: bool,
}

impl TlsHandshake {
    /// Leaves the first hello in `out`. Internal when the configuration does not fit the wire.
    pub fn client(cfg: ClientConfig, out: &mut Vec<u8>) -> Result<Self, TlsError> {
        let mut engine = engine::Handshake::client(cfg, None)?;
        for output in engine.take_output() {
            if let Output::Send(_, data) = output {
                seal(&mut None, ContentType::Handshake, &data, out)?;
            }
        }
        Ok(Self::new(engine))
    }

    /// Internal when the configuration does not fit the wire.
    pub fn server(cfg: Arc<ServerConfig>) -> Result<Self, TlsError> {
        engine::Handshake::server(cfg, None).map(Self::new)
    }

    fn new(engine: engine::Handshake) -> Self {
        Self {
            stage: Stage::Hello(engine, HandshakeReader::new()),
            write: None,
        }
    }

    /// Takes the next record from the peer and appends what answers it to `out`, which the caller
    /// sends whatever this returns: the last flight with the connection, or the alert with an
    /// error, after which nothing more may be read.
    pub fn read(
        &mut self,
        record: TlsRecord<'_>,
        out: &mut Vec<u8>,
    ) -> Result<Option<TlsConnection>, TlsError> {
        let result = self.advance(record, out);
        if let Err(error) = &result {
            self.fail(error, out);
        }
        result
    }

    /// `read` for bytes the caller could not take for a record.
    pub fn fail(&mut self, error: &TlsError, out: &mut Vec<u8>) {
        if let Some(alert) = fatal_alert(error) {
            let _ = seal(&mut self.write, ContentType::Alert, &alert, out);
        }
    }

    fn advance(
        &mut self,
        record: TlsRecord<'_>,
        out: &mut Vec<u8>,
    ) -> Result<Option<TlsConnection>, TlsError> {
        let done = match &mut self.stage {
            Stage::Hello(..) => {
                self.on_hello(record, out)?;
                false
            }
            Stage::Tls13(tls13) => tls13.read(record, &mut self.write, out)?,
            Stage::Tls12(tls12) => tls12.read(record, &mut self.write, out)?,
            Stage::Over => return Err(TlsError::UnexpectedMessage),
        };
        if !done {
            return Ok(None);
        }
        let write = self.write.take().ok_or(TlsError::Internal)?;
        match std::mem::replace(&mut self.stage, Stage::Over) {
            Stage::Tls13(tls13) => tls13.into_connection(write).map(Some),
            Stage::Tls12(tls12) => tls12.into_connection(write).map(Some),
            Stage::Hello(..) | Stage::Over => Err(TlsError::Internal),
        }
    }

    fn on_hello(&mut self, record: TlsRecord<'_>, out: &mut Vec<u8>) -> Result<(), TlsError> {
        let Stage::Hello(engine, mut reader) = std::mem::replace(&mut self.stage, Stage::Over)
        else {
            return Err(TlsError::Internal);
        };
        // RFC 8446 lets a ChangeCipherSpec come only once a ClientHello went by.
        if let Some(data) = plain_data(record, engine.is_client())? {
            reader.feed(data)?;
        }
        self.stage = match reader.next_message(engine.accepts())? {
            Some(message) if engine.is_client() => {
                self.on_server_hello(engine, reader, &message, out)?
            }
            Some(message) => self.on_client_hello(engine, &reader, &message, out)?,
            None => Stage::Hello(engine, reader),
        };
        Ok(())
    }

    /// Nothing may follow a TLS 1.3 hello before this side has the keys, while a TLS 1.2 server
    /// sends its whole flight at once.
    fn on_server_hello(
        &mut self,
        mut engine: engine::Handshake,
        reader: HandshakeReader,
        message: &HandshakeMsg,
        out: &mut Vec<u8>,
    ) -> Result<Stage, TlsError> {
        let hello = ServerHello::from_handshake(message)?;
        if !chooses_tls13(&hello) {
            let (cfg, offered, sent) = engine.into_client_offer()?;
            if !cfg.key_exchange.allows_classical() {
                return Err(TlsError::ProtocolVersion);
            }
            if marks_downgrade(&hello.random) {
                return Err(TlsError::IllegalParameter);
            }
            let mut tls12 = Tls12::client(cfg, &offered, &sent, &hello, message, reader)?;
            tls12.advance(&mut self.write, out)?;
            return Ok(Stage::Tls12(Box::new(tls12)));
        }
        if reader.has_pending() {
            return Err(TlsError::UnexpectedMessage);
        }
        engine.on_server_hello(message, &hello)?;
        self.start_tls13(engine, true, out)
    }

    fn on_client_hello(
        &mut self,
        mut engine: engine::Handshake,
        reader: &HandshakeReader,
        message: &HandshakeMsg,
        out: &mut Vec<u8>,
    ) -> Result<Stage, TlsError> {
        if reader.has_pending() {
            return Err(TlsError::UnexpectedMessage);
        }
        let hello = ClientHello::from_handshake(message)?;
        if !hello.offers_version(TLS13)? {
            let cfg = engine.into_server_config()?;
            if cfg.client_ca.is_some()
                || !cfg.key_exchange.allows_classical()
                || !hello.offers_version(TLS12)?
            {
                return Err(TlsError::ProtocolVersion);
            }
            let tls12 = Tls12::server(&cfg, message, &hello, out)?;
            return Ok(Stage::Tls12(Box::new(tls12)));
        }
        let ccs = !hello.session_id.is_empty();
        engine.on_client_hello(message, hello)?;
        self.start_tls13(engine, ccs, out)
    }

    fn start_tls13(
        &mut self,
        engine: engine::Handshake,
        ccs: bool,
        out: &mut Vec<u8>,
    ) -> Result<Stage, TlsError> {
        let mut tls13 = Tls13 {
            engine,
            read: None,
            application: None,
            ccs,
        };
        tls13.flush(&mut self.write, out)?;
        Ok(Stage::Tls13(tls13))
    }
}

/// Whether TLS 1.3 goes on from this hello. A HelloRetryRequest exists only there.
fn chooses_tls13(hello: &ServerHello) -> bool {
    hello.random == HRR_RANDOM
        || hello
            .ext(EXT_SUPPORTED_VERSIONS)
            .and_then(Extension::as_supported_versions_server)
            == Some(TLS13)
}

impl Tls13 {
    /// Whether that was the last of the handshake.
    fn read(
        &mut self,
        record: TlsRecord<'_>,
        write: &mut Option<RecordLayer>,
        out: &mut Vec<u8>,
    ) -> Result<bool, TlsError> {
        let data = match &mut self.read {
            Some(read) => protected_data(record, read)?,
            None => plain_data(record, true)?,
        };
        if let Some(data) = data {
            self.engine.provide(self.engine.receive_level(), data)?;
            if self.engine.has_unconsumed_input() {
                return Err(TlsError::UnexpectedMessage);
            }
            self.flush(write, out)?;
        }
        Ok(self.engine.is_complete())
    }

    /// Seals what the engine sends, and changes keys where it says to.
    fn flush(
        &mut self,
        write: &mut Option<RecordLayer>,
        out: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        let is_client = self.engine.is_client();
        for output in self.engine.take_output() {
            match output {
                Output::Send(_, data) => {
                    let ccs = std::mem::take(&mut self.ccs);
                    if ccs && is_client {
                        out.extend_from_slice(&CHANGE_CIPHER_SPEC);
                    }
                    seal(write, ContentType::Handshake, &data, out)?;
                    if ccs && !is_client {
                        out.extend_from_slice(&CHANGE_CIPHER_SPEC);
                    }
                }
                Output::Secrets(secrets) => {
                    let (own, peer) = if is_client {
                        (&secrets.client, &secrets.server)
                    } else {
                        (&secrets.server, &secrets.client)
                    };
                    *write = Some(RecordLayer::Tls13(record_crypto(own)?));
                    if secrets.level == Level::Application {
                        self.application = Some(secrets);
                    } else {
                        self.read = Some(record_crypto(peer)?);
                    }
                }
            }
        }
        Ok(())
    }

    fn into_connection(self, write: RecordLayer) -> Result<TlsConnection, TlsError> {
        let SecretPair { client, server, .. } = self.application.ok_or(TlsError::Internal)?;
        let is_client = self.engine.is_client();
        let (own, peer) = if is_client {
            (client, server)
        } else {
            (server, client)
        };
        Ok(TlsConnection::new(
            is_client,
            RecordLayer::Tls13(record_crypto(&peer)?),
            write,
            Some(Tls13Traffic {
                read: peer,
                write: own,
                write_updates: 0,
            }),
            self.engine.into_outcome(),
        ))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/handshake.rs"]
mod tests;
