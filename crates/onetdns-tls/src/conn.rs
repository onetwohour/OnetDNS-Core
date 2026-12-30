//! TLS over records, for TCP: 1.3, and 1.2 for peers without it.

mod handshake;
mod io;
mod stream;
#[cfg(test)]
#[path = "../tests/unit/conn/testing.rs"]
mod testing;
mod tls12;

pub use handshake::TlsHandshake;
pub use stream::TlsStream;

use std::io::{Read, Write};
use std::sync::Arc;

use crate::config::{ClientConfig, ServerConfig};
use crate::engine::{Outcome, Secret};
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::keyschedule::{suite_params, traffic_update};
use crate::msg::consts::*;
use crate::msg::NewSessionTicket;
use crate::record::{ContentType, TlsRecord, MAX_FRAGMENT};
use crate::session::TlsSession;
use crate::x509::X509;
use crate::TlsError;
use io::{alert_error, fatal_alert, read_record, record_crypto, tls13_alert_error, RecordLayer};

/// What a handshake runs over, as a trait object so the binary holds one copy of each handshake.
pub trait ReadWrite: Read + Write {}

impl<T: Read + Write> ReadWrite for T {}

/// A failure tells the peer with a fatal alert under the write protection of that moment.
/// `Internal` when the configuration does not fit the wire, and then nothing is sent.
pub fn client_handshake(
    s: &mut dyn ReadWrite,
    cfg: ClientConfig,
) -> Result<TlsConnection, TlsError> {
    let mut out = Vec::new();
    let handshake = TlsHandshake::client(cfg, &mut out)?;
    run(s, handshake, out)
}

/// Fails as `client_handshake` does.
pub fn server_handshake(
    s: &mut dyn ReadWrite,
    cfg: Arc<ServerConfig>,
) -> Result<TlsConnection, TlsError> {
    run(s, TlsHandshake::server(cfg)?, Vec::new())
}

/// `out` holds what this side sends before it reads.
fn run(
    s: &mut dyn ReadWrite,
    mut handshake: TlsHandshake,
    mut out: Vec<u8>,
) -> Result<TlsConnection, TlsError> {
    loop {
        s.write_all(&out)?;
        out.clear();
        let step = read_record(s)
            .inspect_err(|error| handshake.fail(error, &mut out))
            .and_then(|record| handshake.read(record, &mut out));
        match step {
            Ok(None) => {}
            Ok(Some(connection)) => {
                s.write_all(&out)?;
                return Ok(connection);
            }
            Err(error) => {
                let _ = s.write_all(&out);
                return Err(error);
            }
        }
    }
}

const MAX_TLS13_KEY_UPDATES: u64 = (1u64 << 48) - 1;

pub struct TlsConnection {
    read: RecordLayer,
    write: RecordLayer,

    /// Checks the direction of post-handshake messages.
    is_client: bool,

    /// What KeyUpdate needs. None on TLS 1.2, which has no such message.
    traffic: Option<Tls13Traffic>,

    /// Post-handshake message fragments spanning records.
    post_handshake: HandshakeReader,

    outcome: Outcome,

    /// A requested KeyUpdate was answered since the last application data. RFC 8446 lets one answer
    /// cover every request that came while this side sent nothing.
    answered_key_update: bool,

    /// Set after a fatal alert was sent or received, or a record was only partly written. RFC 8446
    /// allows nothing more on such a connection, and after a partial record the peer cannot parse
    /// anything, so reads, writes and close_notify all fail with this reason.
    failed: Option<TlsError>,
}

/// The application secrets of each direction.
struct Tls13Traffic {
    read: Secret,
    write: Secret,
    write_updates: u64,
}

/// The secret a KeyUpdate replaces `secret` with, and the record protection under it.
fn updated(secret: &Secret) -> Result<(Secret, RecordLayer), TlsError> {
    let (hash, _) = suite_params(secret.suite).ok_or(TlsError::Internal)?;
    let next = Secret {
        suite: secret.suite,
        secret: traffic_update(hash, &secret.secret),
    };
    let crypto = record_crypto(&next)?;
    Ok((next, RecordLayer::Tls13(crypto)))
}

impl TlsConnection {
    fn new(
        is_client: bool,
        read: RecordLayer,
        write: RecordLayer,
        traffic: Option<Tls13Traffic>,
        outcome: Outcome,
    ) -> Self {
        Self {
            read,
            write,
            is_client,
            traffic,
            post_handshake: HandshakeReader::new(),
            outcome,
            answered_key_update: false,
            failed: None,
        }
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.outcome.alpn.as_deref()
    }

    /// From the leaf to a root in this side's store; empty for a resumed or unverified connection.
    /// Take the leaf's issuer from here, not from the chain the peer sent.
    pub fn verified_chain(&self) -> &[X509] {
        &self.outcome.verified_chain
    }

    pub fn version(&self) -> u16 {
        if self.traffic.is_some() {
            TLS13
        } else {
            TLS12
        }
    }

    /// Some only when the client proved a certificate from the configured client CA.
    pub fn client_auth_identity(&self) -> Option<&str> {
        self.outcome.client_auth_identity.as_deref()
    }

    pub fn is_resumed(&self) -> bool {
        self.outcome.resumed
    }

    /// The session from the newest ticket the server sent since the last call.
    pub fn take_session(&mut self) -> Option<TlsSession> {
        let Outcome {
            resumption, alpn, ..
        } = &mut self.outcome;
        resumption.as_mut()?.take_session(alpn.as_deref(), &[])
    }

    fn update_read_key(&mut self) -> Result<(), TlsError> {
        let traffic = self.traffic.as_mut().ok_or(TlsError::Internal)?;
        (traffic.read, self.read) = updated(&traffic.read)?;
        Ok(())
    }

    fn can_update_write_key(&self) -> bool {
        self.traffic
            .as_ref()
            .is_some_and(|traffic| traffic.write_updates < MAX_TLS13_KEY_UPDATES)
    }

    /// A failed send may have written part of the record; the peer would read the next record as
    /// its rest and fail authentication, so the connection is marked failed.
    fn send_record<S: Write>(&mut self, s: &mut S, record: &[u8]) -> Result<(), TlsError> {
        s.write_all(record)
            .map_err(TlsError::from)
            .inspect_err(|error| self.failed = Some(error.clone()))
    }

    /// Moves to the next write key once the peer has been told.
    fn send_key_update<S: Write>(
        &mut self,
        s: &mut S,
        request_peer_update: bool,
    ) -> Result<(), TlsError> {
        if !self.can_update_write_key() {
            return Err(TlsError::SeqExhausted);
        }
        let body = vec![u8::from(request_peer_update)];
        let message = HandshakeMsg::new(HandshakeType::KeyUpdate, body).encode();
        let mut record = Vec::new();
        self.write
            .seal_into(ContentType::Handshake, &message, &mut record)?;
        self.send_record(s, &record)?;
        let traffic = self.traffic.as_mut().ok_or(TlsError::Internal)?;
        (traffic.write, self.write) = updated(&traffic.write)?;
        traffic.write_updates += 1;
        Ok(())
    }

    /// Keeps the last record before the AES-GCM and sequence limits for the KeyUpdate.
    fn ensure_write_key_capacity<S: Write>(&mut self, s: &mut S) -> Result<(), TlsError> {
        match &self.write {
            RecordLayer::Tls13(crypto) if crypto.needs_key_update() => {
                self.send_key_update(s, false)
            }
            _ => Ok(()),
        }
    }

    /// Fragments to the plaintext limit, which the peer enforces.
    pub fn write_app<S: Write>(&mut self, s: &mut S, data: &[u8]) -> Result<(), TlsError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let mut record = Vec::new();
        for chunk in data.chunks(MAX_FRAGMENT) {
            self.ensure_write_key_capacity(s)?;
            record.clear();
            self.write
                .seal_into(ContentType::ApplicationData, chunk, &mut record)?;
            self.send_record(s, &record)?;
        }
        Ok(())
    }

    /// RFC 8446 requires close_notify before closing the write side; otherwise the peer cannot tell
    /// the end from a truncation.
    pub fn send_close_notify<S: Write>(&mut self, s: &mut S) -> Result<(), TlsError> {
        const CLOSE_NOTIFY: [u8; 2] = [1, 0];
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let mut record = Vec::new();
        self.write
            .seal_into(ContentType::Alert, &CLOSE_NOTIFY, &mut record)?;
        self.send_record(s, &record)
    }

    /// For policy outside TLS verification, such as revocation. Sends certificate_unknown as a
    /// rejection inside the handshake would; closing TCP alone looks like a truncation to the peer.
    /// Later reads and writes fail with this reason.
    pub fn reject_peer_certificate<S: Write>(&mut self, s: &mut S) {
        if self.failed.is_none() {
            self.note_failure(s, &TlsError::CertificateUnknown);
        }
    }

    /// Also handles post-handshake messages. A failure caused by a received record sends a fatal
    /// alert and marks the connection failed; a fatal alert from the peer marks it failed without a
    /// reply.
    pub fn read_app<S: Read + Write>(&mut self, s: &mut S) -> Result<Vec<u8>, TlsError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = self.read_application_data(s);
        if let Err(error) = &result {
            self.note_failure(s, error);
        }
        result
    }

    /// `read_app` for one record the caller already read, so reading the socket does not need this
    /// connection while another thread writes through it. `None` when the record carried no
    /// application data. `s` only receives alerts and KeyUpdate answers.
    pub fn open_app_record<S: Write>(
        &mut self,
        rec: TlsRecord,
        s: &mut S,
    ) -> Result<Option<Vec<u8>>, TlsError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = self.open_record(rec, s);
        if let Err(error) = &result {
            self.note_failure(s, error);
        }
        result
    }

    /// For a received record the caller could not frame: sends the alert `read_app` would and
    /// returns the error.
    pub fn fail_read<S: Write>(&mut self, s: &mut S, error: TlsError) -> TlsError {
        self.note_failure(s, &error);
        error
    }

    /// Whether the alert goes out changes nothing: the connection has failed with `error` already.
    fn note_failure<S: Write>(&mut self, s: &mut S, error: &TlsError) {
        if let Some(alert) = fatal_alert(error) {
            let mut record = Vec::new();
            if self
                .write
                .seal_into(ContentType::Alert, &alert, &mut record)
                .is_ok()
            {
                let _ = s.write_all(&record);
            }
            self.failed = Some(error.clone());
        } else if matches!(error, TlsError::PeerAlert { .. }) {
            self.failed = Some(error.clone());
        }
    }

    fn read_application_data<S: Read + Write>(&mut self, s: &mut S) -> Result<Vec<u8>, TlsError> {
        loop {
            let rec = read_record(s)?;
            if let Some(data) = self.open_record(rec, s)? {
                return Ok(data);
            }
        }
    }

    /// `None` when the record carried no application data.
    fn open_record<S: Write>(
        &mut self,
        rec: TlsRecord,
        s: &mut S,
    ) -> Result<Option<Vec<u8>>, TlsError> {
        if rec.content_type == ContentType::ChangeCipherSpec {
            return Err(TlsError::UnexpectedMessage);
        }
        let (ct, pt) = self.read.open(rec)?;
        match ct {
            ContentType::ApplicationData if pt.is_empty() => {
                if self.post_handshake.has_pending() {
                    return Err(TlsError::UnexpectedMessage);
                }
            }
            ContentType::ApplicationData => {
                if self.post_handshake.has_pending() {
                    return Err(TlsError::UnexpectedMessage);
                }
                self.answered_key_update = false;
                return Ok(Some(pt));
            }
            ContentType::Handshake if pt.is_empty() => return Err(TlsError::UnexpectedMessage),
            ContentType::Handshake => self.read_post_handshake(&pt, s)?,
            ContentType::Alert => {
                let error = if self.traffic.is_some() {
                    tls13_alert_error(&pt)
                } else {
                    alert_error(&pt)
                };
                if let Some(error) = error {
                    return Err(error);
                }
                if self.post_handshake.has_pending() {
                    return Err(TlsError::UnexpectedMessage);
                }
            }
            _ => return Err(TlsError::UnexpectedMessage),
        }
        Ok(None)
    }

    /// `data` is one record of handshake data, which only TLS 1.3 has after the handshake.
    fn read_post_handshake<S: Write>(&mut self, data: &[u8], s: &mut S) -> Result<(), TlsError> {
        if self.traffic.is_none() {
            return Err(TlsError::UnexpectedMessage);
        }
        let had_pending = self.post_handshake.has_pending();
        self.post_handshake.feed(data)?;
        let accepts: &[HandshakeType] = if self.is_client {
            &[HandshakeType::NewSessionTicket, HandshakeType::KeyUpdate]
        } else {
            &[HandshakeType::KeyUpdate]
        };
        while let Some(msg) = self.post_handshake.next_message(accepts)? {
            if msg.msg_type == HandshakeType::NewSessionTicket {
                let ticket = NewSessionTicket::parse(&msg.body)?;
                if let Some(resumption) = &mut self.outcome.resumption {
                    resumption.receive(ticket);
                }
                continue;
            }
            let answer = match msg.body[..] {
                [0] => false,
                [1] => true,
                [_] => return Err(TlsError::IllegalParameter),
                _ => return Err(TlsError::Decode),
            };
            // The key changes behind it, so it fills its record alone.
            if had_pending || data.len() != 5 {
                return Err(TlsError::UnexpectedMessage);
            }
            self.update_read_key()?;
            if answer && !self.answered_key_update && self.can_update_write_key() {
                self.send_key_update(s, false)?;
                self.answered_key_update = true;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/conn.rs"]
mod tests;
