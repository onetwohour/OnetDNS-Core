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
use crate::handshake::{HandshakeReader, HandshakeType};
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
    let mut received = Vec::new();
    loop {
        s.write_all(&out)?;
        out.clear();
        let step = read_record(s, &mut received)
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

/// The KeyUpdate that asks for none in return.
const KEY_UPDATE: [u8; 5] = [HandshakeType::KeyUpdate.0, 0, 0, 1, 0];

/// `open`, `seal` and `fail` work on buffers; `read_app`, `write_app` and `send_close_notify` on a
/// stream, which they wait for.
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

    /// The peer asked for a KeyUpdate, which goes out ahead of the next application data. RFC 8446
    /// lets one answer every request that came while this side sent nothing.
    owes_key_update: bool,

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
            owes_key_update: false,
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

    /// Appends a KeyUpdate to `out` and moves to the next write key behind it.
    fn update_write_key(&mut self, out: &mut Vec<u8>) -> Result<(), TlsError> {
        if !self.can_update_write_key() {
            return Err(TlsError::SeqExhausted);
        }
        self.write
            .seal_into(ContentType::Handshake, &KEY_UPDATE, out)?;
        let traffic = self.traffic.as_mut().ok_or(TlsError::Internal)?;
        (traffic.write, self.write) = updated(&traffic.write)?;
        traffic.write_updates += 1;
        self.owes_key_update = false;
        Ok(())
    }

    /// Keeps the last record before the AES-GCM and sequence limits for the KeyUpdate.
    fn needs_key_update(&self) -> bool {
        let at_limit =
            matches!(&self.write, RecordLayer::Tls13(crypto) if crypto.needs_key_update());
        at_limit || (self.owes_key_update && self.can_update_write_key())
    }

    /// Appends the records that carry `data` to `out`, split to the plaintext limit, which the peer
    /// enforces.
    pub fn seal(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), TlsError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        for chunk in data.chunks(MAX_FRAGMENT) {
            if self.needs_key_update() {
                self.update_write_key(out)?;
            }
            self.write
                .seal_into(ContentType::ApplicationData, chunk, out)?;
        }
        Ok(())
    }

    /// Starts application data at the end of `out`, which the caller appends and `finish` protects
    /// where it lies. About `expected` bytes need no other allocation. Returns where it starts.
    pub fn begin(&self, expected: usize, out: &mut Vec<u8>) -> usize {
        self.write.begin(expected, out)
    }

    /// Protects what was appended to `out` since `begin` returned `start`. Nothing goes out for no
    /// data, and a failure leaves none of the plaintext.
    pub fn finish(&mut self, start: usize, out: &mut Vec<u8>) -> Result<(), TlsError> {
        let body = start + self.write.prefix_len();
        let len = out.len() - body;
        if len == 0 {
            out.truncate(start);
            return Ok(());
        }
        if self.failed.is_none() && len <= MAX_FRAGMENT && !self.needs_key_update() {
            return self.write.finish(ContentType::ApplicationData, start, out);
        }
        // Takes more than one record.
        let data = out.split_off(body);
        out.truncate(start);
        self.seal(&data, out)
    }

    /// A failed send may have written part of a record; the peer would read the next one as its
    /// rest and fail authentication, so the connection is marked failed.
    fn send<S: Write>(&mut self, s: &mut S, records: &[u8]) -> Result<(), TlsError> {
        s.write_all(records)
            .map_err(TlsError::from)
            .inspect_err(|error| self.failed = Some(error.clone()))
    }

    /// `seal` over a stream.
    pub fn write_app<S: Write>(&mut self, s: &mut S, data: &[u8]) -> Result<(), TlsError> {
        let mut records = Vec::new();
        for chunk in data.chunks(MAX_FRAGMENT) {
            records.clear();
            self.seal(chunk, &mut records)?;
            self.send(s, &records)?;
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
        self.send(s, &record)
    }

    /// For policy outside TLS verification, such as revocation. Sends certificate_unknown as a
    /// rejection inside the handshake would; closing TCP alone looks like a truncation to the peer.
    /// Later reads and writes fail with this reason.
    pub fn reject_peer_certificate<S: Write>(&mut self, s: &mut S) {
        self.abort(s, &TlsError::CertificateUnknown);
    }

    /// `open` over a stream, up to the next application data, and `fail` when that fails.
    pub fn read_app<S: Read + Write>(&mut self, s: &mut S) -> Result<Vec<u8>, TlsError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let mut buf = Vec::new();
        loop {
            match read_record(s, &mut buf).and_then(|record| self.open(record)) {
                Ok(None) => {}
                Ok(Some(data)) => {
                    let len = data.len();
                    let start = self.read.explicit_len();
                    buf.truncate(start + len);
                    buf.drain(..start);
                    return Ok(buf);
                }
                Err(error) => {
                    self.abort(s, &error);
                    return Err(error);
                }
            }
        }
    }

    /// Marks the connection failed with `error`, and appends the fatal alert that tells the peer to
    /// `out`. A fatal alert from the peer gets no reply, and a connection the peer is gone from is
    /// left as it is.
    pub fn fail(&mut self, error: &TlsError, out: &mut Vec<u8>) {
        if self.failed.is_some() {
            return;
        }
        if let Some(alert) = fatal_alert(error) {
            let _ = self.write.seal_into(ContentType::Alert, &alert, out);
        } else if !matches!(error, TlsError::PeerAlert { .. }) {
            return;
        }
        self.failed = Some(error.clone());
    }

    /// `fail` over a stream. Whether the alert goes out changes nothing.
    pub(crate) fn abort<S: Write>(&mut self, s: &mut S, error: &TlsError) {
        let mut alert = Vec::new();
        self.fail(error, &mut alert);
        let _ = s.write_all(&alert);
    }

    /// Decrypts `record` where it lies and returns the application data it carries, if any. Also
    /// handles post-handshake messages. After an error, `fail` tells the peer.
    pub fn open<'a>(&mut self, record: TlsRecord<'a>) -> Result<Option<&'a mut [u8]>, TlsError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        if record.content_type == ContentType::ChangeCipherSpec {
            return Err(TlsError::UnexpectedMessage);
        }
        let (content_type, data) = self.read.open(record)?;
        let application = match content_type {
            ContentType::ApplicationData => Some(data).filter(|data| !data.is_empty()),
            ContentType::Handshake if !data.is_empty() => {
                self.read_post_handshake(data)?;
                return Ok(None);
            }
            ContentType::Alert => {
                let error = if self.traffic.is_some() {
                    tls13_alert_error(data)
                } else {
                    alert_error(data)
                };
                if let Some(error) = error {
                    return Err(error);
                }
                None
            }
            _ => return Err(TlsError::UnexpectedMessage),
        };
        if self.post_handshake.has_pending() {
            return Err(TlsError::UnexpectedMessage);
        }
        Ok(application)
    }

    /// `data` is one record of handshake data, which only TLS 1.3 has after the handshake.
    fn read_post_handshake(&mut self, data: &[u8]) -> Result<(), TlsError> {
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
            let requested = match msg.body[..] {
                [0] => false,
                [1] => true,
                [_] => return Err(TlsError::IllegalParameter),
                _ => return Err(TlsError::Decode),
            };
            // The key changes behind it, so it fills its record alone.
            if had_pending || data.len() != KEY_UPDATE.len() {
                return Err(TlsError::UnexpectedMessage);
            }
            self.update_read_key()?;
            self.owes_key_update |= requested;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/conn.rs"]
mod tests;
