//! Blocking TLS over a socket, for DoT and DoH over TCP. Tries TLS 1.3 first and falls back to
//! 1.2. Separate from the sans-IO engine: the two share wire primitives, config, and negotiate
//! but keep their own state machines.

mod client;
mod io;
mod resume;
mod server;
mod stream;
#[cfg(test)]
mod testing;

pub use client::client_handshake;
pub use server::server_handshake;
pub use stream::TlsStream;

use std::io::{Read, Write};

use crate::aead::{Aead, RecordCrypto};
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::keyschedule::{traffic_keys, traffic_update, Hash};
use crate::msg::consts::*;
use crate::record::{ContentType, TlsRecord, MAX_FRAGMENT};
use crate::x509::X509;
use crate::TlsError;
use io::{
    alert_error, iv12, read_record, tls13_alert_error, RecordLayer, MAX_CONSECUTIVE_IGNORED_RECORDS,
};

/// What a handshake runs over, as a trait object so the binary holds one copy of each handshake.
pub trait ReadWrite: Read + Write {}

impl<T: Read + Write> ReadWrite for T {}

const MAX_TLS13_KEY_UPDATES: u64 = (1u64 << 48) - 1;

/// RFC 8446 requires a 1.3-capable server negotiating 1.2 to put this at the end of server
/// random, so a 1.3 client can detect a downgrade.
const DOWNGRADE_TLS12: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];

const DOWNGRADE_TLS11: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00];

pub struct TlsConnection {
    read: RecordLayer,
    write: RecordLayer,

    version: u16,

    alpn: Option<Vec<u8>>,

    client_auth_identity: Option<String>,

    verified_chain: Vec<X509>,

    /// Checks the direction of post-handshake messages.
    is_client: bool,

    /// Post-handshake message fragments spanning records.
    post_handshake: HandshakeReader,

    /// TLS 1.3 per-direction application secrets, needed only for KeyUpdate.
    traffic: Option<Tls13Traffic>,

    resumed: bool,

    /// Derives the PSK of the next ticket the server sends.
    resumption: Option<ClientResumption>,

    /// Sessions received after the handshake and not yet taken.
    new_sessions: Vec<crate::session::TlsSession>,

    consecutive: Consecutive,

    /// Set after a fatal alert was sent or received, or a record was only partly written. RFC 8446
    /// allows nothing more on such a connection, and after a partial record the peer cannot parse
    /// anything, so reads, writes and close_notify all fail with this reason.
    failed: Option<TlsError>,
}

/// Records since the last application data; a peer could otherwise send them without end.
#[derive(Default)]
struct Consecutive {
    ignored_records: usize,
    post_handshake_messages: usize,
    answered_key_update: bool,
}

struct Tls13Traffic {
    aead: Aead,
    hash: Hash,
    key_len: usize,
    read_secret: Vec<u8>,
    write_secret: Vec<u8>,
    write_updates: u64,
}

impl Drop for Tls13Traffic {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.read_secret.zeroize();
        self.write_secret.zeroize();
    }
}

struct ClientResumption {
    server_name: String,
    hash: Hash,
    suite: u16,
    /// Covers the handshake through the server Finished.
    master: Vec<u8>,
}

impl Drop for ClientResumption {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.master.zeroize();
    }
}

impl TlsConnection {
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// From the leaf to a root in this side's store; empty for a resumed or unverified connection.
    /// Take the leaf's issuer from here, not from the chain the peer sent.
    pub fn verified_chain(&self) -> &[X509] {
        &self.verified_chain
    }

    pub fn version(&self) -> u16 {
        self.version
    }

    /// Some only when the client proved a certificate from the configured client CA.
    pub fn client_auth_identity(&self) -> Option<&str> {
        self.client_auth_identity.as_deref()
    }

    pub fn is_resumed(&self) -> bool {
        self.resumed
    }

    pub fn take_sessions(&mut self) -> Vec<crate::session::TlsSession> {
        std::mem::take(&mut self.new_sessions)
    }

    fn update_read_key(&mut self) -> Result<(), TlsError> {
        let traffic = self.traffic.as_mut().ok_or(TlsError::Internal)?;
        let secret = traffic_update(traffic.hash, &traffic.read_secret);
        let (key, iv) = traffic_keys(traffic.hash, &secret, traffic.key_len);
        use zeroize::Zeroize;
        traffic.read_secret.zeroize();
        traffic.read_secret = secret;
        self.read = RecordLayer::Tls13(RecordCrypto::new(traffic.aead, key, iv12(iv)));
        Ok(())
    }

    fn update_write_key(&mut self) -> Result<(), TlsError> {
        let traffic = self.traffic.as_mut().ok_or(TlsError::Internal)?;
        if traffic.write_updates >= MAX_TLS13_KEY_UPDATES {
            return Err(TlsError::SeqExhausted);
        }
        let secret = traffic_update(traffic.hash, &traffic.write_secret);
        let (key, iv) = traffic_keys(traffic.hash, &secret, traffic.key_len);
        use zeroize::Zeroize;
        traffic.write_secret.zeroize();
        traffic.write_secret = secret;
        traffic.write_updates += 1;
        self.write = RecordLayer::Tls13(RecordCrypto::new(traffic.aead, key, iv12(iv)));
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
            .map_err(|_| TlsError::Io)
            .inspect_err(|error| self.failed = Some(error.clone()))
    }

    fn send_key_update<S: Write>(
        &mut self,
        s: &mut S,
        request_peer_update: bool,
    ) -> Result<(), TlsError> {
        if !self.can_update_write_key() {
            return Err(TlsError::SeqExhausted);
        }
        let encoded = HandshakeMsg::new(
            HandshakeType::KeyUpdate,
            vec![u8::from(request_peer_update)],
        )
        .encode();
        let record = match &mut self.write {
            RecordLayer::Tls13(crypto) => crypto.seal(ContentType::Handshake, &encoded)?,
            RecordLayer::Tls12(_) => return Err(TlsError::Internal),
        };
        self.send_record(s, &record)?;
        self.update_write_key()
    }

    /// Keeps the last record before the AES-GCM and sequence limits for the KeyUpdate.
    fn ensure_write_key_capacity<S: Write>(&mut self, s: &mut S) -> Result<(), TlsError> {
        let update = match &self.write {
            RecordLayer::Tls13(crypto) => crypto.needs_key_update(),
            RecordLayer::Tls12(_) => false,
        };
        if update && self.traffic.is_some() {
            self.send_key_update(s, false)?;
        }
        Ok(())
    }

    /// Fragments to the plaintext limit, which the peer enforces.
    pub fn write_app<S: Write>(&mut self, s: &mut S, data: &[u8]) -> Result<(), TlsError> {
        const APP_CHUNK: usize = MAX_FRAGMENT;
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        if data.is_empty() {
            self.ensure_write_key_capacity(s)?;
            let rec = self.write.seal(ContentType::ApplicationData, data)?;
            return self.send_record(s, &rec);
        }
        for chunk in data.chunks(APP_CHUNK) {
            self.ensure_write_key_capacity(s)?;
            let rec = self.write.seal(ContentType::ApplicationData, chunk)?;
            self.send_record(s, &rec)?;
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
        let rec = self.write.seal(ContentType::Alert, &CLOSE_NOTIFY)?;
        self.send_record(s, &rec)
    }

    /// For policy outside TLS verification, such as revocation. Sends certificate_unknown as a
    /// rejection inside the handshake would; closing TCP alone looks like a truncation to the peer.
    /// Later reads and writes fail with this reason.
    pub fn reject_peer_certificate<S: Write>(&mut self, s: &mut S) {
        if self.failed.is_some() {
            return;
        }
        let error = TlsError::CertificateUnknown;
        if let Some(description) = error.alert() {
            self.write.send_fatal_alert(s, description);
        }
        self.failed = Some(error);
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
            self.note_read_failure(s, error);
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
            self.note_read_failure(s, error);
        }
        result
    }

    /// For a received record the caller could not frame: sends the alert `read_app` would and
    /// returns the error.
    pub fn fail_read<S: Write>(&mut self, s: &mut S, error: TlsError) -> TlsError {
        self.note_read_failure(s, &error);
        error
    }

    fn note_read_failure<S: Write>(&mut self, s: &mut S, error: &TlsError) {
        if let Some(description) = error.alert() {
            self.write.send_fatal_alert(s, description);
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
    #[expect(clippy::too_many_lines)]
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
                self.consecutive.ignored_records += 1;
                if self.consecutive.ignored_records > MAX_CONSECUTIVE_IGNORED_RECORDS
                    || self.post_handshake.has_pending()
                {
                    return Err(TlsError::UnexpectedMessage);
                }
            }
            ContentType::ApplicationData => {
                if self.post_handshake.has_pending() {
                    return Err(TlsError::UnexpectedMessage);
                }
                self.consecutive = Consecutive::default();
                return Ok(Some(pt));
            }
            ContentType::Handshake if pt.is_empty() => return Err(TlsError::UnexpectedMessage),
            ContentType::Handshake => {
                self.consecutive.ignored_records += 1;
                if self.consecutive.ignored_records > MAX_CONSECUTIVE_IGNORED_RECORDS
                    || self.version != TLS13
                {
                    return Err(TlsError::UnexpectedMessage);
                }
                let had_pending = self.post_handshake.has_pending();
                self.post_handshake.feed(&pt);
                let accepts: &[HandshakeType] = if self.is_client {
                    &[HandshakeType::NewSessionTicket, HandshakeType::KeyUpdate]
                } else {
                    &[HandshakeType::KeyUpdate]
                };
                while let Some(msg) = self.post_handshake.next_message(accepts)? {
                    self.consecutive.post_handshake_messages += 1;
                    if self.consecutive.post_handshake_messages > MAX_CONSECUTIVE_IGNORED_RECORDS {
                        return Err(TlsError::UnexpectedMessage);
                    }
                    match msg.msg_type {
                        HandshakeType::NewSessionTicket => {
                            let ticket = crate::msg::NewSessionTicket::parse(&msg.body)?;
                            if ticket.lifetime_secs > 0 {
                                let Some(resumption) = &self.resumption else {
                                    continue;
                                };
                                let max_early_data = ticket.max_early_data();
                                let psk = crate::keyschedule::resumption_psk(
                                    resumption.hash,
                                    &resumption.master,
                                    &ticket.nonce,
                                );
                                self.new_sessions.push(crate::session::TlsSession {
                                    server_name: resumption.server_name.clone(),
                                    suite: resumption.suite,
                                    psk,
                                    ticket: ticket.ticket,
                                    lifetime_secs: ticket
                                        .lifetime_secs
                                        .min(crate::session::MAX_TICKET_LIFETIME_SECS),
                                    age_add: ticket.age_add,
                                    max_early_data,
                                    alpn: self.alpn.clone(),
                                    server_transport_params: Vec::new(),
                                    obtained_at_ms: onetdns_core::unix_now_ms(),
                                });
                            }
                        }
                        HandshakeType::KeyUpdate => {
                            if msg.body.len() != 1 {
                                return Err(TlsError::Decode);
                            }
                            if msg.body[0] > 1 {
                                return Err(TlsError::IllegalParameter);
                            }
                            if had_pending || pt.len() != 5 {
                                return Err(TlsError::UnexpectedMessage);
                            }
                            self.update_read_key()?;
                            if msg.body[0] == 1
                                && !self.consecutive.answered_key_update
                                && self.can_update_write_key()
                            {
                                self.send_key_update(s, false)?;
                                self.consecutive.answered_key_update = true;
                            }
                        }
                        _ => return Err(TlsError::UnexpectedMessage),
                    }
                }
            }
            ContentType::Alert => {
                let error = if self.version == TLS13 {
                    tls13_alert_error(&pt)
                } else {
                    alert_error(&pt)
                };
                if let Some(error) = error {
                    return Err(error);
                }
                self.consecutive.ignored_records += 1;
                if self.consecutive.ignored_records > MAX_CONSECUTIVE_IGNORED_RECORDS
                    || self.post_handshake.has_pending()
                {
                    return Err(TlsError::UnexpectedMessage);
                }
            }
            _ => return Err(TlsError::UnexpectedMessage),
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
