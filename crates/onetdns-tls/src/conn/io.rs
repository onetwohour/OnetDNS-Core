//! Records on the socket: the protection each direction uses, alerts, and the readers handshake
//! messages come through.

use std::io::{Read, Write};

use super::TlsConnection;
use crate::aead::RecordCrypto;
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::record::{ContentType, TlsRecord, MAX_CIPHERTEXT, MAX_FRAGMENT};
use crate::tls12::Tls12RecordCrypto;
use crate::TlsError;

/// Consecutive records that carry nothing upward: empty application data, compatibility
/// ChangeCipherSpec, user_canceled. A peer can send them for free, so without a cap a read never
/// ends.
pub(super) const MAX_CONSECUTIVE_IGNORED_RECORDS: usize = 32;

const ALERT_LEVEL_FATAL: u8 = 2;

const ALERT_LEVEL_WARNING: u8 = 1;

const ALERT_CLOSE_NOTIFY: u8 = 0;

pub(super) const ALERT_USER_CANCELED: u8 = 90;

/// Keeps close_notify apart from errors. A warning-level user_canceled is not an error: RFC 8446
/// counts it as a closure alert and the sender follows it with close_notify, which is read next. A
/// fatal alert in 1.2 ends the connection at once (RFC 5246). `None` when the record holds only a
/// warning-level user_canceled; the caller reads the next record.
pub(super) fn alert_error(payload: &[u8]) -> Option<TlsError> {
    if payload.len() < 2 || payload.len() % 2 != 0 {
        return Some(TlsError::Decode);
    }
    let mut close_notify = false;
    for alert in payload.chunks_exact(2) {
        match (alert[0], alert[1]) {
            (_, ALERT_CLOSE_NOTIFY) => close_notify = true,
            (ALERT_LEVEL_WARNING, ALERT_USER_CANCELED) => {}
            (level, description) => return Some(TlsError::PeerAlert { level, description }),
        }
    }
    close_notify.then_some(TlsError::CloseNotify)
}

/// TLS 1.3 puts exactly one alert per record and ignores the level, so user_canceled is a closure
/// alert at any level. An empty record is not an alert, and a wrong length means the alert could
/// not be read. Returns as `alert_error` does.
pub(super) fn tls13_alert_error(payload: &[u8]) -> Option<TlsError> {
    match payload {
        [] => Some(TlsError::UnexpectedMessage),
        [_, ALERT_USER_CANCELED] => None,
        [_, _] => alert_error(payload),
        _ => Some(TlsError::Decode),
    }
}

pub(super) enum RecordLayer {
    Tls13(RecordCrypto),
    Tls12(Tls12RecordCrypto),
}

impl RecordLayer {
    /// The protected record, header included.
    pub(super) fn seal(&mut self, ct: ContentType, pt: &[u8]) -> Result<Vec<u8>, TlsError> {
        match self {
            RecordLayer::Tls13(c) => c.seal(ct, pt),
            RecordLayer::Tls12(c) => c.seal(ct, pt),
        }
    }

    /// Sending may fail; the connection has already failed and the caller returns the original
    /// error.
    pub(super) fn send_fatal_alert<S: Write + ?Sized>(&mut self, s: &mut S, description: u8) {
        if let Ok(record) = self.seal(ContentType::Alert, &[ALERT_LEVEL_FATAL, description]) {
            let _ = s.write_all(&record);
        }
    }

    /// The decrypting side checks the plaintext limit. A changed record version is `Decrypt`: the
    /// version is AEAD additional data, so it fails authentication.
    pub(super) fn open(&mut self, rec: TlsRecord) -> Result<(ContentType, Vec<u8>), TlsError> {
        if rec.version != crate::record::LEGACY_VERSION {
            return Err(TlsError::Decrypt);
        }
        match self {
            RecordLayer::Tls13(c) => c.open(rec),
            RecordLayer::Tls12(c) => {
                let content_type = rec.content_type;
                Ok((content_type, c.open(rec)?))
            }
        }
    }
}

/// The write protection during the handshake. Handshake messages and fatal alerts both go
/// through it, as RFC 8446 sends alerts under the current write protection; since it alone holds
/// the write key and sequence number, an alert at a failure never reuses a nonce.
pub(super) enum HandshakeWrite {
    /// Nothing sent yet; a failure here sends no alert.
    Silent,
    Plain,
    Protected(RecordLayer),
}

impl HandshakeWrite {
    /// On failure, reports the reason under the current write protection.
    pub(super) fn run<S: Write + ?Sized>(
        mut self,
        s: &mut S,
        handshake: impl FnOnce(&mut S, &mut HandshakeWrite) -> Result<TlsConnection, TlsError>,
    ) -> Result<TlsConnection, TlsError> {
        let result = handshake(s, &mut self);
        if let Err(error) = &result {
            self.send_alert(s, error);
        }
        result
    }

    /// Fragments to the record limit.
    pub(super) fn send<S: Write + ?Sized>(
        &mut self,
        s: &mut S,
        encoded: &[u8],
    ) -> Result<(), TlsError> {
        match self {
            HandshakeWrite::Protected(layer) => {
                for chunk in encoded.chunks(MAX_FRAGMENT) {
                    let record = layer.seal(ContentType::Handshake, chunk)?;
                    s.write_all(&record).map_err(|_| TlsError::Io)?;
                }
                Ok(())
            }
            HandshakeWrite::Silent | HandshakeWrite::Plain => {
                *self = HandshakeWrite::Plain;
                write_plain_handshake(s, encoded)
            }
        }
    }

    pub(super) fn protect(&mut self, layer: RecordLayer) {
        *self = HandshakeWrite::Protected(layer);
    }

    pub(super) fn take_layer(&mut self) -> Result<RecordLayer, TlsError> {
        match std::mem::replace(self, HandshakeWrite::Silent) {
            HandshakeWrite::Protected(layer) => Ok(layer),
            _ => Err(TlsError::Internal),
        }
    }

    fn send_alert<S: Write + ?Sized>(&mut self, s: &mut S, error: &TlsError) {
        let Some(description) = error.alert() else {
            return;
        };
        match self {
            HandshakeWrite::Silent => {}
            HandshakeWrite::Plain => {
                let alert = vec![ALERT_LEVEL_FATAL, description];
                let _ = write_record(s, &TlsRecord::new(ContentType::Alert, alert));
            }
            HandshakeWrite::Protected(layer) => layer.send_fatal_alert(s, description),
        }
    }
}

/// `Eof` when the connection closes before the first byte.
pub(super) fn read_record<S: Read + ?Sized>(s: &mut S) -> Result<TlsRecord, TlsError> {
    let mut hdr = [0u8; 5];
    let first = loop {
        match s.read(&mut hdr) {
            Ok(0) => return Err(TlsError::Eof),
            Ok(n) => break n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(TlsError::Io),
        }
    };
    s.read_exact(&mut hdr[first..]).map_err(|_| TlsError::Io)?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_CIPHERTEXT {
        return Err(TlsError::RecordOverflow);
    }
    let mut frag = vec![0u8; len];
    s.read_exact(&mut frag).map_err(|_| TlsError::Io)?;
    Ok(TlsRecord {
        content_type: ContentType(hdr[0]),
        version: u16::from_be_bytes([hdr[1], hdr[2]]),
        fragment: frag,
    })
}

/// `Internal` when the record exceeds the limit: this side built it, so record_overflow is not
/// the peer's to hear.
pub(super) fn write_record<S: Write + ?Sized>(s: &mut S, rec: &TlsRecord) -> Result<(), TlsError> {
    if rec.fragment.len() > MAX_CIPHERTEXT {
        return Err(TlsError::Internal);
    }
    s.write_all(&rec.encode()).map_err(|_| TlsError::Io)
}

fn write_plain_handshake<S: Write + ?Sized>(s: &mut S, encoded: &[u8]) -> Result<(), TlsError> {
    for chunk in encoded.chunks(MAX_FRAGMENT) {
        write_record(s, &TlsRecord::new(ContentType::Handshake, chunk.to_vec()))?;
    }
    Ok(())
}

/// Past the cap of consecutive ignored records, unexpected_message.
fn skip_ignored_record(ignored: &mut usize) -> Result<(), TlsError> {
    *ignored += 1;
    if *ignored > MAX_CONSECUTIVE_IGNORED_RECORDS {
        return Err(TlsError::UnexpectedMessage);
    }
    Ok(())
}

/// Enforces the plaintext record rules: at most 2^14 bytes, no empty handshake record.
/// Compatibility ChangeCipherSpec is allowed only after the first ClientHello (RFC 8446), so only
/// readers created after it drop one; TLS 1.2 never allows it here.
pub(super) struct PlainHsReader {
    hr: HandshakeReader,
    /// When false, a ChangeCipherSpec is unexpected_message.
    pub(super) drop_ccs: bool,
    ignored: usize,
}

impl PlainHsReader {
    pub(super) fn new(drop_ccs: bool) -> Self {
        Self {
            hr: HandshakeReader::new(),
            drop_ccs,
            ignored: 0,
        }
    }

    /// The next message, of one of the types in `accepts`.
    pub(super) fn next<S: Read + ?Sized>(
        &mut self,
        s: &mut S,
        accepts: &[HandshakeType],
    ) -> Result<HandshakeMsg, TlsError> {
        loop {
            if let Some(m) = self.hr.next_message(accepts)? {
                return Ok(m);
            }
            let rec = read_record(s)?;
            if rec.fragment.len() > MAX_FRAGMENT {
                return Err(TlsError::RecordOverflow);
            }
            match rec.content_type {
                ContentType::Handshake if rec.fragment.is_empty() => {
                    return Err(TlsError::UnexpectedMessage)
                }
                ContentType::Handshake => {
                    self.ignored = 0;
                    self.hr.feed(&rec.fragment);
                }
                ContentType::ChangeCipherSpec if self.drop_ccs && valid_ccs_record(&rec) => {
                    skip_ignored_record(&mut self.ignored)?
                }
                ContentType::Alert => match alert_error(&rec.fragment) {
                    Some(error) => return Err(error),
                    None => skip_ignored_record(&mut self.ignored)?,
                },
                _ => return Err(TlsError::UnexpectedMessage),
            }
        }
    }

    /// Reads the last message before a key change. Leftover bytes are unexpected_message: RFC 8446
    /// forbids a handshake message spanning a key change, and those bytes are unreadable under the
    /// new key.
    pub(super) fn next_at_boundary<S: Read + ?Sized>(
        &mut self,
        s: &mut S,
        accepts: &[HandshakeType],
    ) -> Result<HandshakeMsg, TlsError> {
        let message = self.next(s, accepts)?;
        self.ensure_boundary()?;
        Ok(message)
    }

    pub(super) fn ensure_boundary(&self) -> Result<(), TlsError> {
        if self.hr.has_pending() {
            return Err(TlsError::UnexpectedMessage);
        }
        Ok(())
    }
}

pub(super) struct EncReader {
    hr: HandshakeReader,
    ignored: usize,
}

impl EncReader {
    pub(super) fn new() -> Self {
        Self {
            hr: HandshakeReader::new(),
            ignored: 0,
        }
    }

    /// The next message, of one of the types in `accepts`. Takes plaintext alerts too: a peer
    /// failing on this side's ServerHello has no handshake keys yet. A compatibility
    /// ChangeCipherSpec may come any time before the peer's Finished.
    pub(super) fn next<S: Read + ?Sized>(
        &mut self,
        s: &mut S,
        c: &mut RecordCrypto,
        accepts: &[HandshakeType],
    ) -> Result<HandshakeMsg, TlsError> {
        loop {
            if let Some(m) = self.hr.next_message(accepts)? {
                return Ok(m);
            }
            let rec = read_record(s)?;
            match rec.content_type {
                ContentType::ChangeCipherSpec if valid_ccs_record(&rec) => {
                    skip_ignored_record(&mut self.ignored)?;
                    continue;
                }
                ContentType::ChangeCipherSpec => return Err(TlsError::UnexpectedMessage),
                ContentType::Alert if rec.fragment.len() > MAX_FRAGMENT => {
                    return Err(TlsError::RecordOverflow)
                }
                ContentType::Alert => match alert_error(&rec.fragment) {
                    Some(error) => return Err(error),
                    None => {
                        skip_ignored_record(&mut self.ignored)?;
                        continue;
                    }
                },
                _ => {}
            }
            let (ct, pt) = c.open(rec)?;
            match ct {
                ContentType::Handshake if pt.is_empty() => return Err(TlsError::UnexpectedMessage),
                ContentType::Handshake => {
                    self.ignored = 0;
                    self.hr.feed(&pt);
                }
                ContentType::Alert => match tls13_alert_error(&pt) {
                    Some(error) => return Err(error),
                    None => skip_ignored_record(&mut self.ignored)?,
                },
                _ => return Err(TlsError::UnexpectedMessage),
            }
        }
    }

    /// Leftover bytes after the message are unexpected_message.
    pub(super) fn next_at_boundary<S: Read + ?Sized>(
        &mut self,
        s: &mut S,
        c: &mut RecordCrypto,
        accepts: &[HandshakeType],
    ) -> Result<HandshakeMsg, TlsError> {
        let message = self.next(s, c, accepts)?;
        if self.hr.has_pending() {
            return Err(TlsError::UnexpectedMessage);
        }
        Ok(message)
    }
}

pub(super) fn iv12(v: Vec<u8>) -> [u8; 12] {
    let mut a = [0u8; 12];
    a.copy_from_slice(&v[..12]);
    a
}

/// An alert in its place is the peer's failure.
pub(super) fn expect_ccs<S: Read + ?Sized>(s: &mut S) -> Result<(), TlsError> {
    let mut ignored = 0;
    loop {
        let rec = read_record(s)?;
        if rec.fragment.len() > MAX_FRAGMENT {
            return Err(TlsError::RecordOverflow);
        }
        if valid_ccs_record(&rec) {
            return Ok(());
        }
        if rec.content_type != ContentType::Alert {
            return Err(TlsError::UnexpectedMessage);
        }
        match alert_error(&rec.fragment) {
            Some(error) => return Err(error),
            None => skip_ignored_record(&mut ignored)?,
        }
    }
}

/// The peer has switched keys, so every record here is protected, alerts included.
pub(super) fn read_tls12_finished<S: Read + ?Sized>(
    s: &mut S,
    read_c: &mut Tls12RecordCrypto,
) -> Result<HandshakeMsg, TlsError> {
    let mut ignored = 0;
    loop {
        let record = read_record(s)?;
        if record.version != crate::record::LEGACY_VERSION {
            return Err(TlsError::Decrypt);
        }
        match record.content_type {
            ContentType::Handshake => return parse_exact_handshake(&read_c.open(record)?),
            ContentType::Alert => match alert_error(&read_c.open(record)?) {
                Some(error) => return Err(error),
                None => skip_ignored_record(&mut ignored)?,
            },
            _ => return Err(TlsError::UnexpectedMessage),
        }
    }
}

/// Accepting arbitrary bytes would open a path through.
fn valid_ccs_record(record: &TlsRecord) -> bool {
    record.content_type == ContentType::ChangeCipherSpec
        && record.version == crate::record::LEGACY_VERSION
        && record.fragment == [1]
}

/// `Decode` when incomplete. Leftover bytes are `UnexpectedMessage`: at a key change the message
/// must end at the record boundary.
pub(super) fn parse_exact_handshake(bytes: &[u8]) -> Result<HandshakeMsg, TlsError> {
    let (message, used) = HandshakeMsg::parse(bytes)?.ok_or(TlsError::Decode)?;
    if used != bytes.len() {
        return Err(TlsError::UnexpectedMessage);
    }
    Ok(message)
}

pub(super) fn ccs_record() -> TlsRecord {
    TlsRecord::new(ContentType::ChangeCipherSpec, vec![1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::Aead;
    use crate::conn::testing::{encrypted_records, test_peer_crypto};
    use crate::keyschedule::{traffic_keys, Hash};

    #[test]
    /// Upper layers may treat only an EOF at a record boundary as a clean close; treating a
    /// mid-record EOF the same would miss a truncation.
    fn read_record_separates_boundary_eof_from_truncation() {
        assert_eq!(read_record(&mut &[][..]).unwrap_err(), TlsError::Eof);
        assert_eq!(
            read_record(&mut &[23u8, 3, 3][..]).unwrap_err(),
            TlsError::Io
        );
        assert_eq!(
            read_record(&mut &[23u8, 3, 3, 0, 4, 1, 2][..]).unwrap_err(),
            TlsError::Io
        );
        let record = read_record(&mut &[23u8, 3, 3, 0, 2, 7, 8][..]).unwrap();
        assert_eq!(record.fragment, vec![7, 8]);
    }

    #[test]
    /// A warning-level user_canceled is a closure alert, not an error; a record holding only that
    /// yields nothing so the following close_notify is read. In 1.3 the level is ignored.
    fn close_notify_is_distinct_from_fatal_alerts() {
        let handshake_failure = TlsError::PeerAlert {
            level: 2,
            description: 40,
        };
        assert_eq!(alert_error(&[1, 0]), Some(TlsError::CloseNotify));
        assert_eq!(alert_error(&[2, 40]), Some(handshake_failure.clone()));
        assert_eq!(alert_error(&[1, 0, 1, 0]), Some(TlsError::CloseNotify));
        assert_eq!(alert_error(&[1, 0, 2, 40]), Some(handshake_failure));
        assert_eq!(alert_error(&[2]), Some(TlsError::Decode));
        assert_eq!(alert_error(&[1, ALERT_USER_CANCELED]), None);
        assert_eq!(
            alert_error(&[1, ALERT_USER_CANCELED, 1, 0]),
            Some(TlsError::CloseNotify)
        );
        assert_eq!(
            alert_error(&[2, ALERT_USER_CANCELED]),
            Some(TlsError::PeerAlert {
                level: 2,
                description: ALERT_USER_CANCELED,
            })
        );
        assert_eq!(tls13_alert_error(&[1, ALERT_USER_CANCELED]), None);
        assert_eq!(tls13_alert_error(&[2, ALERT_USER_CANCELED]), None);
        assert_eq!(tls13_alert_error(&[]), Some(TlsError::UnexpectedMessage));
        assert_eq!(tls13_alert_error(&[1, 0, 1, 0]), Some(TlsError::Decode));
    }

    #[test]
    fn encrypted_handshake_reader_rejects_unexpected_records() {
        for (content_type, plaintext, expected) in [
            (
                ContentType::ApplicationData,
                &b"x"[..],
                TlsError::UnexpectedMessage,
            ),
            (
                ContentType::Handshake,
                &b""[..],
                TlsError::UnexpectedMessage,
            ),
            (ContentType::Alert, &[1, 0, 1, 0][..], TlsError::Decode),
            (
                ContentType::Alert,
                &[2, 42][..],
                TlsError::PeerAlert {
                    level: 2,
                    description: 42,
                },
            ),
        ] {
            let mut reader = EncReader::new();
            let secret = vec![0x42; Hash::Sha256.len()];
            let (key, iv) = traffic_keys(Hash::Sha256, &secret, 16);
            let mut crypto = RecordCrypto::new(Aead::Aes128Gcm, key, iv12(iv));
            assert_eq!(
                reader.next(
                    &mut encrypted_records(&[(content_type, plaintext)]),
                    &mut crypto,
                    &[HandshakeType::Finished]
                ),
                Err(expected)
            );
        }
    }

    #[test]
    /// A header the read does not take ends it before the next record, whose absence would
    /// otherwise show as Eof.
    fn a_refused_header_ends_the_read_before_the_next_record() {
        for (header, expected) in [
            (
                [HandshakeType::Certificate.0, 0x10, 0, 0],
                TlsError::UnexpectedMessage,
            ),
            ([HandshakeType::Finished.0, 0x10, 0, 0], TlsError::Decode),
        ] {
            let records = &[(ContentType::Handshake, &header[..])];
            assert_eq!(
                EncReader::new().next(
                    &mut encrypted_records(records),
                    &mut test_peer_crypto(),
                    &[HandshakeType::Finished]
                ),
                Err(expected.clone())
            );
            let mut plain = Vec::new();
            write_plain_handshake(&mut plain, &header).unwrap();
            assert_eq!(
                PlainHsReader::new(false)
                    .next(&mut std::io::Cursor::new(plain), &[HandshakeType::Finished]),
                Err(expected)
            );
        }
    }

    #[test]
    /// Before anything is sent the peer does not know the connection, so nothing is sent. I/O
    /// failures and peer alerts get no reply.
    fn handshake_failure_alert_follows_the_write_protection() {
        let fail = |error: TlsError| {
            move |_: &mut Vec<u8>, _: &mut HandshakeWrite| -> Result<TlsConnection, TlsError> {
                Err(error)
            }
        };

        let mut silent = Vec::new();
        assert_eq!(
            HandshakeWrite::Silent
                .run(&mut silent, fail(TlsError::Decode))
                .err(),
            Some(TlsError::Decode)
        );
        assert!(silent.is_empty(), "아무것도 보내기 전에 경고를 보냈습니다");

        let mut plain = Vec::new();
        assert!(HandshakeWrite::Plain
            .run(&mut plain, fail(TlsError::Decode))
            .is_err());
        assert_eq!(plain, [21, 3, 3, 0, 2, 2, 50]);

        for error in [
            TlsError::Io,
            TlsError::Eof,
            TlsError::PeerAlert {
                level: 2,
                description: 40,
            },
        ] {
            let mut quiet = Vec::new();
            assert!(HandshakeWrite::Plain
                .run(&mut quiet, fail(error.clone()))
                .is_err());
            assert!(quiet.is_empty(), "{error:?} 에 경고로 답했습니다");
        }

        let protected = HandshakeWrite::Protected(RecordLayer::Tls13(test_peer_crypto()));
        let mut sealed = Vec::new();
        assert!(protected.run(&mut sealed, fail(TlsError::BadCert)).is_err());
        let record = read_record(&mut sealed.as_slice()).unwrap();
        assert_eq!(
            record.content_type,
            ContentType::ApplicationData,
            "키를 바꾼 뒤의 경고를 평문으로 보냈습니다"
        );
        assert_eq!(
            test_peer_crypto().open(record),
            Ok((ContentType::Alert, vec![2, 42]))
        );
    }

    #[test]
    fn plaintext_handshake_is_fragmented_at_the_record_limit() {
        let payload = vec![0x5a; MAX_FRAGMENT + 17];
        let mut wire = Vec::new();
        write_plain_handshake(&mut wire, &payload).unwrap();

        let mut decoded = Vec::new();
        let mut records = 0;
        while !wire.is_empty() {
            let (record, consumed) = TlsRecord::parse(&wire).unwrap().unwrap();
            assert_eq!(record.content_type, ContentType::Handshake);
            assert!(record.fragment.len() <= MAX_FRAGMENT);
            decoded.extend_from_slice(&record.fragment);
            wire.drain(..consumed);
            records += 1;
        }
        assert_eq!(decoded, payload);
        assert_eq!(records, 2);
    }

    #[test]
    fn encrypted_handshake_is_fragmented_at_the_record_limit() {
        let key = vec![0x33; 16];
        let iv = [0x44; 12];
        let message = HandshakeMsg::new(HandshakeType::Certificate, vec![0x5a; MAX_FRAGMENT + 17]);
        let expected = message.encode();
        let mut sender = HandshakeWrite::Protected(RecordLayer::Tls13(RecordCrypto::new(
            Aead::Aes128Gcm,
            key.clone(),
            iv,
        )));
        let mut wire = Vec::new();
        sender.send(&mut wire, &expected).unwrap();

        let mut receiver = RecordCrypto::new(Aead::Aes128Gcm, key, iv);
        let mut decoded = Vec::new();
        let mut records = 0;
        while !wire.is_empty() {
            let (record, consumed) = TlsRecord::parse(&wire).unwrap().unwrap();
            let (content_type, fragment) = receiver.open(record).unwrap();
            assert_eq!(content_type, ContentType::Handshake);
            assert!(fragment.len() <= MAX_FRAGMENT);
            decoded.extend_from_slice(&fragment);
            wire.drain(..consumed);
            records += 1;
        }
        assert_eq!(decoded, expected);
        assert_eq!(records, 2);
    }

    #[test]
    fn full_size_tls13_plaintext_is_accepted() {
        let key = vec![0x55; 16];
        let iv = [0x66; 12];
        let mut sender = RecordCrypto::new(crate::Aead::Aes128Gcm, key.clone(), iv);
        let record = TlsRecord::from_wire(
            &sender
                .seal(ContentType::ApplicationData, &vec![0x7a; MAX_FRAGMENT])
                .unwrap(),
        );
        let mut receiver = RecordLayer::Tls13(RecordCrypto::new(crate::Aead::Aes128Gcm, key, iv));
        let (content_type, plaintext) = receiver.open(record).unwrap();
        assert_eq!(content_type, ContentType::ApplicationData);
        assert_eq!(plaintext.len(), MAX_FRAGMENT);
    }

    #[test]
    fn authenticated_oversized_tls13_plaintext_is_rejected() {
        let key = vec![0x55; 16];
        let iv = [0x66; 12];
        let mut inner = vec![0x7a; MAX_FRAGMENT + 1];
        inner.push(ContentType::ApplicationData.0);
        let ciphertext_len = inner.len() + 16;
        let aad = [
            ContentType::ApplicationData.0,
            (crate::record::LEGACY_VERSION >> 8) as u8,
            crate::record::LEGACY_VERSION as u8,
            (ciphertext_len >> 8) as u8,
            ciphertext_len as u8,
        ];
        let fragment = crate::aead::aead_seal(crate::Aead::Aes128Gcm, &key, &iv, &aad, &inner);
        let record = TlsRecord::new(ContentType::ApplicationData, fragment);
        let mut receiver = RecordLayer::Tls13(RecordCrypto::new(crate::Aead::Aes128Gcm, key, iv));
        assert!(matches!(
            receiver.open(record),
            Err(TlsError::RecordOverflow)
        ));
    }
}
