use std::io::Read;

use zeroize::Zeroizing;

use crate::aead::{aead_for_suite, RecordCrypto, MAX_KEY_LEN, TAG_LEN};
use crate::engine::Secret;
use crate::handshake::HandshakeMsg;
use crate::kdf::Kdf;
use crate::keyschedule::suite_params;
use crate::record::{self, ContentType, TlsRecord, HEADER_LEN, LEGACY_VERSION, MAX_FRAGMENT};
use crate::tls12::Tls12RecordCrypto;
use crate::TlsError;

const ALERT_LEVEL_FATAL: u8 = 2;

const ALERT_LEVEL_WARNING: u8 = 1;

const ALERT_CLOSE_NOTIFY: u8 = 0;

pub(super) const ALERT_USER_CANCELED: u8 = 90;

pub(super) const CHANGE_CIPHER_SPEC: [u8; 6] = [20, 3, 3, 0, 1, 1];

/// RFC 8446: close_notify follows a user_canceled.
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

/// TLS 1.3 puts one alert in a record and ignores its level.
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
    pub(super) fn seal_into(
        &mut self,
        ct: ContentType,
        pt: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        let start = self.begin(pt.len(), out);
        out.extend_from_slice(pt);
        self.finish(ct, start, out)
    }

    pub(super) fn begin(&self, expected: usize, out: &mut Vec<u8>) -> usize {
        let start = out.len();
        let prefix = self.prefix_len();
        out.reserve(prefix + expected + 1 + TAG_LEN);
        out.resize(start + prefix, 0);
        start
    }

    pub(super) fn finish(
        &mut self,
        ct: ContentType,
        start: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        match self {
            RecordLayer::Tls13(c) => c.seal_from(ct, start, out),
            RecordLayer::Tls12(c) => c.seal_from(ct, start, out),
        }
        .inspect_err(|_| out.truncate(start))
    }

    pub(super) fn prefix_len(&self) -> usize {
        HEADER_LEN + self.explicit_len()
    }

    pub(super) fn explicit_len(&self) -> usize {
        match self {
            RecordLayer::Tls13(_) => 0,
            RecordLayer::Tls12(c) => c.explicit_len(),
        }
    }

    /// The version is authenticated, so a changed one is `Decrypt`.
    pub(super) fn open<'a>(
        &mut self,
        rec: TlsRecord<'a>,
    ) -> Result<(ContentType, &'a mut [u8]), TlsError> {
        if rec.version != LEGACY_VERSION {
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

pub(super) fn seal(
    write: &mut Option<RecordLayer>,
    content_type: ContentType,
    data: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), TlsError> {
    for chunk in data.chunks(MAX_FRAGMENT) {
        match write {
            Some(layer) => layer.seal_into(content_type, chunk, out)?,
            None => {
                out.extend_from_slice(&record::header(content_type, chunk.len()));
                out.extend_from_slice(chunk);
            }
        }
    }
    Ok(())
}

pub(super) fn fatal_alert(error: &TlsError) -> Option<[u8; 2]> {
    Some([ALERT_LEVEL_FATAL, error.alert()?])
}

pub(super) fn record_crypto(secret: &Secret) -> Result<RecordCrypto, TlsError> {
    let (hash, key_len) = suite_params(secret.suite).ok_or(TlsError::Internal)?;
    let aead = aead_for_suite(secret.suite).ok_or(TlsError::Internal)?;
    let kdf = Kdf::new(hash, &secret.secret);
    let mut key = Zeroizing::new([0; MAX_KEY_LEN]);
    let key = &mut key[..key_len];
    let mut iv = [0; 12];
    kdf.expand_label("key", &[], key);
    kdf.expand_label("iv", &[], &mut iv);
    Ok(RecordCrypto::new(aead, key, iv))
}

pub(super) fn read_record<'a, S: Read + ?Sized>(
    s: &mut S,
    buf: &'a mut Vec<u8>,
) -> Result<TlsRecord<'a>, TlsError> {
    let mut header = [0u8; HEADER_LEN];
    let first = loop {
        match s.read(&mut header) {
            Ok(0) => return Err(TlsError::Eof),
            Ok(n) => break n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    };
    s.read_exact(&mut header[first..])?;
    buf.resize(record::fragment_len(header)?, 0);
    s.read_exact(buf)?;
    Ok(TlsRecord::new(header, buf))
}

pub(super) fn plain_data(record: TlsRecord<'_>, drop_ccs: bool) -> Result<Option<&[u8]>, TlsError> {
    if record.fragment.len() > MAX_FRAGMENT {
        return Err(TlsError::RecordOverflow);
    }
    match record.content_type {
        ContentType::Handshake if !record.fragment.is_empty() => Ok(Some(record.fragment)),
        ContentType::ChangeCipherSpec if drop_ccs && is_ccs(&record) => Ok(None),
        ContentType::Alert => alert_error(record.fragment).map_or(Ok(None), Err),
        _ => Err(TlsError::UnexpectedMessage),
    }
}

/// Plaintext alerts still count: a failing peer may have no keys yet.
pub(super) fn protected_data<'a>(
    record: TlsRecord<'a>,
    read: &mut RecordCrypto,
) -> Result<Option<&'a [u8]>, TlsError> {
    if matches!(
        record.content_type,
        ContentType::ChangeCipherSpec | ContentType::Alert
    ) {
        return plain_data(record, true);
    }
    let (content_type, data) = read.open(record)?;
    match content_type {
        ContentType::Handshake if !data.is_empty() => Ok(Some(data)),
        ContentType::Alert => tls13_alert_error(data).map_or(Ok(None), Err),
        _ => Err(TlsError::UnexpectedMessage),
    }
}

/// Accepting arbitrary bytes would open a path through.
pub(super) fn is_ccs(record: &TlsRecord<'_>) -> bool {
    record.content_type == ContentType::ChangeCipherSpec
        && record.version == LEGACY_VERSION
        && record.fragment == [1]
}

/// At a key change the message must end at the record boundary.
pub(super) fn parse_exact_handshake(bytes: &[u8]) -> Result<HandshakeMsg, TlsError> {
    let (message, used) = HandshakeMsg::parse(bytes)?.ok_or(TlsError::Decode)?;
    if used != bytes.len() {
        return Err(TlsError::UnexpectedMessage);
    }
    Ok(message)
}

#[cfg(test)]
#[path = "../../tests/unit/conn/io.rs"]
mod tests;
