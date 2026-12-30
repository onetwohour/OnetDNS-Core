//! TLS record framing: the byte stream is split into records, each tagged with a type and a length.
//!
//! Lengths are capped; otherwise one length field could hold this side's memory.

use crate::handshake::HandshakeType;
use crate::TlsError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentType(pub u8);

#[allow(non_upper_case_globals)]
impl ContentType {
    /// A dummy in TLS 1.3, kept for compatibility.
    pub const ChangeCipherSpec: ContentType = ContentType(20);
    pub const Alert: ContentType = ContentType(21);
    pub const Handshake: ContentType = ContentType(22);
    /// In TLS 1.3 everything encrypted is disguised as this type.
    pub const ApplicationData: ContentType = ContentType(23);
}

pub const MAX_FRAGMENT: usize = 1 << 14;
/// Leaves room for the tag and expansion.
pub const MAX_CIPHERTEXT: usize = MAX_FRAGMENT + 256;

/// TLS 1.3 uses it too, for compatibility.
pub const LEGACY_VERSION: u16 = 0x0303;

pub(crate) const HEADER_LEN: usize = 5;

/// The header of a record whose fragment is `len` bytes long.
pub(crate) fn header(content_type: ContentType, len: usize) -> [u8; HEADER_LEN] {
    let [version_high, version_low] = LEGACY_VERSION.to_be_bytes();
    let [len_high, len_low] = (len as u16).to_be_bytes();
    [content_type.0, version_high, version_low, len_high, len_low]
}

/// How long the fragment behind `header` is.
pub(crate) fn fragment_len(header: [u8; HEADER_LEN]) -> Result<usize, TlsError> {
    let [.., high, low] = header;
    let len = usize::from(u16::from_be_bytes([high, low]));
    if len > MAX_CIPHERTEXT {
        return Err(TlsError::RecordOverflow);
    }
    Ok(len)
}

/// A record in the buffer it arrived in, which opening it decrypts in place.
#[derive(Debug, PartialEq, Eq)]
pub struct TlsRecord<'a> {
    pub content_type: ContentType,
    pub version: u16,
    pub fragment: &'a mut [u8],
}

impl<'a> TlsRecord<'a> {
    pub(crate) fn new(header: [u8; HEADER_LEN], fragment: &'a mut [u8]) -> Self {
        let [content_type, version_high, version_low, ..] = header;
        Self {
            content_type: ContentType(content_type),
            version: u16::from_be_bytes([version_high, version_low]),
            fragment,
        }
    }

    /// The record at the front of `buf`, and how many bytes it takes. None when the record is
    /// incomplete; that means wait, not an error.
    pub fn parse(buf: &'a mut [u8]) -> Result<Option<(Self, usize)>, TlsError> {
        let Some((&mut header, rest)) = buf.split_first_chunk_mut() else {
            return Ok(None);
        };
        let len = fragment_len(header)?;
        let Some(fragment) = rest.get_mut(..len) else {
            return Ok(None);
        };
        Ok(Some((Self::new(header, fragment), HEADER_LEN + len)))
    }
}

/// The most bytes a first ClientHello can fill: the longest the protocol allows, sent one byte a
/// record. [`ClientHelloScan`] refuses a record that carries none of it or anything past it.
pub const MAX_CLIENT_HELLO_PREFIX: usize =
    (HEADER_LEN + 1) * (4 + HandshakeType::ClientHello.max_len());

/// Follows the first ClientHello as it arrives, so a server can hold a new connection without a
/// thread until the handshake can run without waiting. Checks lengths and types only; the handshake
/// still parses the message. Each record is checked once however its bytes arrive, so a ClientHello
/// cut into one-byte records costs time linear in its length.
#[derive(Default)]
pub struct ClientHelloScan {
    /// Where the first record not yet checked starts.
    next_record: usize,
    /// The header of the handshake message, which may span records.
    handshake_header: [u8; 4],
    /// Handshake bytes in the records checked.
    handshake_bytes: usize,
    /// The whole message with its header, known once the header is in.
    total: Option<usize>,
}

impl ClientHelloScan {
    /// Whether `prefix` holds the whole ClientHello. Each call passes the prefix of the last one
    /// with any new bytes after it. The error says what is wrong with the prefix. A ClientHello
    /// longer than the protocol allows, or a record running past its end, fails on its header, so
    /// one not refused ends within [`MAX_CLIENT_HELLO_PREFIX`].
    pub fn complete(&mut self, prefix: &[u8]) -> Result<bool, &'static str> {
        const PAST_THE_END: &str = "A TLS record runs past the end of the ClientHello";
        loop {
            if self
                .total
                .is_some_and(|total| self.handshake_bytes >= total)
            {
                return Ok(true);
            }
            let start = self.next_record;
            let Some(record_header) = prefix.get(start..start + HEADER_LEN) else {
                return Ok(false);
            };
            if record_header[0] != 22 || record_header[1] != 3 {
                return Err("The first TLS message must be a handshake record");
            }
            let record_len = usize::from(u16::from_be_bytes([record_header[3], record_header[4]]));
            if record_len == 0 || record_len > MAX_FRAGMENT {
                return Err("TLS record length is out of range");
            }
            if self
                .total
                .is_some_and(|total| self.handshake_bytes + record_len > total)
            {
                return Err(PAST_THE_END);
            }
            let end = start + HEADER_LEN + record_len;
            let Some(payload) = prefix.get(start + HEADER_LEN..end) else {
                return Ok(false);
            };
            #[cfg(test)]
            tests::RECORDS_CHECKED.with(|checked| checked.set(checked.get() + 1));
            self.next_record = end;

            let have = self.handshake_bytes.min(self.handshake_header.len());
            let copy = (self.handshake_header.len() - have).min(payload.len());
            self.handshake_header[have..have + copy].copy_from_slice(&payload[..copy]);
            self.handshake_bytes += payload.len();
            if self.total.is_none() && self.handshake_bytes >= self.handshake_header.len() {
                let [kind, high, middle, low] = self.handshake_header.map(usize::from);
                if kind != 1 {
                    return Err("The first TLS handshake message must be a ClientHello");
                }
                let len = (high << 16) | (middle << 8) | low;
                if len > HandshakeType::ClientHello.max_len() {
                    return Err("TLS ClientHello is longer than the protocol allows");
                }
                let total = self.handshake_header.len() + len;
                if self.handshake_bytes > total {
                    return Err(PAST_THE_END);
                }
                self.total = Some(total);
            }
        }
    }
}

#[derive(Default)]
pub struct RecordReader {
    buf: Vec<u8>,
    /// Bytes at the front of `buf` already returned as records. They are dropped when more bytes
    /// come, so a read of many small records moves the buffer once rather than once per record.
    consumed: usize,
}

impl RecordReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.buf.drain(..self.consumed);
        self.consumed = 0;
        self.buf.extend_from_slice(data);
    }

    pub fn next_record(&mut self) -> Result<Option<TlsRecord<'_>>, TlsError> {
        let Some((record, len)) = TlsRecord::parse(&mut self.buf[self.consumed..])? else {
            return Ok(None);
        };
        self.consumed += len;
        Ok(Some(record))
    }

    /// Gives back the buffer. False when part of a record waits in it.
    pub fn release(&mut self) -> bool {
        let done = self.consumed == self.buf.len();
        if done {
            *self = Self::default();
        }
        done
    }
}

#[cfg(test)]
#[path = "../tests/unit/record.rs"]
mod tests;
