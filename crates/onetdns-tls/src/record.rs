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

/// The header of a record whose fragment is `len` bytes long.
pub(crate) fn header(content_type: ContentType, len: usize) -> [u8; 5] {
    let [version_high, version_low] = LEGACY_VERSION.to_be_bytes();
    let [len_high, len_low] = (len as u16).to_be_bytes();
    [content_type.0, version_high, version_low, len_high, len_low]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsRecord {
    pub content_type: ContentType,
    pub version: u16,
    pub fragment: Vec<u8>,
}

#[cfg(test)]
impl TlsRecord {
    /// The one record `wire` holds.
    pub(crate) fn from_wire(wire: &[u8]) -> Self {
        let (record, used) = Self::parse(wire).unwrap().unwrap();
        assert_eq!(used, wire.len());
        record
    }
}

impl TlsRecord {
    pub fn new(content_type: ContentType, fragment: Vec<u8>) -> Self {
        Self {
            content_type,
            version: LEGACY_VERSION,
            fragment,
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.content_type.0);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&(self.fragment.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.fragment);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(5 + self.fragment.len());
        self.encode_into(&mut v);
        v
    }

    /// None when the record is incomplete; that means wait, not an error.
    pub fn parse(buf: &[u8]) -> Result<Option<(TlsRecord, usize)>, TlsError> {
        if buf.len() < 5 {
            return Ok(None);
        }
        let content_type = ContentType(buf[0]);
        let version = u16::from_be_bytes([buf[1], buf[2]]);
        let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        if len > MAX_CIPHERTEXT {
            return Err(TlsError::RecordOverflow);
        }
        if buf.len() < 5 + len {
            return Ok(None);
        }
        Ok(Some((
            TlsRecord {
                content_type,
                version,
                fragment: buf[5..5 + len].to_vec(),
            },
            5 + len,
        )))
    }
}

/// The most bytes a first ClientHello can fill: the longest the protocol allows, sent one byte a
/// record. [`ClientHelloScan`] refuses a record that carries none of it or anything past it.
pub const MAX_CLIENT_HELLO_PREFIX: usize = (5 + 1) * (4 + HandshakeType::ClientHello.max_len());

#[cfg(test)]
thread_local! {
    /// So tests can pin how often a record is checked.
    static RECORDS_CHECKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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
            let Some(record_header) = prefix.get(start..start + 5) else {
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
            let Some(payload) = prefix.get(start + 5..start + 5 + record_len) else {
                return Ok(false);
            };
            #[cfg(test)]
            RECORDS_CHECKED.with(|checked| checked.set(checked.get() + 1));
            self.next_record = start + 5 + record_len;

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

    pub fn next_record(&mut self) -> Result<Option<TlsRecord>, TlsError> {
        let Some((record, len)) = TlsRecord::parse(&self.buf[self.consumed..])? else {
            return Ok(None);
        };
        self.consumed += len;
        Ok(Some(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake_record(payload: &[u8]) -> Vec<u8> {
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        record.extend_from_slice(payload);
        record
    }

    #[test]
    /// Records already read are dropped when more bytes come, so a long connection keeps only what
    /// it has not read.
    fn a_record_reader_keeps_only_unread_bytes() {
        let record = TlsRecord::new(ContentType::ApplicationData, vec![0; 100]).encode();
        let mut reader = RecordReader::new();
        for _ in 0..1000 {
            reader.feed(&record);
            assert!(reader.next_record().unwrap().is_some());
        }
        reader.feed(&record[..3]);
        assert_eq!(
            reader.buf.len(),
            3,
            "읽은 레코드를 버리지 않고 쌓아 두었습니다"
        );
    }

    #[test]
    /// However its bytes arrive, the ClientHello is complete exactly when its last record is, and
    /// what follows it is left to the handshake.
    fn a_client_hello_is_complete_with_its_last_record_however_it_arrives() {
        let hello = [1, 0, 0, 6, 3, 3, 0, 0, 0, 0];
        let mut wire = handshake_record(&hello[..2]);
        wire.extend(handshake_record(&hello[2..7]));
        wire.extend(handshake_record(&hello[7..]));
        let complete_at = wire.len();
        wire.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        let mut scan = ClientHelloScan::default();
        for end in 0..=wire.len() {
            assert_eq!(
                scan.complete(&wire[..end]),
                Ok(end >= complete_at),
                "{end}바이트까지 받았을 때"
            );
        }
    }

    #[test]
    /// The longest ClientHello the protocol allows, cut into one-byte records and sent a byte at a
    /// time, ends exactly at the prefix limit, and each record is checked once rather than once
    /// per arrival.
    fn the_longest_client_hello_in_one_byte_records_fills_the_prefix() {
        let body = HandshakeType::ClientHello.max_len();
        let [_, high, middle, low] = u32::try_from(body).unwrap().to_be_bytes();
        let wire: Vec<u8> = [1, high, middle, low]
            .into_iter()
            .chain(std::iter::repeat_n(0, body))
            .flat_map(|byte| handshake_record(&[byte]))
            .collect();
        assert_eq!(wire.len(), MAX_CLIENT_HELLO_PREFIX);
        RECORDS_CHECKED.with(|checked| checked.set(0));
        let mut scan = ClientHelloScan::default();
        for end in 0..wire.len() {
            assert_eq!(
                scan.complete(&wire[..end]),
                Ok(false),
                "{end}바이트까지 받았을 때"
            );
        }
        assert_eq!(scan.complete(&wire), Ok(true));
        assert_eq!(
            RECORDS_CHECKED.with(std::cell::Cell::get),
            4 + body,
            "레코드마다 한 번만 검사해야 합니다"
        );
    }

    #[test]
    /// A ClientHello longer than the protocol allows, or a record running past the end of the
    /// ClientHello, fails on its header before the bytes it announces arrive.
    fn a_header_past_the_client_hello_is_refused() {
        let longest = HandshakeType::ClientHello.max_len();
        for (len, expected) in [
            (longest, Ok(false)),
            (
                longest + 1,
                Err("TLS ClientHello is longer than the protocol allows"),
            ),
        ] {
            let [_, high, middle, low] = u32::try_from(len).unwrap().to_be_bytes();
            let header = handshake_record(&[1, high, middle, low]);
            assert_eq!(
                ClientHelloScan::default().complete(&header),
                expected,
                "{len}바이트 ClientHello"
            );
        }
        let past_the_end = Err("A TLS record runs past the end of the ClientHello");
        // Two bytes of body follow the header, and the next record announces three.
        let mut wire = handshake_record(&[1, 0, 0, 2]);
        wire.extend_from_slice(&[22, 3, 1, 0, 3]);
        assert_eq!(ClientHelloScan::default().complete(&wire), past_the_end);
        // The record that completes the header holds a byte past the one-byte body.
        let wire = handshake_record(&[1, 0, 0, 1, 0, 0]);
        assert_eq!(ClientHelloScan::default().complete(&wire), past_the_end);
    }
}
