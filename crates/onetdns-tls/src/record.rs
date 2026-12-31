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

pub(crate) fn header(content_type: ContentType, len: usize) -> [u8; HEADER_LEN] {
    let [version_high, version_low] = LEGACY_VERSION.to_be_bytes();
    let [len_high, len_low] = (len as u16).to_be_bytes();
    [content_type.0, version_high, version_low, len_high, len_low]
}

/// What is no TLS fails here rather than hold its connection.
pub(crate) fn fragment_len(header: [u8; HEADER_LEN]) -> Result<usize, TlsError> {
    let [content_type, _, _, high, low] = header;
    if !(ContentType::ChangeCipherSpec.0..=ContentType::ApplicationData.0).contains(&content_type) {
        return Err(TlsError::UnexpectedMessage);
    }
    let len = usize::from(u16::from_be_bytes([high, low]));
    if len > MAX_CIPHERTEXT {
        return Err(TlsError::RecordOverflow);
    }
    Ok(len)
}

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

    /// None means wait, not an error.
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

#[derive(Default)]
pub struct RecordReader {
    buf: Vec<u8>,
    /// Dropped when more bytes come, so many small records move the buffer once.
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
