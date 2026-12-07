//! The header around every file: its format, the input it was built from, and the payload's length
//! and hash, all checked before any of the payload is decoded.

use std::io::{BufReader, Read, Seek, SeekFrom, Write};

use sha2::{Digest, Sha256};

use super::{CacheError, CacheWriteError, MAX_CACHE_BYTES};
use crate::compact::DecodeInput;

pub(super) fn tag_of(layout: &str) -> [u8; 4] {
    let digest: [u8; 32] = Sha256::digest(layout.as_bytes()).into();
    [digest[0], digest[1], digest[2], digest[3]]
}

pub(super) fn seal(
    magic: &[u8; 8],
    layout: &str,
    fingerprint: [u8; 32],
    payload_len: usize,
    payload_digest: [u8; 32],
) -> [u8; HEADER_BYTES] {
    let mut header = [0u8; HEADER_BYTES];
    header[..8].copy_from_slice(magic);
    header[8..12].copy_from_slice(&tag_of(layout));
    header[12..44].copy_from_slice(&fingerprint);
    header[44..52].copy_from_slice(&(payload_len as u64).to_le_bytes());
    header[52..].copy_from_slice(&payload_digest);
    header
}

/// Checks the header against what the caller expects and the payload against its hash, and returns
/// the payload.
pub(super) fn unseal<'a>(
    encoded: &'a [u8],
    magic: &[u8; 8],
    layout: &str,
    expected_fingerprint: [u8; 32],
) -> Result<&'a [u8], CacheError> {
    let digest = check_header(encoded, encoded.len(), magic, layout, expected_fingerprint)?;
    let payload = &encoded[HEADER_BYTES..];
    let actual_digest: [u8; 32] = Sha256::digest(payload).into();
    if digest != actual_digest {
        return Err(CacheError::new(
            "Compiled filter cache integrity check failed",
        ));
    }
    Ok(payload)
}

/// Checks a header against what the caller expects and against the file's length, and returns the
/// payload hash it declares.
fn check_header(
    header: &[u8],
    total_len: usize,
    magic: &[u8; 8],
    layout: &str,
    expected_fingerprint: [u8; 32],
) -> Result<[u8; 32], CacheError> {
    if !(HEADER_BYTES..=MAX_CACHE_BYTES).contains(&total_len) || header.len() < HEADER_BYTES {
        return Err(CacheError::new(
            "Compiled filter cache file size is invalid",
        ));
    }
    if header.get(..8) != Some(magic.as_slice()) {
        return Err(CacheError::new(
            "Compiled filter cache file magic does not match",
        ));
    }
    if header[8..12] != tag_of(layout) {
        return Err(CacheError::new(
            "Compiled filter cache layout differs from the current layout",
        ));
    }
    if header[12..44] != expected_fingerprint {
        return Err(CacheError::new(
            "Compiled filter cache input fingerprint does not match",
        ));
    }
    let payload_len = u64::from_le_bytes(
        header[44..52]
            .try_into()
            .map_err(|_| CacheError::new("Invalid compiled filter cache header"))?,
    );
    let payload_len = usize::try_from(payload_len).map_err(|_| {
        CacheError::new("Compiled filter cache declares a data size that cannot be handled")
    })?;
    if HEADER_BYTES.checked_add(payload_len) != Some(total_len) {
        return Err(CacheError::new(
            "Compiled filter cache data length does not match the file size",
        ));
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&header[52..HEADER_BYTES]);
    Ok(digest)
}

const READ_FAILED: &str = "Could not read the compiled filter cache";

/// Checks the header, hashes the payload in a first pass over `file`, and returns to the payload's
/// start, so the payload is decoded only once it is known to be intact.
pub(super) fn open_sealed<'f, R: Read + Seek>(
    file: &'f mut R,
    magic: &[u8; 8],
    layout: &str,
    expected_fingerprint: [u8; 32],
) -> Result<FileInput<BufReader<&'f mut R>>, CacheError> {
    let io = |_| CacheError::new(READ_FAILED);
    let total = file.seek(SeekFrom::End(0)).map_err(io)?;
    let total = usize::try_from(total).unwrap_or(usize::MAX);
    file.seek(SeekFrom::Start(0)).map_err(io)?;
    let mut header = Vec::with_capacity(HEADER_BYTES);
    (&mut *file)
        .take(HEADER_BYTES as u64)
        .read_to_end(&mut header)
        .map_err(io)?;
    let digest = check_header(&header, total, magic, layout, expected_fingerprint)?;

    let payload_len = total - HEADER_BYTES;
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; STREAM_BUFFER_BYTES];
    let mut left = payload_len;
    while left > 0 {
        let len = left.min(chunk.len());
        file.read_exact(&mut chunk[..len]).map_err(io)?;
        hasher.update(&chunk[..len]);
        left -= len;
    }
    let actual_digest: [u8; 32] = hasher.finalize().into();
    if digest != actual_digest {
        return Err(CacheError::new(
            "Compiled filter cache integrity check failed",
        ));
    }
    file.seek(SeekFrom::Start(HEADER_BYTES as u64))
        .map_err(io)?;
    Ok(FileInput {
        reader: BufReader::with_capacity(STREAM_BUFFER_BYTES, file),
        buffer: Vec::new(),
        remaining: payload_len,
    })
}

/// A payload read as it is decoded. Small fields pass through one reused buffer; large arrays are
/// read straight into their own.
pub(super) struct FileInput<R> {
    reader: R,
    buffer: Vec<u8>,
    remaining: usize,
}

impl<R: Read> FileInput<R> {
    fn advance(&mut self, len: usize) -> Result<(), &'static str> {
        self.remaining = self
            .remaining
            .checked_sub(len)
            .ok_or("Compact map data is truncated")?;
        Ok(())
    }
}

impl<R: Read> DecodeInput for FileInput<R> {
    fn take(&mut self, len: usize) -> Result<&[u8], &'static str> {
        self.advance(len)?;
        self.buffer.clear();
        self.buffer
            .try_reserve(len)
            .map_err(|_| "Out of memory reading the compiled filter cache")?;
        self.buffer.resize(len, 0);
        self.reader
            .read_exact(&mut self.buffer)
            .map_err(|_| READ_FAILED)?;
        Ok(&self.buffer)
    }

    fn take_vec(&mut self, len: usize, error: &'static str) -> Result<Vec<u8>, &'static str> {
        self.advance(len)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).map_err(|_| error)?;
        bytes.resize(len, 0);
        self.reader
            .read_exact(&mut bytes)
            .map_err(|_| READ_FAILED)?;
        Ok(bytes)
    }

    fn remaining(&self) -> usize {
        self.remaining
    }
}

/// Magic, layout tag, fingerprint, length, and hash.
pub(super) const HEADER_BYTES: usize = 8 + 4 + 32 + 8 + 32;

const STREAM_BUFFER_BYTES: usize = 64 * 1024;

pub(super) struct PayloadStream<'a, W> {
    output: &'a mut W,
    digest: Sha256,
    buffer: Vec<u8>,
    len: usize,
    error: Option<std::io::Error>,
    overflowed: bool,
}

impl<'a, W: Write> PayloadStream<'a, W> {
    pub(super) fn new(output: &'a mut W) -> Self {
        Self {
            output,
            digest: Sha256::new(),
            buffer: Vec::with_capacity(STREAM_BUFFER_BYTES),
            len: 0,
            error: None,
            overflowed: false,
        }
    }

    pub(super) fn write(&mut self, bytes: &[u8]) {
        if self.error.is_some() || self.overflowed {
            return;
        }
        let Some(next_len) = self.len.checked_add(bytes.len()) else {
            self.overflowed = true;
            return;
        };
        if next_len > MAX_CACHE_BYTES - HEADER_BYTES {
            self.overflowed = true;
            return;
        }
        self.len = next_len;

        if bytes.len() >= STREAM_BUFFER_BYTES {
            self.flush();
            self.write_direct(bytes);
            return;
        }
        if self.buffer.len() + bytes.len() > STREAM_BUFFER_BYTES {
            self.flush();
        }
        if self.error.is_none() {
            self.buffer.extend_from_slice(bytes);
        }
    }

    /// Large chunks skip the buffer.
    fn write_direct(&mut self, bytes: &[u8]) {
        if self.error.is_some() {
            return;
        }
        if let Err(error) = self.output.write_all(bytes) {
            self.error = Some(error);
            return;
        }
        self.digest.update(bytes);
    }

    fn flush(&mut self) {
        if self.buffer.is_empty() || self.error.is_some() {
            return;
        }
        if let Err(error) = self.output.write_all(&self.buffer) {
            self.error = Some(error);
            self.buffer.clear();
            return;
        }
        self.digest.update(&self.buffer);
        self.buffer.clear();
    }

    pub(super) fn u16(&mut self, value: u16) {
        self.write(&value.to_le_bytes());
    }

    pub(super) fn len(&mut self, value: usize, max: usize) -> Result<(), CacheError> {
        if value > max {
            return Err(CacheError::new(
                "Compiled filter cache has too many entries",
            ));
        }
        let value = u32::try_from(value)
            .map_err(|_| CacheError::new("Compiled filter cache has too many entries"))?;
        self.write(&value.to_le_bytes());
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<(usize, [u8; 32]), CacheWriteError> {
        if self.overflowed {
            return Err(CacheError::new("Compiled filter cache is too large").into());
        }
        self.flush();
        if let Some(error) = self.error {
            return Err(error.into());
        }
        Ok((self.len, self.digest.finalize().into()))
    }
}
