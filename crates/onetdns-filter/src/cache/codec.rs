//! Values in a payload: integers, lengths, strings, vectors, and the DNS values and load report
//! both kinds of file store.

use std::collections::BTreeMap;

use onetdns_proto::{Name, RData, Reader as DnsReader, RecordType, Writer as DnsWriter};

use super::CacheError;
use crate::compact::DecodeInput;
use crate::engine::FilterLoadReport;

pub(super) const MAX_ITEMS: usize = 5_000_000;
pub(super) const MAX_STRING_BYTES: usize = 64 * 1024 * 1024;

#[derive(Default)]
pub(super) struct Encoder<'a> {
    pub(super) bytes: Vec<u8>,
    chunks: Option<&'a mut dyn FnMut(&[u8])>,
}

impl<'a> Encoder<'a> {
    pub(super) fn streaming(chunks: &'a mut dyn FnMut(&[u8])) -> Self {
        Self {
            bytes: Vec::new(),
            chunks: Some(chunks),
        }
    }

    pub(super) fn write(&mut self, bytes: &[u8]) {
        if let Some(chunks) = &mut self.chunks {
            chunks(bytes);
        } else {
            self.bytes.extend_from_slice(bytes);
        }
    }

    pub(super) fn u8(&mut self, value: u8) {
        self.write(&[value]);
    }

    pub(super) fn u16(&mut self, value: u16) {
        self.write(&value.to_le_bytes());
    }

    pub(super) fn u32(&mut self, value: u32) {
        self.write(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.write(&value.to_le_bytes());
    }

    pub(super) fn len(&mut self, value: usize, max: usize) -> Result<(), CacheError> {
        if value > max {
            return Err(CacheError::new(
                "Compiled filter cache has too many entries",
            ));
        }
        self.u32(
            u32::try_from(value)
                .map_err(|_| CacheError::new("Compiled filter cache has too many entries"))?,
        );
        Ok(())
    }

    fn blob(&mut self, value: &[u8], max: usize) -> Result<(), CacheError> {
        self.len(value.len(), max)?;
        self.write(value);
        Ok(())
    }

    pub(super) fn string(&mut self, value: &str) -> Result<(), CacheError> {
        self.blob(value.as_bytes(), MAX_STRING_BYTES)
    }

    pub(super) fn varint(&mut self, mut value: u32) {
        let mut bytes = [0u8; 5];
        let mut len = 0;
        loop {
            let low = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                bytes[len] = low;
                len += 1;
                break;
            }
            bytes[len] = low | 0x80;
            len += 1;
        }
        self.write(&bytes[..len]);
    }
}

/// Every read is bounds-checked.
pub(super) struct Decoder<I> {
    pub(super) input: I,
}

impl<I: DecodeInput> Decoder<I> {
    pub(super) fn new(input: I) -> Self {
        Self { input }
    }

    /// Fails when too short.
    pub(super) fn take(&mut self, count: usize) -> Result<&[u8], CacheError> {
        if count > self.input.remaining() {
            return Err(CacheError::new("Compiled filter cache is truncated"));
        }
        self.input.take(count).map_err(CacheError::new)
    }

    pub(super) fn u8(&mut self) -> Result<u8, CacheError> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn u16(&mut self) -> Result<u16, CacheError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().map_err(
            |_| CacheError::new("Could not read a 16-bit integer from the compiled filter cache"),
        )?))
    }

    pub(super) fn u32(&mut self) -> Result<u32, CacheError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(
            |_| CacheError::new("Could not read a 32-bit integer from the compiled filter cache"),
        )?))
    }

    fn u64(&mut self) -> Result<u64, CacheError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(
            |_| CacheError::new("Could not read a 64-bit integer from the compiled filter cache"),
        )?))
    }

    pub(super) fn len(&mut self, max: usize) -> Result<usize, CacheError> {
        let value = self.u32()? as usize;
        if value > max {
            return Err(CacheError::new(
                "Compiled filter cache has too many entries",
            ));
        }
        Ok(value)
    }

    fn blob(&mut self, max: usize) -> Result<&[u8], CacheError> {
        let len = self.len(max)?;
        self.take(len)
    }

    pub(super) fn string(&mut self) -> Result<String, CacheError> {
        let bytes = self.blob(MAX_STRING_BYTES)?;
        let value = std::str::from_utf8(bytes)
            .map_err(|_| CacheError::new("Invalid string in compiled filter cache"))?;
        Ok(value.to_owned())
    }

    pub(super) fn varint(&mut self) -> Result<u32, CacheError> {
        let mut value = 0u64;
        for shift in [0, 7, 14, 21, 28] {
            let byte = self.u8()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return u32::try_from(value)
                    .map_err(|_| CacheError::new("Oversized number in compiled filter cache"));
            }
        }
        Err(CacheError::new("Oversized number in compiled filter cache"))
    }

    /// Values other than 0 and 1 are errors.
    pub(super) fn boolean(&mut self) -> Result<bool, CacheError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CacheError::new("Invalid boolean in compiled filter cache")),
        }
    }
}

pub(super) fn encode_vec<T>(
    w: &mut Encoder<'_>,
    values: &[T],
    mut encode: impl FnMut(&mut Encoder<'_>, &T) -> Result<(), CacheError>,
) -> Result<(), CacheError> {
    w.len(values.len(), MAX_ITEMS)?;
    for value in values {
        encode(w, value)?;
    }
    Ok(())
}

pub(super) fn decode_vec<I: DecodeInput, T>(
    r: &mut Decoder<I>,
    mut decode: impl FnMut(&mut Decoder<I>) -> Result<T, CacheError>,
) -> Result<Vec<T>, CacheError> {
    let count = r.len(MAX_ITEMS)?;
    // Every element starts with at least one byte, so a count the input cannot hold is rejected
    // before anything is reserved for it.
    if count > r.input.remaining() {
        return Err(CacheError::new("Compiled filter cache is truncated"));
    }
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| CacheError::new("Out of memory loading compiled filter cache entries"))?;
    for _ in 0..count {
        values.push(decode(r)?);
    }
    Ok(values)
}

pub(super) fn encode_strings(w: &mut Encoder<'_>, values: &[String]) -> Result<(), CacheError> {
    encode_vec(w, values, |w, value| w.string(value))
}

pub(super) fn decode_strings(r: &mut Decoder<impl DecodeInput>) -> Result<Vec<String>, CacheError> {
    decode_vec(r, |r| r.string())
}

pub(super) fn encode_record_types(
    w: &mut Encoder<'_>,
    types: &[RecordType],
) -> Result<(), CacheError> {
    w.len(types.len(), MAX_ITEMS)?;
    for rtype in types {
        w.u16(rtype.0);
    }
    Ok(())
}

pub(super) fn decode_record_types(
    r: &mut Decoder<impl DecodeInput>,
) -> Result<Vec<RecordType>, CacheError> {
    decode_vec(r, |r| Ok(RecordType(r.u16()?)))
}

pub(super) fn encode_report(
    w: &mut Encoder<'_>,
    report: &FilterLoadReport,
) -> Result<(), CacheError> {
    for value in [
        report.rules_total,
        report.rules_skipped,
        report.invalid_regex,
        report.invalid_pattern,
        report.not_applicable,
    ] {
        w.u64(value);
    }
    w.len(report.unsupported_modifier.len(), MAX_ITEMS)?;
    for (modifier, count) in &report.unsupported_modifier {
        w.string(modifier)?;
        w.u64(*count);
    }
    Ok(())
}

pub(super) fn decode_report(
    r: &mut Decoder<impl DecodeInput>,
) -> Result<FilterLoadReport, CacheError> {
    let rules_total = r.u64()?;
    let rules_skipped = r.u64()?;
    let invalid_regex = r.u64()?;
    let invalid_pattern = r.u64()?;
    let not_applicable = r.u64()?;
    let entries: Vec<(String, u64)> = decode_vec(r, |r| Ok((r.string()?, r.u64()?)))?;
    let count = entries.len();
    let unsupported_modifier: BTreeMap<_, _> = entries.into_iter().collect();
    if unsupported_modifier.len() != count {
        return Err(CacheError::new(
            "Compiled filter cache has a duplicate report entry",
        ));
    }
    Ok(FilterLoadReport {
        rules_total,
        rules_skipped,
        unsupported_modifier,
        invalid_regex,
        invalid_pattern,
        not_applicable,
    })
}

pub(super) fn encode_name(w: &mut Encoder<'_>, name: &Name) -> Result<(), CacheError> {
    let mut wire = DnsWriter::new();
    name.encode(&mut wire);
    if wire.is_failed() {
        return Err(CacheError::new(
            "Could not encode a DNS name for the filter cache",
        ));
    }
    w.blob(&wire.buf, 255)
}

pub(super) fn decode_name(r: &mut Decoder<impl DecodeInput>) -> Result<Name, CacheError> {
    let bytes = r.blob(255)?;
    let mut wire = DnsReader::new(bytes);
    let name = Name::parse(&mut wire)
        .map_err(|_| CacheError::new("Invalid DNS name in compiled filter cache"))?;
    if wire.remaining() != 0 {
        return Err(CacheError::new(
            "Invalid DNS name length in compiled filter cache",
        ));
    }
    Ok(name)
}

pub(super) fn encode_rdata(w: &mut Encoder<'_>, rdata: &RData) -> Result<(), CacheError> {
    let mut wire = DnsWriter::new();
    rdata.encode(&mut wire);
    if wire.is_failed() {
        return Err(CacheError::new(
            "Could not encode record data for the filter cache",
        ));
    }
    w.u16(rdata.record_type().0);
    w.blob(&wire.buf, u16::MAX as usize)
}

pub(super) fn decode_rdata(r: &mut Decoder<impl DecodeInput>) -> Result<RData, CacheError> {
    let rtype = RecordType(r.u16()?);
    let bytes = r.blob(u16::MAX as usize)?;
    let mut wire = DnsReader::new(bytes);
    let rdata = RData::parse(rtype, &mut wire, bytes.len())
        .map_err(|_| CacheError::new("Invalid record data in compiled filter cache"))?;
    if wire.remaining() != 0 || rdata.record_type() != rtype {
        return Err(CacheError::new(
            "Invalid record data length or format in compiled filter cache",
        ));
    }
    Ok(rdata)
}

/// Prefixed with a presence flag.
pub(super) fn encode_option<T>(
    w: &mut Encoder<'_>,
    value: Option<&T>,
    encode: impl FnOnce(&mut Encoder<'_>, &T) -> Result<(), CacheError>,
) -> Result<(), CacheError> {
    match value {
        Some(value) => {
            w.u8(1);
            encode(w, value)
        }
        None => {
            w.u8(0);
            Ok(())
        }
    }
}

pub(super) fn decode_option<I: DecodeInput, T>(
    r: &mut Decoder<I>,
    decode: impl FnOnce(&mut Decoder<I>) -> Result<T, CacheError>,
) -> Result<Option<T>, CacheError> {
    match r.u8()? {
        0 => Ok(None),
        1 => decode(r).map(Some),
        _ => Err(CacheError::new(
            "Invalid option tag in compiled filter cache",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Three one-byte elements followed by `bytes`.
    fn decode_three(bytes: &[u8]) -> (Result<Vec<u8>, CacheError>, usize) {
        let mut payload = 3u32.to_le_bytes().to_vec();
        payload.extend_from_slice(bytes);
        let mut reads = 0;
        let decoded = decode_vec(&mut Decoder::new(payload.as_slice()), |r| {
            reads += 1;
            r.u8()
        });
        (decoded, reads)
    }

    #[test]
    fn a_count_the_input_cannot_hold_fails_before_any_element_is_read() {
        let (decoded, reads) = decode_three(&[7, 7]);
        assert!(decoded.is_err());
        assert_eq!(reads, 0, "담을 수 없는 개수인데 원소를 읽었습니다");

        let (decoded, reads) = decode_three(&[7, 7, 7]);
        assert_eq!(
            decoded.unwrap(),
            [7, 7, 7],
            "남은 입력에 꼭 맞는 개수는 받아야 합니다"
        );
        assert_eq!(reads, 3);
    }
}
