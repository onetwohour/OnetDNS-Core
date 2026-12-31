use std::collections::BTreeMap;
use std::io::Read;

use onetdns_proto::{Name, RData, Reader as DnsReader, RecordType, Writer as DnsWriter};

use super::CacheError;
use crate::engine::FilterLoadReport;

pub(super) fn encoded_len(value: usize) -> Result<[u8; 4], CacheError> {
    u32::try_from(value)
        .map(u32::to_le_bytes)
        .map_err(|_| CacheError::new("Compiled filter cache has too many entries"))
}

pub(super) struct Encoder<'a> {
    output: &'a mut dyn FnMut(&[u8]),
}

impl<'a> Encoder<'a> {
    pub(super) fn new(output: &'a mut dyn FnMut(&[u8])) -> Self {
        Self { output }
    }

    pub(super) fn write(&mut self, bytes: &[u8]) {
        (self.output)(bytes);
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

    pub(super) fn u64(&mut self, value: u64) {
        self.write(&value.to_le_bytes());
    }

    pub(super) fn len(&mut self, value: usize) -> Result<(), CacheError> {
        self.write(&encoded_len(value)?);
        Ok(())
    }

    pub(super) fn blob(&mut self, value: &[u8]) -> Result<(), CacheError> {
        self.len(value.len())?;
        self.write(value);
        Ok(())
    }

    pub(super) fn string(&mut self, value: &str) -> Result<(), CacheError> {
        self.blob(value.as_bytes())
    }
}

const TRUNCATED: CacheError = CacheError("Compiled filter cache is truncated");
pub(super) const READ_FAILED: CacheError = CacheError("Could not read the compiled filter cache");

pub(super) struct Decoder<R> {
    input: R,
    left: usize,
    taken: Vec<u8>,
}

impl<R: Read> Decoder<R> {
    pub(super) fn new(input: R, left: usize) -> Self {
        Self {
            input,
            left,
            taken: Vec::new(),
        }
    }

    pub(super) fn left(&self) -> usize {
        self.left
    }

    pub(super) fn take(&mut self, count: usize) -> Result<&[u8], CacheError> {
        let mut taken = std::mem::take(&mut self.taken);
        self.fill(&mut taken, count)?;
        self.taken = taken;
        Ok(&self.taken)
    }

    pub(super) fn take_vec(&mut self, count: usize) -> Result<Vec<u8>, CacheError> {
        let mut taken = Vec::new();
        self.fill(&mut taken, count)?;
        Ok(taken)
    }

    fn fill(&mut self, taken: &mut Vec<u8>, count: usize) -> Result<(), CacheError> {
        self.left = self.left.checked_sub(count).ok_or(TRUNCATED)?;
        taken.clear();
        taken
            .try_reserve_exact(count)
            .map_err(|_| CacheError::new("Out of memory loading compiled filter cache entries"))?;
        taken.resize(count, 0);
        self.input.read_exact(taken).map_err(|_| READ_FAILED)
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

    pub(super) fn u64(&mut self) -> Result<u64, CacheError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(
            |_| CacheError::new("Could not read a 64-bit integer from the compiled filter cache"),
        )?))
    }

    pub(super) fn size(&mut self) -> Result<usize, CacheError> {
        self.u64()?.try_into().map_err(|_| TRUNCATED)
    }

    pub(super) fn count(&mut self, least_bytes: usize) -> Result<usize, CacheError> {
        let count = self.u32()? as usize;
        if count > self.left / least_bytes {
            return Err(TRUNCATED);
        }
        Ok(count)
    }

    pub(super) fn blob(&mut self) -> Result<&[u8], CacheError> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    pub(super) fn string(&mut self) -> Result<String, CacheError> {
        let bytes = self.blob()?;
        let value = std::str::from_utf8(bytes)
            .map_err(|_| CacheError::new("Invalid string in compiled filter cache"))?;
        Ok(value.to_owned())
    }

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
    w.len(values.len())?;
    for value in values {
        encode(w, value)?;
    }
    Ok(())
}

pub(super) fn decode_vec<R: Read, T>(
    r: &mut Decoder<R>,
    mut decode: impl FnMut(&mut Decoder<R>) -> Result<T, CacheError>,
) -> Result<Vec<T>, CacheError> {
    let count = r.count(1)?;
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

pub(super) fn decode_strings(r: &mut Decoder<impl Read>) -> Result<Vec<String>, CacheError> {
    decode_vec(r, |r| r.string())
}

pub(super) fn encode_record_types(
    w: &mut Encoder<'_>,
    types: &[RecordType],
) -> Result<(), CacheError> {
    w.len(types.len())?;
    for rtype in types {
        w.u16(rtype.0);
    }
    Ok(())
}

pub(super) fn decode_record_types(
    r: &mut Decoder<impl Read>,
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
    w.len(report.unsupported_modifier.len())?;
    for (modifier, count) in &report.unsupported_modifier {
        w.string(modifier)?;
        w.u64(*count);
    }
    Ok(())
}

pub(super) fn decode_report(r: &mut Decoder<impl Read>) -> Result<FilterLoadReport, CacheError> {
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
    w.blob(&wire.buf)
}

pub(super) fn decode_name(r: &mut Decoder<impl Read>) -> Result<Name, CacheError> {
    let bytes = r.blob()?;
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
    w.blob(&wire.buf)
}

pub(super) fn decode_rdata(r: &mut Decoder<impl Read>) -> Result<RData, CacheError> {
    let rtype = RecordType(r.u16()?);
    let bytes = r.blob()?;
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

pub(super) fn decode_option<R: Read, T>(
    r: &mut Decoder<R>,
    decode: impl FnOnce(&mut Decoder<R>) -> Result<T, CacheError>,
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
#[path = "../../tests/unit/cache/codec.rs"]
mod tests;
