//! Reads a message in place, without building its names and records.

use crate::RecordType;

/// Its names may point into the message it was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireRecord<'a> {
    pub owner: &'a [u8],
    pub rtype: RecordType,
    pub ttl: u32,
    pub rdata: &'a [u8],
}

pub fn record_at(wire: &[u8], pos: usize) -> Option<(WireRecord<'_>, usize)> {
    let fixed_at = skip_name(wire, pos)?;
    let (fixed, rest) = wire.get(fixed_at..)?.split_first_chunk()?;
    let [t0, t1, _, _, ttl @ .., l0, l1]: [u8; 10] = *fixed;
    let rdata = rest.get(..usize::from(u16::from_be_bytes([l0, l1])))?;
    let record = WireRecord {
        owner: &wire[pos..fixed_at],
        rtype: RecordType(u16::from_be_bytes([t0, t1])),
        ttl: u32::from_be_bytes(ttl),
        rdata,
    };
    Some((record, fixed_at + fixed.len() + rdata.len()))
}

pub fn records(mut wire: &[u8]) -> impl Iterator<Item = WireRecord<'_>> {
    std::iter::from_fn(move || {
        let (record, end) = record_at(wire, 0)?;
        wire = &wire[end..];
        Some(record)
    })
}

/// `records` starts at a record, whose owner may point outside it.
pub fn age_ttls(mut records: &mut [u8], age: u32) {
    while let Some((fixed, rest)) = skip_name(records, 0)
        .and_then(|fixed_at| records.get_mut(fixed_at..))
        .and_then(<[u8]>::split_first_chunk_mut::<10>)
    {
        let [_, _, _, _, ttl @ .., l0, l1] = fixed;
        *ttl = u32::from_be_bytes(*ttl).saturating_sub(age).to_be_bytes();
        let rdata_len = usize::from(u16::from_be_bytes([*l0, *l1]));
        records = rest.get_mut(rdata_len..).unwrap_or_default();
    }
}

pub fn skip_questions(wire: &[u8]) -> Option<usize> {
    let count = u16::from_be_bytes([*wire.get(4)?, *wire.get(5)?]);
    (0..count).try_fold(12, |pos, _| Some(skip_name(wire, pos)? + 4))
}

/// Stops after a compression pointer; a cut name may end past the message.
pub fn skip_name(wire: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        match *wire.get(pos)? {
            0 => return Some(pos + 1),
            len @ 1..=0x3F => pos += 1 + usize::from(len),
            0xC0.. => return Some(pos + 2),
            _ => return None,
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/walk.rs"]
mod tests;
