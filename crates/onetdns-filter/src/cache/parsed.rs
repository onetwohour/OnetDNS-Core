//! A parsed list's file: its domain sets by slot, each run of names stored against the previous
//! name's suffix, and its other lines and report.

use std::io::{Read, Seek, SeekFrom, Write};

use onetdns_proto::RecordType;

use super::codec::{
    decode_record_types, decode_report, decode_strings, encode_record_types, encode_report,
    encode_strings, Decoder, Encoder, MAX_ITEMS,
};
use super::seal::{open_sealed, seal, PayloadStream, HEADER_BYTES};
use super::{CacheError, CacheWriteError, MAX_CACHE_BYTES};
use crate::compact::DecodeInput;
use crate::loader::{Kind, ListSet, ParsedList, Slot};
use crate::table::KeyRun;

/// A parsed list file: one list's domain entries and the rest of its rules as text.
const LIST_MAGIC: &[u8; 8] = b"ONETLST\0";

/// Plays the part of [`LAYOUT`](super::compiled::LAYOUT) for parsed list files.
const LIST_LAYOUT: &str = "report|other_lines|sets:slot(plain:kind|typed:type|typed_except:types|typed_allow:type|typed_allow_except:types),exact,suffix|names:count,bytes,(shared_suffix,head_len,head)*";

/// Streams one parsed list under `key`, which must name the rules it was parsed from.
pub fn write_parsed_list(
    list: &ParsedList,
    key: [u8; 32],
    output: &mut (impl Write + Seek),
) -> Result<(), CacheWriteError> {
    output.write_all(&[0u8; HEADER_BYTES])?;
    let mut payload = PayloadStream::new(output);
    {
        let mut write_chunk = |bytes: &[u8]| payload.write(bytes);
        encode_parsed_list(&mut Encoder::streaming(&mut write_chunk), list)?;
    }
    let (payload_len, payload_digest) = payload.finish()?;
    let header = seal(LIST_MAGIC, LIST_LAYOUT, key, payload_len, payload_digest);
    output.seek(SeekFrom::Start(0))?;
    output.write_all(&header)?;
    output.seek(SeekFrom::End(0))?;
    Ok(())
}

/// Read like [`read_engine_cache`](super::read_engine_cache). The names must also come in the
/// order the automaton is built in, each once, so a sealed file with bad content is still rejected
/// rather than built.
pub fn read_parsed_list(
    file: &mut (impl Read + Seek),
    key: [u8; 32],
) -> Result<ParsedList, CacheError> {
    let mut decoder = Decoder::new(open_sealed(file, LIST_MAGIC, LIST_LAYOUT, key)?);
    let list = decode_list_payload(&mut decoder)?;
    if decoder.input.remaining() != 0 {
        return Err(CacheError::new(
            "Unexpected trailing data in compiled filter cache",
        ));
    }
    Ok(list)
}

fn encode_parsed_list(w: &mut Encoder<'_>, list: &ParsedList) -> Result<(), CacheError> {
    encode_report(w, &list.report)?;
    encode_strings(w, &list.other_lines)?;
    w.len(list.sets.len(), MAX_ITEMS)?;
    let mut budget = MAX_CACHE_BYTES;
    for (slot, set) in &list.sets {
        encode_slot(w, slot)?;
        encode_names(w, &set.exact, &mut budget)?;
        encode_names(w, &set.suffix, &mut budget)?;
    }
    Ok(())
}

fn decode_list_payload(r: &mut Decoder<impl DecodeInput>) -> Result<ParsedList, CacheError> {
    let report = decode_report(r)?;
    let other_lines = decode_strings(r)?;
    let set_count = r.len(MAX_ITEMS)?;
    let mut sets: Vec<(Slot, ListSet)> = Vec::new();
    let mut budget = MAX_CACHE_BYTES;
    for _ in 0..set_count {
        let slot = decode_slot(r)?;
        if sets.iter().any(|(known, _)| *known == slot) {
            return Err(CacheError::new(
                "Compiled filter cache has a duplicate domain set",
            ));
        }
        let exact = decode_names(r, &mut budget)?;
        let suffix = decode_names(r, &mut budget)?;
        sets.push((slot, ListSet { exact, suffix }));
    }
    Ok(ParsedList {
        sets,
        other_lines,
        report,
    })
}

const SLOT_TYPED: u8 = 0x80;
const SLOT_TYPED_EXCEPT: u8 = 0x81;
const SLOT_TYPED_ALLOW: u8 = 0x82;
const SLOT_TYPED_ALLOW_EXCEPT: u8 = 0x83;

fn encode_slot(w: &mut Encoder<'_>, slot: &Slot) -> Result<(), CacheError> {
    match slot {
        Slot::Plain(kind) => w.u8(*kind as u8),
        Slot::Typed(rtype) => {
            w.u8(SLOT_TYPED);
            w.u16(rtype.0);
        }
        Slot::TypedExcept(types) => {
            w.u8(SLOT_TYPED_EXCEPT);
            encode_record_types(w, types)?;
        }
        Slot::TypedAllow(rtype) => {
            w.u8(SLOT_TYPED_ALLOW);
            w.u16(rtype.0);
        }
        Slot::TypedAllowExcept(types) => {
            w.u8(SLOT_TYPED_ALLOW_EXCEPT);
            encode_record_types(w, types)?;
        }
    }
    Ok(())
}

fn decode_slot(r: &mut Decoder<impl DecodeInput>) -> Result<Slot, CacheError> {
    let tag = r.u8()?;
    if let Some(kind) = Kind::ALL.get(usize::from(tag)) {
        return Ok(Slot::Plain(*kind));
    }
    match tag {
        SLOT_TYPED => Ok(Slot::Typed(RecordType(r.u16()?))),
        SLOT_TYPED_ALLOW => Ok(Slot::TypedAllow(RecordType(r.u16()?))),
        SLOT_TYPED_EXCEPT | SLOT_TYPED_ALLOW_EXCEPT => {
            let types = decode_record_types(r)?;
            if types.is_empty() || !types.windows(2).all(|pair| pair[0].0 < pair[1].0) {
                return Err(CacheError::new(
                    "Invalid record type set in compiled filter cache",
                ));
            }
            Ok(if tag == SLOT_TYPED_EXCEPT {
                Slot::TypedExcept(types)
            } else {
                Slot::TypedAllowExcept(types)
            })
        }
        _ => Err(CacheError::new(
            "Invalid domain set kind in compiled filter cache",
        )),
    }
}

/// Each name is stored as the length of the suffix it shares with the previous one and the bytes
/// in front of it; sorted by reversed bytes, neighbors share most of their suffix. `budget` bounds
/// the bytes of every name in the file together.
fn encode_names(w: &mut Encoder<'_>, run: &KeyRun, budget: &mut usize) -> Result<(), CacheError> {
    let bytes: usize = run.names().map(str::len).sum();
    *budget = budget
        .checked_sub(bytes)
        .ok_or(CacheError::new("Compiled filter cache is too large"))?;
    w.len(run.len(), u32::MAX as usize)?;
    w.len(bytes, u32::MAX as usize)?;
    let mut previous: &[u8] = &[];
    for name in run.names() {
        let name = name.as_bytes();
        let shared = previous
            .iter()
            .rev()
            .zip(name.iter().rev())
            .take_while(|(left, right)| left == right)
            .count();
        let head = &name[..name.len() - shared];
        w.varint(shared as u32);
        w.varint(head.len() as u32);
        w.write(head);
        previous = name;
    }
    Ok(())
}

fn decode_names(
    r: &mut Decoder<impl DecodeInput>,
    budget: &mut usize,
) -> Result<KeyRun, CacheError> {
    let count = r.len(u32::MAX as usize)?;
    let bytes = r.len(u32::MAX as usize)?;
    *budget = budget
        .checked_sub(bytes)
        .ok_or(CacheError::new("Compiled filter cache is too large"))?;
    // Every name takes at least two bytes, so a count the input cannot hold is rejected before
    // anything is reserved for it.
    if count > r.input.remaining() / 2 {
        return Err(CacheError::new("Compiled filter cache is truncated"));
    }
    let mut names: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::new();
    names
        .try_reserve_exact(bytes)
        .and_then(|()| offsets.try_reserve_exact(count + 1))
        .map_err(|_| CacheError::new("Out of memory loading compiled filter cache entries"))?;
    offsets.push(0);
    let mut previous = 0..0;
    for index in 0..count {
        let shared = r.varint()? as usize;
        let head_len = r.varint()? as usize;
        let head = r.take(head_len)?;
        if shared > previous.len() || names.len() + head.len() + shared > bytes {
            return Err(CacheError::new("Invalid name in compiled filter cache"));
        }
        let start = names.len();
        names.extend_from_slice(head);
        names.extend_from_within(previous.end - shared..previous.end);
        let name = start..names.len();
        let ordered = index == 0
            || names[previous]
                .iter()
                .rev()
                .lt(names[name.clone()].iter().rev());
        if !ordered {
            return Err(CacheError::new(
                "Compiled filter cache names are out of order",
            ));
        }
        offsets.push(names.len() as u32);
        previous = name;
    }
    if names.len() != bytes {
        return Err(CacheError::new("Invalid name in compiled filter cache"));
    }
    let names = String::from_utf8(names)
        .map_err(|_| CacheError::new("Invalid string in compiled filter cache"))?;
    if !offsets
        .iter()
        .all(|offset| names.is_char_boundary(*offset as usize))
    {
        return Err(CacheError::new("Invalid string in compiled filter cache"));
    }
    Ok(KeyRun::Stored { names, offsets })
}

#[cfg(test)]
#[path = "../../tests/unit/cache/parsed.rs"]
mod tests;
