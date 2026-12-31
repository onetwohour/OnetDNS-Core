use std::io::{Read, Seek, SeekFrom, Write};

use onetdns_proto::RecordType;

use super::codec::{
    decode_record_types, decode_report, decode_strings, decode_vec, encode_record_types,
    encode_report, encode_strings, encode_vec, Decoder, Encoder,
};
use super::seal::{open_sealed, seal, PayloadStream, HEADER_BYTES};
use super::{CacheError, CacheWriteError};
use crate::loader::{Kind, ListSet, ParsedList, Slot};
use crate::names::Run;

const LIST_MAGIC: &[u8; 8] = b"ONETLST\0";

/// Edit along with the layout, like `LAYOUT` of the compiled file.
const LIST_LAYOUT: &str = "report|other_lines|sets:slot(plain:kind|typed:type|typed_except:types|typed_allow:type|typed_allow_except:types),exact,domains|runs:(pieces:bytes((shared,added,text)*)*)*";

pub fn write_parsed_list(
    list: &ParsedList,
    key: [u8; 32],
    output: &mut (impl Write + Seek),
) -> Result<(), CacheWriteError> {
    output.write_all(&[0u8; HEADER_BYTES])?;
    let mut payload = PayloadStream::new(output);
    encode_parsed_list(&mut Encoder::new(&mut |bytes| payload.write(bytes)), list)?;
    let (payload_len, payload_digest) = payload.finish()?;
    let header = seal(LIST_MAGIC, LIST_LAYOUT, key, payload_len, payload_digest);
    output.seek(SeekFrom::Start(0))?;
    output.write_all(&header)?;
    output.seek(SeekFrom::End(0))?;
    Ok(())
}

/// A sealed file can still hold names out of order or twice.
pub fn read_parsed_list(
    file: &mut (impl Read + Seek),
    key: [u8; 32],
) -> Result<ParsedList, CacheError> {
    let mut decoder = open_sealed(file, LIST_MAGIC, LIST_LAYOUT, key)?;
    let list = decode_list_payload(&mut decoder)?;
    if decoder.left() != 0 {
        return Err(CacheError::new(
            "Unexpected trailing data in compiled filter cache",
        ));
    }
    Ok(list)
}

fn encode_parsed_list(w: &mut Encoder<'_>, list: &ParsedList) -> Result<(), CacheError> {
    encode_report(w, &list.report)?;
    encode_strings(w, &list.other_lines)?;
    w.len(list.sets.len())?;
    for (slot, set) in &list.sets {
        encode_slot(w, slot)?;
        encode_runs(w, &set.exact)?;
        encode_runs(w, &set.domains)?;
    }
    Ok(())
}

fn decode_list_payload(r: &mut Decoder<impl Read>) -> Result<ParsedList, CacheError> {
    let report = decode_report(r)?;
    let other_lines = decode_strings(r)?;
    let set_count = r.count(1)?;
    let mut sets: Vec<(Slot, ListSet)> = Vec::new();
    for _ in 0..set_count {
        let slot = decode_slot(r)?;
        if sets.last().is_some_and(|(last, _)| *last >= slot) {
            return Err(CacheError::new(
                "Compiled filter cache has domain sets out of order",
            ));
        }
        let exact = decode_runs(r)?;
        let domains = decode_runs(r)?;
        sets.push((slot, ListSet { exact, domains }));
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

fn decode_slot(r: &mut Decoder<impl Read>) -> Result<Slot, CacheError> {
    let tag = r.u8()?;
    if let Some(kind) = Kind::ALL.get(usize::from(tag)) {
        return Ok(Slot::Plain(*kind));
    }
    match tag {
        SLOT_TYPED => Ok(Slot::Typed(RecordType(r.u16()?))),
        SLOT_TYPED_ALLOW => Ok(Slot::TypedAllow(RecordType(r.u16()?))),
        SLOT_TYPED_EXCEPT | SLOT_TYPED_ALLOW_EXCEPT => {
            let types = decode_record_types(r)?;
            if types.is_empty() || !types.windows(2).all(|pair| pair[0] < pair[1]) {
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

fn encode_runs(w: &mut Encoder<'_>, runs: &[Run]) -> Result<(), CacheError> {
    encode_vec(w, runs, |w, run| {
        encode_vec(w, run.pieces(), |w, piece| w.blob(piece))
    })
}

fn decode_runs(r: &mut Decoder<impl Read>) -> Result<Vec<Run>, CacheError> {
    decode_vec(r, |r| {
        let pieces = decode_vec(r, |r| {
            let bytes = r.u32()? as usize;
            Ok(r.take_vec(bytes)?.into_boxed_slice())
        })?;
        Run::checked(pieces).ok_or(CacheError::new("Invalid names in compiled filter cache"))
    })
}

#[cfg(test)]
#[path = "../../tests/unit/cache/parsed.rs"]
mod tests;
