use std::io::{Read, Seek, SeekFrom, Write};

use super::codec::{
    decode_report, decode_strings, decode_vec, encode_report, encode_strings, encode_vec, Decoder,
    Encoder,
};
use super::rules::{decode_type_set, encode_type_set};
use super::seal::{open_sealed, seal, PayloadStream, HEADER_BYTES};
use super::{CacheError, CacheWriteError};
use crate::engine::TypeSet;
use crate::loader::{Kind, ListSet, ParsedList};
use crate::names::Run;

const LIST_MAGIC: &[u8; 8] = b"ONETLST\0";

/// Edit along with the layout, like `LAYOUT` of the compiled file.
const LIST_LAYOUT: &str = "report|other_lines|sets:kind,exact,domains|typed(types,names):block,allow|runs:(pieces:bytes((shared,added,text)*)*)*";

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
    for (kind, set) in &list.sets {
        w.u8(*kind as u8);
        encode_runs(w, &set.exact)?;
        encode_runs(w, &set.domains)?;
    }
    for rules in &list.typed {
        encode_vec(w, rules, |w, (types, names)| {
            encode_type_set(w, types)?;
            encode_runs(w, names)
        })?;
    }
    Ok(())
}

fn decode_list_payload(r: &mut Decoder<impl Read>) -> Result<ParsedList, CacheError> {
    let report = decode_report(r)?;
    let other_lines = decode_strings(r)?;
    let set_count = r.count(1)?;
    let mut sets: Vec<(Kind, ListSet)> = Vec::new();
    for _ in 0..set_count {
        let kind = Kind::ALL.get(usize::from(r.u8()?));
        let kind = *kind.ok_or(CacheError::new(
            "Invalid domain set kind in compiled filter cache",
        ))?;
        in_order(&sets, &kind)?;
        let exact = decode_runs(r)?;
        let domains = decode_runs(r)?;
        sets.push((kind, ListSet { exact, domains }));
    }
    let typed = [decode_typed_rules(r)?, decode_typed_rules(r)?];
    Ok(ParsedList {
        sets,
        typed,
        other_lines,
        report,
    })
}

fn in_order<K: Ord, V>(known: &[(K, V)], next: &K) -> Result<(), CacheError> {
    if known.last().is_some_and(|(last, _)| last >= next) {
        return Err(CacheError::new(
            "Compiled filter cache has domain sets out of order",
        ));
    }
    Ok(())
}

fn decode_typed_rules(r: &mut Decoder<impl Read>) -> Result<Vec<(TypeSet, Vec<Run>)>, CacheError> {
    let count = r.count(1)?;
    let mut rules = Vec::new();
    for _ in 0..count {
        let types = decode_type_set(r)?;
        in_order(&rules, &types)?;
        rules.push((types, decode_runs(r)?));
    }
    Ok(rules)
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
