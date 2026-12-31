use std::io::{Read, Seek, SeekFrom, Write};

use onetdns_proto::RecordType;

use super::codec::{
    decode_option, decode_report, decode_strings, decode_vec, encode_option, encode_report,
    encode_strings, encode_vec, Decoder, Encoder,
};
use super::rules::{
    decode_client_rule, decode_local_zones, decode_regex_rule, decode_rewrite_set,
    decode_rewrite_value, decode_rpz_ip, decode_verdict, encode_client_rule, encode_local_zones,
    encode_regex_rule, encode_rewrite_set, encode_rewrite_value, encode_rpz_ip, encode_verdict,
};
use super::seal::{open_sealed, seal, PayloadStream, HEADER_BYTES};
use super::{CacheError, CacheWriteError};
use crate::engine::{
    DomainSet, EngineParts, RewriteException, RpzAction, RpzNames, TypeSources, TypedNames,
    NO_SOURCE,
};
use crate::names::{NameMap, SourceTable};

pub(super) const MAGIC: &[u8; 8] = b"ONETFST\0";

/// Its hash is in the header: edit it along with the layout, and older files are rebuilt.
const LAYOUT: &str = "domain_sets:block,allow,block_important,allow_important,refuse,no_response,rewrite_refuse,rewrite_nodata,rewrite_nxdomain|typed(names,types(listed(type,option(source)),others(option(source)))):block,allow|regexes:pattern,source,action(block,block_important,block_typed,allow,allow_important,allow_typed,rewrite,lift_rewrite),types(only,except)|rewrites(target,source):exact,suffix,rules(name,targets)|rewrite_exceptions:domain,value(nxdomain,refused,nodata,noresponse,answer)|client_rules:domain,regex,action(allow,rewrite(value),block),option(types),clients,ctags,denyallow|verdicts:allow,block,rewrite(records,cname,wildcard_cname),drop|names:count,blocks(header,labels,records(back,rank,text_end),text),padding,sources(width,first,bytes)|rpz_qnames,rpz_nsdnames:domain_set,root_wildcard(option(action)),actions(zone,verdict)|rpz_client_ip,rpz_ip,rpz_nsip:zone,net,display,verdict|sources";

/// Streamed, as the sets can take hundreds of megabytes.
pub fn write_engine_cache(
    parts: &EngineParts,
    input_fingerprint: [u8; 32],
    output: &mut (impl Write + Seek),
) -> Result<(), CacheWriteError> {
    output.write_all(&[0u8; HEADER_BYTES])?;

    let mut payload = PayloadStream::new(output);
    encode_parts(&mut Encoder::new(&mut |bytes| payload.write(bytes)), parts)?;
    let (payload_len, payload_digest) = payload.finish()?;
    let header = seal(
        MAGIC,
        LAYOUT,
        input_fingerprint,
        payload_len,
        payload_digest,
    );
    output.seek(SeekFrom::Start(0))?;
    output.write_all(&header)?;
    output.seek(SeekFrom::End(0))?;
    Ok(())
}

/// Read as it goes: the whole file beside the decoded sets would add its size to the peak.
pub fn read_engine_cache(
    file: &mut (impl Read + Seek),
    expected_fingerprint: [u8; 32],
) -> Result<EngineParts, CacheError> {
    let mut decoder = open_sealed(file, MAGIC, LAYOUT, expected_fingerprint)?;
    let parts = decode_parts(&mut decoder)?;
    if decoder.left() != 0 {
        return Err(CacheError::new(
            "Unexpected trailing data in compiled filter cache",
        ));
    }
    Ok(parts)
}

fn encode_parts(w: &mut Encoder<'_>, parts: &EngineParts) -> Result<(), CacheError> {
    for set in [
        &parts.block,
        &parts.allow,
        &parts.block_important,
        &parts.allow_important,
        &parts.refuse,
        &parts.no_response,
        &parts.rewrite_refuse,
        &parts.rewrite_nodata,
        &parts.rewrite_nxdomain,
    ] {
        encode_domain_set(w, set);
    }
    for names in [&parts.typed_block, &parts.typed_allow] {
        encode_typed_names(w, names)?;
    }
    encode_vec(w, &parts.regexes, encode_regex_rule)?;
    encode_rewrite_set(w, &parts.rewrites)?;
    encode_vec(w, &parts.rewrite_exceptions, |w, exception| {
        w.string(&exception.domain)?;
        encode_option(w, exception.value.as_ref(), encode_rewrite_value)
    })?;
    encode_local_zones(w, &parts.local_zones)?;
    encode_vec(w, &parts.client_rules, encode_client_rule)?;
    for names in [&parts.rpz_qnames, &parts.rpz_nsdnames] {
        encode_rpz_names(w, names)?;
    }
    for rules in [&parts.rpz_client_ip, &parts.rpz_ip, &parts.rpz_nsip] {
        encode_vec(w, rules, encode_rpz_ip)?;
    }
    encode_report(w, &parts.report)?;
    encode_strings(w, &parts.sources)
}

fn decode_parts(r: &mut Decoder<impl Read>) -> Result<EngineParts, CacheError> {
    let block = decode_domain_set(r)?;
    let allow = decode_domain_set(r)?;
    let block_important = decode_domain_set(r)?;
    let allow_important = decode_domain_set(r)?;
    let refuse = decode_domain_set(r)?;
    let no_response = decode_domain_set(r)?;
    let rewrite_refuse = decode_domain_set(r)?;
    let rewrite_nodata = decode_domain_set(r)?;
    let rewrite_nxdomain = decode_domain_set(r)?;
    let typed_block = decode_typed_names(r)?;
    let typed_allow = decode_typed_names(r)?;
    let regexes = decode_vec(r, decode_regex_rule)?;
    let rewrites = decode_rewrite_set(r)?;
    let rewrite_exceptions = decode_vec(r, |r| {
        Ok(RewriteException {
            domain: r.string()?,
            value: decode_option(r, decode_rewrite_value)?,
        })
    })?;
    let local_zones = decode_local_zones(r)?;
    let client_rules = decode_vec(r, decode_client_rule)?;
    let rpz_qnames = decode_rpz_names(r)?;
    let rpz_nsdnames = decode_rpz_names(r)?;
    let rpz_client_ip = decode_vec(r, decode_rpz_ip)?;
    let rpz_ip = decode_vec(r, decode_rpz_ip)?;
    let rpz_nsip = decode_vec(r, decode_rpz_ip)?;
    let report = decode_report(r)?;
    let sources = decode_strings(r)?;
    Ok(EngineParts {
        block,
        allow,
        block_important,
        allow_important,
        refuse,
        no_response,
        rewrite_refuse,
        rewrite_nodata,
        rewrite_nxdomain,
        typed_block,
        typed_allow,
        regexes,
        rewrites,
        rewrite_exceptions,
        local_zones,
        client_rules,
        rpz_qnames,
        rpz_nsdnames,
        rpz_client_ip,
        rpz_ip,
        rpz_nsip,
        report,
        sources,
    })
}

fn encode_rpz_names(w: &mut Encoder<'_>, names: &RpzNames) -> Result<(), CacheError> {
    encode_domain_set(w, names.names());
    encode_option(w, names.root_wildcard().as_ref(), |w, &number| {
        w.u32(number);
        Ok(())
    })?;
    encode_vec(w, names.actions(), |w, action| {
        w.u32(action.zone);
        encode_verdict(w, &action.verdict)
    })
}

fn decode_rpz_names(r: &mut Decoder<impl Read>) -> Result<RpzNames, CacheError> {
    let names = decode_domain_set(r)?;
    let root_wildcard = decode_option(r, |r| r.u32())?;
    let actions = decode_vec(r, |r| {
        let zone = r.u32()?;
        let verdict = decode_verdict(r)?;
        Ok(RpzAction { zone, verdict })
    })?;
    RpzNames::new(names, root_wildcard, actions.into_boxed_slice()).map_err(CacheError::new)
}

fn encode_typed_names(w: &mut Encoder<'_>, names: &TypedNames) -> Result<(), CacheError> {
    let source = |w: &mut Encoder<'_>, source: &u32| {
        w.u32(*source);
        Ok(())
    };
    encode_names(w, names.map());
    encode_vec(w, names.types(), |w, types| {
        encode_vec(w, &types.listed, |w, (rtype, decided)| {
            w.u16(rtype.0);
            encode_option(w, decided.as_ref(), source)
        })?;
        encode_option(w, types.others.as_ref(), source)
    })
}

fn decode_typed_names(r: &mut Decoder<impl Read>) -> Result<TypedNames, CacheError> {
    let names = decode_names(r)?;
    let types = decode_vec(r, |r| {
        let listed = decode_vec(r, |r| {
            Ok((RecordType(r.u16()?), decode_option(r, |r| r.u32())?))
        })?;
        if !listed.is_sorted_by(|(earlier, _), (later, _)| earlier < later) {
            return Err(CacheError::new(
                "Invalid record types in compiled filter cache",
            ));
        }
        Ok(TypeSources {
            listed: listed.into_boxed_slice(),
            others: decode_option(r, |r| r.u32())?,
        })
    })?;
    TypedNames::new(names, types.into_boxed_slice()).map_err(CacheError::new)
}

fn encode_domain_set(w: &mut Encoder<'_>, set: &DomainSet) {
    for names in set.maps() {
        encode_names(w, names);
    }
}

fn encode_names(w: &mut Encoder<'_>, names: Option<&NameMap>) {
    let Some(names) = names else {
        w.u64(0);
        return;
    };
    w.u64(names.len() as u64);
    w.u64(names.blocks().len() as u64);
    w.write(names.blocks());
    let sources = names.sources();
    w.u8(sources.width() as u8);
    w.u32(sources.get(0).unwrap_or(NO_SOURCE));
    w.write(sources.bytes());
}

fn decode_domain_set(r: &mut Decoder<impl Read>) -> Result<DomainSet, CacheError> {
    let exact = decode_names(r)?;
    Ok(DomainSet::new(exact, decode_names(r)?))
}

fn decode_names(r: &mut Decoder<impl Read>) -> Result<NameMap, CacheError> {
    let len = r.size()?;
    if len == 0 {
        return Ok(NameMap::default());
    }
    let blocks = r.size()?;
    let blocks = r.take_vec(blocks)?;
    let width = usize::from(r.u8()?);
    let first = r.u32()?;
    let sources = match width {
        0 => SourceTable::uniform(first, len),
        _ => {
            let bytes = r.take_vec(len.saturating_mul(width))?;
            SourceTable::from_bytes(width, bytes)
                .ok_or(CacheError::new("Invalid sources in compiled filter cache"))?
        }
    };
    NameMap::from_blocks(blocks, sources).map_err(CacheError::new)
}

#[cfg(test)]
#[path = "../../tests/unit/cache/compiled.rs"]
mod tests;
