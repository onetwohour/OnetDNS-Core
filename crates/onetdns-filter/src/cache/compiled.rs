//! The compiled filter sets' file: its layout, and writing and reading it whole or as a stream.

use std::io::{Read, Seek, SeekFrom, Write};

use onetdns_proto::RecordType;
use sha2::{Digest, Sha256};

use super::codec::{
    decode_name, decode_option, decode_record_types, decode_report, decode_strings, decode_vec,
    encode_name, encode_option, encode_record_types, encode_report, encode_strings, encode_vec,
    Decoder, Encoder, MAX_ITEMS,
};
use super::rules::{
    decode_client_rule, decode_local_zones, decode_regex_rule, decode_rewrite_set,
    decode_rewrite_target, decode_rewrite_value, decode_rpz_ip, decode_verdict, encode_client_rule,
    encode_local_zones, encode_regex_rule, encode_rewrite_set, encode_rewrite_target,
    encode_rewrite_value, encode_rpz_ip, encode_verdict,
};
use super::seal::{open_sealed, seal, unseal, PayloadStream, HEADER_BYTES};
use super::{CacheError, CacheWriteError, MAX_CACHE_BYTES};
use crate::compact::DecodeInput;
use crate::engine::{DomainSet, EngineParts, RewriteException, RpzNameRule, RpzQnames};

/// File identifier.
pub(super) const MAGIC: &[u8; 8] = b"ONETFST\0";

/// Describes the stored layout. Change it whenever the layout changes; there is no version number
/// to bump. Its hash is written in the header and compared on read, so editing this text along with
/// the layout makes older files get rejected and rebuilt. The cache can always be rebuilt, so there
/// is no reason to migrate it.
const LAYOUT: &str = "domain_sets:block,allow,block_important,allow_important,refuse,no_response,rewrite_refuse,rewrite_nodata,rewrite_nxdomain,rpz_qname,rpz_qname_wildcard|typed:block,block_except,allow,allow_except|regex_sets(pattern,source):block,allow,block_important,allow_important,refuse,nodata,no_response,nxdomain|regex_rewrites(target,pattern,source)|regex_typed(types,pattern,source):block,allow,block_except,allow_except|rewrites(target,source):exact,suffix,rules(name,targets)|rewrite_exceptions:pattern,regex,value(nxdomain,refused,nodata,noresponse,answer)|verdicts:allow,block,rewrite(records,cname,wildcard_cname),drop|states:blocks(header,labels,edges(target,output,tail))|tails|rpz_qname_actions:verdict|rpz_qname_root_wildcard:option(action)|rpz_client_ip,rpz_ip,rpz_nsip:zone,net,display,verdict|rpz_nsdname:zone,name,subdomains,verdict|rpz_zones|sources";

pub fn encode_engine_cache(
    parts: &mut EngineParts,
    input_fingerprint: [u8; 32],
) -> Result<Vec<u8>, CacheError> {
    parts.finalize_domain_sets();

    let mut payload = Encoder::default();
    payload.bytes.extend_from_slice(&[0u8; HEADER_BYTES]);
    encode_parts(&mut payload, parts)?;
    let mut output = payload.bytes;
    let payload_len = output.len() - HEADER_BYTES;
    if payload_len > MAX_CACHE_BYTES.saturating_sub(HEADER_BYTES) {
        return Err(CacheError::new("Compiled filter cache is too large"));
    }
    let payload_digest: [u8; 32] = Sha256::digest(&output[HEADER_BYTES..]).into();
    output[..HEADER_BYTES].copy_from_slice(&seal(
        MAGIC,
        LAYOUT,
        input_fingerprint,
        payload_len,
        payload_digest,
    ));
    Ok(output)
}

/// Streams instead of building the whole file in memory: the filter sets can be hundreds of
/// megabytes, and building them all would double memory use at the moment of saving.
pub fn write_engine_cache(
    parts: &mut EngineParts,
    input_fingerprint: [u8; 32],
    output: &mut (impl Write + Seek),
) -> Result<(), CacheWriteError> {
    parts.finalize_domain_sets();
    output.write_all(&[0u8; HEADER_BYTES])?;

    let mut payload = PayloadStream::new(output);
    encode_domain_sets_streaming(&mut payload, parts)?;
    let mut write_chunk = |bytes: &[u8]| payload.write(bytes);
    encode_parts_tail(&mut Encoder::streaming(&mut write_chunk), parts)?;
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

/// The header fingerprint must match the current input and the payload hash must match too. If
/// either does not, the file is discarded and the lists are parsed again.
pub fn decode_engine_cache(
    encoded: &[u8],
    expected_fingerprint: [u8; 32],
) -> Result<EngineParts, CacheError> {
    let payload = unseal(encoded, MAGIC, LAYOUT, expected_fingerprint)?;
    finish_parts(Decoder::new(payload))
}

/// [`decode_engine_cache`] for a file, which is read as it goes instead of all at once: the payload
/// hash is checked in a first pass, and each large array is then read straight into its own buffer.
/// Holding the whole file next to what is decoded from it would add its size to the peak.
pub fn read_engine_cache(
    file: &mut (impl Read + Seek),
    expected_fingerprint: [u8; 32],
) -> Result<EngineParts, CacheError> {
    finish_parts(Decoder::new(open_sealed(
        file,
        MAGIC,
        LAYOUT,
        expected_fingerprint,
    )?))
}

fn finish_parts(mut decoder: Decoder<impl DecodeInput>) -> Result<EngineParts, CacheError> {
    let parts = decode_parts(&mut decoder)?;
    if decoder.input.remaining() != 0 {
        return Err(CacheError::new(
            "Unexpected trailing data in compiled filter cache",
        ));
    }
    Ok(parts)
}

fn encode_parts(w: &mut Encoder<'_>, parts: &EngineParts) -> Result<(), CacheError> {
    encode_domain_sets(w, parts)?;
    encode_parts_tail(w, parts)
}

/// The sets stored one after another, in the order `decode_parts` reads them.
fn plain_sets(parts: &EngineParts) -> impl Iterator<Item = &DomainSet> {
    [
        &parts.block,
        &parts.allow,
        &parts.block_important,
        &parts.allow_important,
        &parts.refuse,
        &parts.no_response,
        &parts.rewrite_refuse,
        &parts.rewrite_nodata,
        &parts.rewrite_nxdomain,
    ]
    .into_iter()
    .chain(parts.rpz_qnames.sets())
}

fn encode_domain_sets(w: &mut Encoder<'_>, parts: &EngineParts) -> Result<(), CacheError> {
    for set in plain_sets(parts) {
        set.encode_compact(&mut w.bytes).map_err(CacheError::new)?;
    }
    for family in [&parts.typed_block, &parts.typed_allow] {
        encode_vec(w, family, |w, (rtype, set)| {
            w.u16(rtype.0);
            set.encode_compact(&mut w.bytes).map_err(CacheError::new)
        })?;
    }
    for family in [&parts.typed_block_except, &parts.typed_allow_except] {
        encode_vec(w, family, |w, (types, set)| {
            encode_record_types(w, types)?;
            set.encode_compact(&mut w.bytes).map_err(CacheError::new)
        })?;
    }
    Ok(())
}

/// The largest part, so it is not buffered in memory.
fn encode_domain_sets_streaming<W: Write>(
    w: &mut PayloadStream<'_, W>,
    parts: &EngineParts,
) -> Result<(), CacheError> {
    for set in plain_sets(parts) {
        set.encode_compact_chunks(&mut |bytes| w.write(bytes))
            .map_err(CacheError::new)?;
    }
    for family in [&parts.typed_block, &parts.typed_allow] {
        w.len(family.len(), MAX_ITEMS)?;
        for (rtype, set) in family {
            w.u16(rtype.0);
            set.encode_compact_chunks(&mut |bytes| w.write(bytes))
                .map_err(CacheError::new)?;
        }
    }
    for family in [&parts.typed_block_except, &parts.typed_allow_except] {
        w.len(family.len(), MAX_ITEMS)?;
        for (types, set) in family {
            w.len(types.len(), MAX_ITEMS)?;
            for rtype in types {
                w.u16(rtype.0);
            }
            set.encode_compact_chunks(&mut |bytes| w.write(bytes))
                .map_err(CacheError::new)?;
        }
    }
    Ok(())
}

fn encode_parts_tail(w: &mut Encoder<'_>, parts: &EngineParts) -> Result<(), CacheError> {
    for rules in [
        &parts.regex_block,
        &parts.regex_allow,
        &parts.regex_block_important,
        &parts.regex_allow_important,
        &parts.regex_refuse,
        &parts.regex_nodata,
        &parts.regex_no_response,
        &parts.regex_nxdomain,
    ] {
        encode_vec(w, rules, encode_regex_rule)?;
    }
    encode_vec(w, &parts.regex_rewrites, |w, (target, rule)| {
        encode_rewrite_target(w, target)?;
        encode_regex_rule(w, rule)
    })?;
    for family in [&parts.regex_typed_block, &parts.regex_typed_allow] {
        encode_vec(w, family, |w, (rtype, rule)| {
            w.u16(rtype.0);
            encode_regex_rule(w, rule)
        })?;
    }
    for family in [
        &parts.regex_typed_block_except,
        &parts.regex_typed_allow_except,
    ] {
        encode_vec(w, family, |w, (types, rule)| {
            encode_record_types(w, types)?;
            encode_regex_rule(w, rule)
        })?;
    }
    encode_rewrite_set(w, &parts.rewrites)?;
    encode_vec(w, &parts.rewrite_exceptions, |w, exception| {
        w.string(&exception.pattern)?;
        w.u8(u8::from(exception.regex));
        match &exception.value {
            None => {
                w.u8(0);
                Ok(())
            }
            Some(value) => {
                w.u8(1);
                encode_rewrite_value(w, value)
            }
        }
    })?;
    encode_local_zones(w, &parts.local_zones)?;
    encode_vec(w, &parts.client_rules, encode_client_rule)?;
    encode_vec(w, parts.rpz_qnames.actions(), encode_verdict)?;
    encode_option(w, parts.rpz_qnames.root_wildcard().as_ref(), |w, &at| {
        w.u32(at);
        Ok(())
    })?;
    for rules in [&parts.rpz_client_ip, &parts.rpz_ip, &parts.rpz_nsip] {
        encode_vec(w, rules, encode_rpz_ip)?;
    }
    encode_vec(w, &parts.rpz_nsdname, |w, rule| {
        w.u32(rule.zone);
        encode_name(w, &rule.name)?;
        w.u8(u8::from(rule.subdomains));
        encode_verdict(w, &rule.verdict)
    })?;
    w.u32(parts.rpz_zones);
    encode_report(w, &parts.report)?;
    encode_strings(w, &parts.sources)
}

#[expect(clippy::too_many_lines)]
fn decode_parts(r: &mut Decoder<impl DecodeInput>) -> Result<EngineParts, CacheError> {
    let block = decode_domain_set(r)?;
    let allow = decode_domain_set(r)?;
    let block_important = decode_domain_set(r)?;
    let allow_important = decode_domain_set(r)?;
    let refuse = decode_domain_set(r)?;
    let no_response = decode_domain_set(r)?;
    let rewrite_refuse = decode_domain_set(r)?;
    let rewrite_nodata = decode_domain_set(r)?;
    let rewrite_nxdomain = decode_domain_set(r)?;
    let rpz_qname = decode_domain_set(r)?;
    let rpz_qname_wildcard = decode_domain_set(r)?;
    let typed_block = decode_vec(r, |r| Ok((RecordType(r.u16()?), decode_domain_set(r)?)))?;
    let typed_allow = decode_vec(r, |r| Ok((RecordType(r.u16()?), decode_domain_set(r)?)))?;
    let typed_block_except =
        decode_vec(r, |r| Ok((decode_record_types(r)?, decode_domain_set(r)?)))?;
    let typed_allow_except =
        decode_vec(r, |r| Ok((decode_record_types(r)?, decode_domain_set(r)?)))?;
    let regex_block = decode_vec(r, decode_regex_rule)?;
    let regex_allow = decode_vec(r, decode_regex_rule)?;
    let regex_block_important = decode_vec(r, decode_regex_rule)?;
    let regex_allow_important = decode_vec(r, decode_regex_rule)?;
    let regex_refuse = decode_vec(r, decode_regex_rule)?;
    let regex_nodata = decode_vec(r, decode_regex_rule)?;
    let regex_no_response = decode_vec(r, decode_regex_rule)?;
    let regex_nxdomain = decode_vec(r, decode_regex_rule)?;
    let regex_rewrites = decode_vec(r, |r| {
        Ok((decode_rewrite_target(r)?, decode_regex_rule(r)?))
    })?;
    let regex_typed_block = decode_vec(r, |r| Ok((RecordType(r.u16()?), decode_regex_rule(r)?)))?;
    let regex_typed_allow = decode_vec(r, |r| Ok((RecordType(r.u16()?), decode_regex_rule(r)?)))?;
    let regex_typed_block_except =
        decode_vec(r, |r| Ok((decode_record_types(r)?, decode_regex_rule(r)?)))?;
    let regex_typed_allow_except =
        decode_vec(r, |r| Ok((decode_record_types(r)?, decode_regex_rule(r)?)))?;
    let rewrites = decode_rewrite_set(r)?;
    let rewrite_exceptions = decode_vec(r, |r| {
        let pattern = r.string()?;
        let regex = r.boolean()?;
        let value = match r.u8()? {
            0 => None,
            1 => Some(decode_rewrite_value(r)?),
            _ => {
                return Err(CacheError::new(
                    "Invalid rewrite exception in compiled filter cache",
                ))
            }
        };
        Ok(RewriteException {
            pattern,
            regex,
            value,
        })
    })?;
    let local_zones = decode_local_zones(r)?;
    let client_rules = decode_vec(r, decode_client_rule)?;
    let rpz_qname_actions = decode_vec(r, decode_verdict)?;
    let rpz_qname_root_wildcard = decode_option(r, |r| r.u32())?;
    let rpz_qnames = RpzQnames::frozen(
        rpz_qname,
        rpz_qname_wildcard,
        rpz_qname_root_wildcard,
        rpz_qname_actions,
    )
    .map_err(CacheError::new)?;
    let rpz_client_ip = decode_vec(r, decode_rpz_ip)?;
    let rpz_ip = decode_vec(r, decode_rpz_ip)?;
    let rpz_nsip = decode_vec(r, decode_rpz_ip)?;
    let rpz_nsdname = decode_vec(r, |r| {
        Ok(RpzNameRule {
            zone: r.u32()?,
            name: decode_name(r)?,
            subdomains: r.boolean()?,
            verdict: decode_verdict(r)?,
        })
    })?;
    let rpz_zones = r.u32()?;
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
        typed_block_except,
        typed_allow,
        typed_allow_except,
        regex_block,
        regex_allow,
        regex_block_important,
        regex_allow_important,
        regex_refuse,
        regex_nodata,
        regex_no_response,
        regex_nxdomain,
        regex_rewrites,
        regex_typed_block,
        regex_typed_block_except,
        regex_typed_allow,
        regex_typed_allow_except,
        rewrites,
        rewrite_exceptions,
        local_zones,
        client_rules,
        rpz_qnames,
        rpz_client_ip,
        rpz_ip,
        rpz_nsdname,
        rpz_nsip,
        rpz_zones,
        report,
        sources,
    })
}

fn decode_domain_set(r: &mut Decoder<impl DecodeInput>) -> Result<DomainSet, CacheError> {
    DomainSet::decode_compact(&mut r.input).map_err(CacheError::new)
}

#[cfg(test)]
#[path = "../../tests/unit/cache/compiled.rs"]
mod tests;
