//! The allocation-free UDP path: exact A and AAAA answers and a flat zone's absence answers,
//! written straight to the wire.

use onetdns_proto::name::parent_canonical_key;
use onetdns_proto::{DnsClass, RData, Record, RecordType, Writer};

use super::layout::{
    stored_rrset, StoredRecord, NAME_EXISTS, NAME_HAS_DNAME, NAME_HAS_WILDCARD, STORED_TAG_A,
    STORED_TAG_AAAA,
};
use super::store::ZoneStore;
use super::Zone;

/// What the allocation-free path can conclude for a missing name or type. Fallback means it cannot
/// answer, and the caller takes the structured path.
enum SimpleAbsent<'a> {
    NxDomain,
    NoData,
    Wildcard(&'a [StoredRecord]),
    Dname(&'a Record),
    Fallback,
}

impl Zone {
    /// Absence check for the allocation-free path. A flat zone is NXDOMAIN at once; otherwise it
    /// walks ancestors for DNAME and wildcard branches, DNAME first, since a DNAME match makes
    /// wildcards irrelevant. No wildcard branch means a definite NXDOMAIN. The wildcard name is
    /// built in a stack buffer, since the asterisk label is always 2 bytes. Fallback when it cannot
    /// decide.
    fn simple_absent_for_key(&self, canonical_qname: &[u8]) -> SimpleAbsent<'_> {
        if self.simple_nxdomain {
            return SimpleAbsent::NxDomain;
        }

        let qname_flags = self.name_flag(canonical_qname);
        if qname_flags & NAME_HAS_DNAME != 0 {
            return SimpleAbsent::Fallback;
        }
        if qname_flags & NAME_EXISTS != 0 {
            return SimpleAbsent::NoData;
        }

        let Some(mut key) = parent_canonical_key(canonical_qname) else {
            return SimpleAbsent::Fallback;
        };
        let origin_len = self.origin.as_uncompressed_wire().len();
        let mut has_wildcard_branch = false;
        loop {
            let flags = self.name_flag(key);
            if flags != 0 {
                if flags & NAME_HAS_DNAME != 0 {
                    let Some(record) = self.records_for_key(key).and_then(|records| {
                        records.iter().find_map(|record| {
                            (record.rtype() == RecordType::DNAME)
                                .then(|| record.full(&self.other_arena))
                                .flatten()
                        })
                    }) else {
                        return SimpleAbsent::Fallback;
                    };
                    return SimpleAbsent::Dname(record);
                }
                has_wildcard_branch |= flags & NAME_HAS_WILDCARD != 0;
            }
            if key.len() <= origin_len {
                break;
            }
            let Some(parent) = parent_canonical_key(key) else {
                break;
            };
            key = parent;
        }

        if !has_wildcard_branch {
            return SimpleAbsent::NxDomain;
        }

        let mut key = canonical_qname;
        let closest_encloser = loop {
            if self.records.contains_key(key) || self.name_flag(key) & NAME_EXISTS != 0 {
                break key;
            }
            let Some(parent) = parent_canonical_key(key) else {
                return SimpleAbsent::Fallback;
            };
            key = parent;
        };
        let Some(wildcard_len) = closest_encloser
            .len()
            .checked_add(2)
            .filter(|len| *len <= 255)
        else {
            return SimpleAbsent::Fallback;
        };
        let mut wildcard = [0u8; 255];
        wildcard[0] = 1;
        wildcard[1] = b'*';
        wildcard[2..wildcard_len].copy_from_slice(closest_encloser);
        match self.records_for_key(&wildcard[..wildcard_len]) {
            Some(records) => SimpleAbsent::Wildcard(records),
            None => SimpleAbsent::NxDomain,
        }
    }
}

impl ZoneStore {
    /// Writes the answer straight to the wire without assembling a response. Only A and AAAA
    /// answers and absence answers from flat zones take this path; anything else returns false for
    /// the structured path.
    ///
    /// Must fail closed: EDNS options, additional records, delegation, DNSSEC, or any feature that
    /// changes the answer must keep a query off this path. These checks and the caller's fast-path
    /// gate hold that line together. Returns true only when it wrote a response; on false the
    /// buffer is untouched.
    pub fn write_simple_response(
        &self,
        canonical_qname: &[u8],
        request: &SimpleRequest<'_>,
        out: &mut Writer,
    ) -> bool {
        if !out.buf.is_empty()
            || out.is_failed()
            || !matches!(request.qtype, RecordType::A | RecordType::AAAA)
        {
            return false;
        }
        let Some(zone) = self.zone_for_key(canonical_qname) else {
            return false;
        };
        if zone.has_delegations {
            return false;
        }
        let Some(records) = zone.records_for_key(canonical_qname) else {
            return match zone.simple_absent_for_key(canonical_qname) {
                SimpleAbsent::NxDomain => Self::write_negative_response(zone, request, 3, out),
                SimpleAbsent::NoData => Self::write_negative_response(zone, request, 0, out),
                SimpleAbsent::Wildcard(records) => {
                    Self::write_address_response(zone, records, request, out)
                }
                SimpleAbsent::Dname(record) => {
                    Self::write_external_dname_response(zone, record, canonical_qname, request, out)
                }
                SimpleAbsent::Fallback => false,
            };
        };
        Self::write_address_response(zone, records, request, out)
    }

    /// RFC 6891 requires an OPT in the response when the request had one. Queries on this path
    /// carry no options and DO is off, so only the UDP size goes in, and it is this server's value,
    /// not the request's. The caller must have set ARCOUNT to 1, or parsers reject the message.
    fn push_empty_opt(out: &mut Writer, udp_payload: u16) {
        out.push_u8(0);
        out.push_u16(RecordType::OPT.0);
        out.push_u16(udp_payload);
        out.push_u32(0);
        out.push_u16(0);
    }

    /// Echoes the question name as received, not normalized: changing case makes clients using 0x20
    /// encoding drop the answer.
    fn write_question_prologue(
        out: &mut Writer,
        request: &SimpleRequest<'_>,
        flags: u16,
        answer_count: u16,
        authority_count: u16,
    ) {
        let qname_end = 12 + request.original_qname.len();
        let Some(prologue) = out.reserve_block(qname_end + 4) else {
            return;
        };
        prologue[0..2].copy_from_slice(&request.id.to_be_bytes());
        prologue[2..4].copy_from_slice(&flags.to_be_bytes());
        prologue[4..6].copy_from_slice(&1u16.to_be_bytes());
        prologue[6..8].copy_from_slice(&answer_count.to_be_bytes());
        prologue[8..10].copy_from_slice(&authority_count.to_be_bytes());
        prologue[10..12].copy_from_slice(&u16::from(request.edns.is_some()).to_be_bytes());
        prologue[12..qname_end].copy_from_slice(request.original_qname);
        prologue[qname_end..qname_end + 2].copy_from_slice(&request.qtype.0.to_be_bytes());
        prologue[qname_end + 2..qname_end + 4].copy_from_slice(&DnsClass::IN.0.to_be_bytes());
    }

    /// Writes an A or AAAA answer to the wire. The owner is one compression pointer to the
    /// question, which always sits at offset 12. On failure it clears the buffer and returns false;
    /// a half-written answer must not remain.
    fn write_address_response(
        zone: &Zone,
        records: &[StoredRecord],
        request: &SimpleRequest<'_>,
        out: &mut Writer,
    ) -> bool {
        let qtype = request.qtype;
        let records = stored_rrset(records, qtype);
        let Ok(answer_count) = u16::try_from(records.len()) else {
            return false;
        };
        if answer_count == 0 {
            return false;
        }

        let flags = 0x8000 | 0x0400 | (request.request_flags & 0x0190);
        Self::write_question_prologue(out, request, flags, answer_count, 0);

        // Every answer in one RRset has the same length, owner, type, class, and rdlength.
        // Reserving once and writing fixed-size records removes a small memcpy call per record;
        // matching on qtype makes the length a compile-time constant.
        let written = match qtype {
            RecordType::A => Self::fill_address_block::<{ 12 + 4 }>(
                out,
                records,
                answer_count,
                qtype,
                4,
                |record, answer| {
                    debug_assert_eq!(record.tag(), STORED_TAG_A);
                    answer[12..16].copy_from_slice(&record.payload.to_be_bytes());
                    true
                },
            ),
            RecordType::AAAA => Self::fill_address_block::<{ 12 + 16 }>(
                out,
                records,
                answer_count,
                qtype,
                16,
                |record, answer| {
                    debug_assert_eq!(record.tag(), STORED_TAG_AAAA);
                    let Some(address) = zone.aaaa_arena.get(record.payload as usize) else {
                        return false;
                    };
                    answer[12..28].copy_from_slice(&address.octets());
                    true
                },
            ),
            _ => false,
        };
        if let Some(udp_payload) = request.edns {
            Self::push_empty_opt(out, udp_payload);
        }
        if !written || out.is_failed() {
            out.clear();
            return false;
        }
        true
    }

    /// Writes equal-size answer records into reserved space. Only TTL and rdata vary per record, so
    /// the rest of the header is built once outside the loop. `LEN` is one record's wire length and
    /// must be a constant so the writes unroll; `fill` writes each rdata and returns false when a
    /// record cannot be written. Returns true when all were written; on false the caller must clear
    /// the buffer.
    ///
    /// LEN must equal 12 plus rdata_len; otherwise rdlength silently disagrees with the rdata.
    fn fill_address_block<const LEN: usize>(
        out: &mut Writer,
        records: &[StoredRecord],
        answer_count: u16,
        qtype: RecordType,
        rdata_len: u16,
        fill: impl Fn(&StoredRecord, &mut [u8; LEN]) -> bool,
    ) -> bool {
        debug_assert_eq!(LEN, 12 + usize::from(rdata_len));
        let Some(block) = usize::from(answer_count).checked_mul(LEN) else {
            return false;
        };
        let mut answer = [0u8; LEN];
        answer[0..2].copy_from_slice(&0xc00cu16.to_be_bytes());
        answer[2..4].copy_from_slice(&qtype.0.to_be_bytes());
        answer[4..6].copy_from_slice(&DnsClass::IN.0.to_be_bytes());
        answer[10..12].copy_from_slice(&rdata_len.to_be_bytes());
        let Some(destination) = out.reserve_block(block) else {
            return false;
        };
        let mut offset = 0usize;
        for record in records {
            answer[6..10].copy_from_slice(&record.ttl().to_be_bytes());
            if !fill(record, &mut answer) {
                return false;
            }
            let Some(slot) = destination.get_mut(offset..offset + LEN) else {
                return false;
            };
            slot.copy_from_slice(&answer);
            offset += LEN;
        }
        offset == block
    }

    /// Writes NXDOMAIN or NODATA with the SOA in the authority section. Names are written
    /// uncompressed; this path builds no compression table.
    fn write_negative_response(
        zone: &Zone,
        request: &SimpleRequest<'_>,
        rcode: u16,
        out: &mut Writer,
    ) -> bool {
        let flags = 0x8000 | 0x0400 | (request.request_flags & 0x0190) | rcode;
        Self::write_question_prologue(out, request, flags, 0, 1);
        out.push_bytes(zone.origin.as_uncompressed_wire());
        out.push_u16(RecordType::SOA.0);
        out.push_u16(DnsClass::IN.0);
        out.push_u32(zone.soa_ttl.min(zone.soa.minimum));
        let rdlen = out.placeholder_u16();
        out.push_bytes(zone.soa.mname.as_uncompressed_wire());
        out.push_bytes(zone.soa.rname.as_uncompressed_wire());
        out.push_u32(zone.soa.serial);
        out.push_u32(zone.soa.refresh);
        out.push_u32(zone.soa.retry);
        out.push_u32(zone.soa.expire);
        out.push_u32(zone.soa.minimum);
        out.backpatch_len(rdlen);
        if let Some(udp_payload) = request.edns {
            Self::push_empty_opt(out, udp_payload);
        }
        if out.is_failed() {
            out.clear();
            return false;
        }
        true
    }

    /// Writes a DNAME answer whose target lies outside the zone. The synthesized CNAME target is
    /// the query name's leading labels plus the DNAME target; the leading part is already in the
    /// question, so a compression pointer covers it and only the rest is written.
    ///
    /// Not used when the target is in the zone, which needs further chasing on the structured path,
    /// or when the query name's case differs, since the pointed-to bytes are the original name and
    /// would change the result.
    #[allow(clippy::too_many_arguments)]
    fn write_external_dname_response(
        zone: &Zone,
        record: &Record,
        canonical_qname: &[u8],
        request: &SimpleRequest<'_>,
        out: &mut Writer,
    ) -> bool {
        let original_qname = request.original_qname;
        let RData::Dname(target) = &record.rdata else {
            return false;
        };
        if zone.contains(target) || canonical_qname.len() != original_qname.len() {
            return false;
        }
        let mut owner_storage = [0u8; 255];
        let Some(owner_key) = record.name.canonical_key_into(&mut owner_storage) else {
            return false;
        };
        let Some(prefix_len) = canonical_qname.len().checked_sub(owner_key.len()) else {
            return false;
        };
        if canonical_qname.get(prefix_len..) != Some(owner_key) {
            return false;
        }
        let target_wire = target.as_uncompressed_wire();
        if prefix_len
            .checked_add(target_wire.len())
            .is_none_or(|len| len > 255)
        {
            return false;
        }
        let Some(owner_offset) = 12usize
            .checked_add(prefix_len)
            .filter(|offset| *offset <= 0x3fff)
        else {
            return false;
        };

        out.push_u16(request.id);
        out.push_u16(0x8000 | 0x0400 | (request.request_flags & 0x0190));
        out.push_u16(1);
        out.push_u16(2);
        out.push_u16(0);
        out.push_u16(u16::from(request.edns.is_some()));
        out.push_bytes(original_qname);
        out.push_u16(request.qtype.0);
        out.push_u16(DnsClass::IN.0);

        out.push_u16(0xc000 | owner_offset as u16);
        out.push_u16(RecordType::DNAME.0);
        out.push_u16(DnsClass::IN.0);
        out.push_u32(record.ttl);
        let dname_len = out.placeholder_u16();
        out.push_bytes(target_wire);
        out.backpatch_len(dname_len);

        out.push_u16(0xc00c);
        out.push_u16(RecordType::CNAME.0);
        out.push_u16(DnsClass::IN.0);
        out.push_u32(record.ttl);
        let cname_len = out.placeholder_u16();
        out.push_bytes(&original_qname[..prefix_len]);
        out.push_bytes(target_wire);
        out.backpatch_len(cname_len);
        if let Some(udp_payload) = request.edns {
            Self::push_empty_opt(out, udp_payload);
        }
        if out.is_failed() {
            out.clear();
            return false;
        }
        true
    }
}

/// Request values the fast path needs to build a response. The five always travel together; as
/// separate arguments, dropping one would still compile and silently send an answer that does not
/// match the query.
pub struct SimpleRequest<'a> {
    /// As received, to echo its case.
    pub original_qname: &'a [u8],
    pub qtype: RecordType,
    pub id: u16,
    pub request_flags: u16,
    /// UDP size for the response OPT; None means no OPT.
    pub edns: Option<u16>,
}

#[cfg(test)]
#[path = "../tests/unit/wire.rs"]
mod tests;
