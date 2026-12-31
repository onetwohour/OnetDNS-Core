use onetdns_proto::{DnsClass, RData, Record, RecordType, Writer};

use super::layout::{stored_rrset, StoredRecord, STORED_TAG_A, STORED_TAG_AAAA};
use super::query::Found;
use super::store::ZoneStore;
use super::Zone;

impl ZoneStore {
    /// False, with `out` untouched, for a query the structured path must answer.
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
        match zone.find(canonical_qname) {
            Found::Records([]) => Self::write_negative_response(zone, request, 0, out),
            Found::Records(records) => Self::write_address_response(zone, records, request, out),
            Found::Dname(record) => {
                Self::write_external_dname_response(zone, record, canonical_qname, request, out)
            }
            Found::Nothing => Self::write_negative_response(zone, request, 3, out),
        }
    }

    /// RFC 6891: a query with OPT gets one back. The caller has counted it in ARCOUNT.
    fn push_empty_opt(out: &mut Writer, udp_payload: u16) {
        out.push_u8(0);
        out.push_u16(RecordType::OPT.0);
        out.push_u16(udp_payload);
        out.push_u32(0);
        out.push_u16(0);
    }

    /// Clients that mix case (0x20) drop an answer that changes it.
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

    /// The question's name is always at offset 12.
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

        // A constant length turns each record into fixed-size writes.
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
                    let Some(address) = zone.addresses.get(record.payload as usize) else {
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

    /// `LEN` is 12 bytes of header and the rdata.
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

    /// Only when the case matches: the pointer reuses the name as the query wrote it.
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

pub struct SimpleRequest<'a> {
    pub original_qname: &'a [u8],
    pub qtype: RecordType,
    pub id: u16,
    pub request_flags: u16,
    pub edns: Option<u16>,
}

#[cfg(test)]
#[path = "../tests/unit/wire.rs"]
mod tests;
