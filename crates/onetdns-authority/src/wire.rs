use onetdns_proto::walk::WireRecord;
use onetdns_proto::wire::HEADER_LEN;
use onetdns_proto::{DnsClass, RecordType, Writer};

use super::layout::{StoredRecord, STORED_TAG_A, STORED_TAG_AAAA};
use super::query::{Extras, Owner, Section, Sink};
use super::store::ZoneStore;
use super::Zone;

pub struct WireRequest<'a> {
    pub id: u16,
    pub flags: u16,
    pub name: &'a [u8],
    pub key: &'a [u8],
    pub qtype: RecordType,
    pub edns: Option<WireEdns>,
    pub minimal: bool,
}

#[derive(Clone, Copy)]
pub struct WireEdns {
    pub udp_payload: u16,
    pub dnssec_ok: bool,
}

impl ZoneStore {
    pub fn write_answer(&self, request: &WireRequest<'_>, out: &mut Writer) -> bool {
        const RESPONSE: u16 = 1 << 15;
        const AUTHORITATIVE: u16 = 1 << 10;
        out.clear();
        if !request.qtype.is_data() {
            return false;
        }
        let Some(zone) = self.zone_answering_key(request.key, request.qtype) else {
            return false;
        };
        out.begin_reply(request.id, request.name, request.qtype.0, DnsClass::IN.0);
        let extras = Extras {
            signed: request.edns.is_some_and(|edns| edns.dnssec_ok),
            minimal: request.minimal,
        };
        let mut wire = Wire {
            zone,
            question_end: HEADER_LEN + request.name.len(),
            counts: [0; 3],
            out,
        };
        let verdict = zone.answer(request.name, request.key, request.qtype, extras, &mut wire);
        let mut counts = wire.counts;
        if let Some(edns) = request.edns {
            out.push_u8(0);
            out.push_u16(RecordType::OPT.0);
            out.push_u16(edns.udp_payload);
            out.push_u32(u32::from(edns.dnssec_ok) << 15);
            out.push_u16(0);
            counts[Section::Additional as usize] += 1;
        }
        let authoritative = if verdict.authoritative {
            AUTHORITATIVE
        } else {
            0
        };
        let flags = RESPONSE | authoritative | request.flags | u16::from(verdict.rcode);
        out.end_reply(flags, counts);
        if out.is_failed() {
            out.clear();
            return false;
        }
        true
    }
}

struct Wire<'a> {
    zone: &'a Zone,
    question_end: usize,
    counts: [u16; 3],
    out: &'a mut Writer,
}

impl Wire<'_> {
    fn pointer(&self, owner: Owner) -> Option<u16> {
        let len = owner.wire.len();
        (owner.asked && len > 1).then(|| 0xC000 | (self.question_end - len) as u16)
    }

    fn owner(&mut self, owner: Owner) {
        match self.pointer(owner) {
            Some(pointer) => self.out.push_u16(pointer),
            None => self.out.push_name(owner.wire),
        }
    }

    /// `LEN` is a pointer, ten bytes of header and the address.
    fn address<const LEN: usize>(&mut self, owner: Owner, record: &WireRecord) {
        let mut wire = [0; LEN];
        wire[2..4].copy_from_slice(&record.rtype.0.to_be_bytes());
        wire[4..6].copy_from_slice(&DnsClass::IN.0.to_be_bytes());
        wire[6..10].copy_from_slice(&record.ttl.to_be_bytes());
        wire[10..12].copy_from_slice(&(record.rdata.len() as u16).to_be_bytes());
        wire[12..].copy_from_slice(record.rdata);
        if let Some(pointer) = self.pointer(owner) {
            wire[..2].copy_from_slice(&pointer.to_be_bytes());
            return self.out.push_array(wire);
        }
        self.out.push_name(owner.wire);
        self.out.push_bytes(&wire[2..]);
    }
}

impl Sink for Wire<'_> {
    fn records(&mut self, section: Section, owner: Owner, records: &[StoredRecord], ttl_cap: u32) {
        if self.out.is_failed() {
            return;
        }
        self.counts[section as usize] += records.len() as u16;
        for stored in records {
            let mut record = self.zone.on_wire(owner.wire, stored);
            record.ttl = record.ttl.min(ttl_cap);
            match stored.tag() {
                STORED_TAG_A => self.address::<16>(owner, &record),
                STORED_TAG_AAAA => self.address::<28>(owner, &record),
                _ => {
                    self.owner(owner);
                    record.encode_after_owner(self.out);
                }
            }
        }
    }

    fn alias(&mut self, owner: Owner, ttl: u32, target: &[u8]) {
        self.counts[Section::Answer as usize] += 1;
        self.owner(owner);
        self.out.push_u16(RecordType::CNAME.0);
        self.out.push_u16(DnsClass::IN.0);
        self.out.push_u32(ttl);
        let length = self.out.placeholder_u16();
        self.out.push_name(target);
        self.out.backpatch_len(length);
    }
}

#[cfg(test)]
#[path = "../tests/unit/wire.rs"]
mod tests;
