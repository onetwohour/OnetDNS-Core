use onetdns_proto::name::MAX_NAME_LEN;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_proto::{Message, Name, Record, RecordType, Writer};

use super::Zone;

const HEADER: usize = 12;
const QUESTION: usize = MAX_NAME_LEN + 4;
/// Without options.
const OPT: usize = 11;
/// RFC 8945: the key name, a record's fixed fields, `hmac-sha256.`, the fixed data, the MAC.
pub const TSIG_ROOM: usize = MAX_NAME_LEN + 10 + 13 + 16 + 32;

pub const XFR_CHUNK_BUDGET: usize = MAX_DNS_WIRE_LEN - HEADER - QUESTION - OPT - TSIG_ROOM;

fn encode_axfr_template(origin: &Name, answers: Vec<Record>, first: bool) -> Option<Box<[u8]>> {
    let mut message = Message::query(0, origin.clone(), RecordType(252));
    message.header.response = true;
    message.header.authoritative = true;
    message.header.recursion_desired = false;
    if !first {
        message.questions.clear();
    }
    message.answers = answers;
    Some(message.try_encode().ok()?.into_boxed_slice())
}

impl Zone {
    pub fn all_records(&self) -> impl Iterator<Item = Record> + '_ {
        self.owners().flat_map(move |(owner, records)| {
            let owner = Name::from_uncompressed_wire(owner);
            records
                .iter()
                .filter_map(move |record| match record.full(&self.others) {
                    Some(record) => Some(record.clone()),
                    None => self.at_name(record, owner.as_ref()?),
                })
        })
    }

    pub fn axfr_records(&self) -> Vec<Record> {
        self.axfr_records_iter().collect()
    }

    pub fn axfr_records_iter(&self) -> impl Iterator<Item = Record> + '_ {
        let soa = self.soa_record();
        std::iter::once(soa.clone())
            .chain(
                self.all_records()
                    .filter(|record| record.rtype != RecordType::SOA),
            )
            .chain(std::iter::once(soa))
    }

    pub fn axfr_wire_templates(&self) -> Option<&[Box<[u8]>]> {
        self.axfr_wire
            .get_or_init(|| {
                let before = self.share.held();
                let templates = self.build_axfr_wire_templates();
                if templates.is_none() {
                    self.share.resize(self.share.held(), before);
                }
                templates
            })
            .as_deref()
    }

    /// Compression only makes a message smaller than the sum of its records.
    fn build_axfr_wire_templates(&self) -> Option<Box<[Box<[u8]>]>> {
        let mut templates: Vec<Box<[u8]>> = Vec::new();
        let encode = |answers, first| {
            let template = encode_axfr_template(&self.origin, answers, first)?;
            let bytes = size_of::<Box<[u8]>>() + template.len();
            self.share.resize(0, bytes).then_some(template)
        };
        let mut chunk = Vec::new();
        let mut estimated = 0usize;
        let mut estimate_writer = Writer::new();
        for record in self.axfr_records_iter() {
            estimate_writer.clear();
            record.encode(&mut estimate_writer);
            let record_estimate = estimate_writer.buf.len();
            if estimated + record_estimate > XFR_CHUNK_BUDGET && !chunk.is_empty() {
                templates.push(encode(std::mem::take(&mut chunk), templates.is_empty())?);
                estimated = 0;
            }
            estimated += record_estimate;
            chunk.push(record);
        }
        templates.push(encode(chunk, templates.is_empty())?);
        Some(templates.into_boxed_slice())
    }

    pub fn records_of_type(&self, rtype: RecordType) -> Vec<Record> {
        self.all_records()
            .filter(|record| record.rtype == rtype)
            .collect()
    }
}

#[cfg(test)]
#[path = "../tests/unit/transfer.rs"]
mod tests;
