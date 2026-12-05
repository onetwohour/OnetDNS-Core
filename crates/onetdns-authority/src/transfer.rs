//! The zone's records read back out: in AXFR order, as transfer messages, or by type.

use onetdns_proto::{Message, Name, ProtoError, Record, RecordType, Writer};

use super::Zone;

/// Bytes per zone transfer message, kept under the TCP message limit.
pub const XFR_CHUNK_BUDGET: usize = 60_000;

/// Transfers send the same bytes many times, so each message is encoded once as a template and only
/// the transaction ID is overwritten on send. Only the first message keeps the question section.
fn encode_axfr_template(
    origin: &Name,
    answers: Vec<Record>,
    first: bool,
) -> Result<Box<[u8]>, ProtoError> {
    let mut message = Message::query(0, origin.clone(), RecordType(252));
    message.header.response = true;
    message.header.authoritative = true;
    message.header.recursion_desired = false;
    message.header.recursion_available = true;
    if !first {
        message.questions.clear();
    }
    message.answers = answers;
    Ok(message.try_encode()?.into_boxed_slice())
}

impl Zone {
    /// In index order.
    pub fn all_records(&self) -> impl Iterator<Item = Record> + '_ {
        self.records.keys().flat_map(move |owner_key| {
            let owner = Name::from_uncompressed_wire(owner_key);
            let records = self.records_for_key(owner_key).unwrap_or_default();
            records.iter().filter_map(move |record| {
                owner
                    .as_ref()
                    .and_then(|name| record.materialize(name, &self.aaaa_arena, &self.other_arena))
            })
        })
    }

    pub fn axfr_records(&self) -> Vec<Record> {
        self.axfr_records_iter().collect()
    }

    /// Starts and ends with SOA, as transfers require.
    pub fn axfr_records_iter(&self) -> impl Iterator<Item = Record> + '_ {
        let soa = self.soa_record();
        std::iter::once(soa.clone())
            .chain(
                self.all_records()
                    .filter(|record| record.rtype != RecordType::SOA),
            )
            .chain(std::iter::once(soa))
    }

    /// Built once on first request. A failure is remembered too: retrying on every transfer of a
    /// zone that cannot be encoded gives the same result.
    pub fn axfr_wire_templates(&self) -> Result<&[Box<[u8]>], ProtoError> {
        match self
            .axfr_wire
            .get_or_init(|| self.build_axfr_wire_templates())
        {
            Ok(templates) => Ok(templates),
            Err(error) => Err(error.clone()),
        }
    }

    /// Splits transfer records into messages within the budget, measuring each record with a trial
    /// encoding. Name compression only makes the real size smaller, so the estimate never exceeds
    /// the message limit.
    fn build_axfr_wire_templates(&self) -> Result<Box<[Box<[u8]>]>, ProtoError> {
        let mut templates = Vec::new();
        let mut chunk = Vec::new();
        let mut estimated = 0usize;
        let mut estimate_writer = Writer::new();
        for record in self.axfr_records_iter() {
            estimate_writer.clear();
            record.encode(&mut estimate_writer);
            let record_estimate = estimate_writer.buf.len();
            if estimated + record_estimate > XFR_CHUNK_BUDGET && !chunk.is_empty() {
                templates.push(encode_axfr_template(
                    &self.origin,
                    std::mem::take(&mut chunk),
                    templates.is_empty(),
                )?);
                estimated = 0;
            }
            estimated += record_estimate;
            chunk.push(record);
        }
        templates.push(encode_axfr_template(
            &self.origin,
            chunk,
            templates.is_empty(),
        )?);
        Ok(templates.into_boxed_slice())
    }

    /// For signing and diagnostics.
    pub fn records_of_type(&self, rtype: RecordType) -> Vec<Record> {
        self.records
            .keys()
            .flat_map(|owner_key| {
                let owner = Name::from_uncompressed_wire(owner_key);
                let records = self.records_for_key(owner_key).unwrap_or_default();
                records.iter().filter_map(move |record| {
                    (record.rtype() == rtype)
                        .then(|| {
                            owner.as_ref().and_then(|name| {
                                record.materialize(name, &self.aaaa_arena, &self.other_arena)
                            })
                        })
                        .flatten()
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{n, zone};

    #[test]
    fn from_records_roundtrips_axfr() {
        let axfr = zone().axfr_records();
        let z2 = Zone::from_records(axfr).unwrap();
        assert!(z2.origin().eq_ignore_case(&n("example.com")));
        assert_eq!(
            z2.query(&n("www.example.com"), RecordType::A).answers.len(),
            1
        );

        assert_eq!(
            z2.query(&n("example.com"), RecordType::SOA).answers.len(),
            1
        );
    }
}
