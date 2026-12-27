//! Full zone transfer (RFC 5936): where the response ends, and the records it carries.

use onetdns_authority::budget::{ZoneFootprint, ZONE_RECORDS};

use super::xfr::{xfr_exchange_prepared, xfr_rr_equal, PreparedXfrIo, XfrError};

/// Tracks only the opening and closing SOA and the record count.
pub(super) struct AxfrSequence {
    origin: onetdns_proto::Name,
    opening_soa: Option<onetdns_proto::Record>,
    record_count: usize,
}

impl AxfrSequence {
    pub(super) fn new(origin: &onetdns_proto::Name) -> Self {
        Self {
            origin: origin.clone(),
            opening_soa: None,
            record_count: 0,
        }
    }

    /// Whether the closing SOA has arrived.
    pub(super) fn accept(&mut self, message: &onetdns_proto::Message) -> Result<bool, String> {
        use onetdns_proto::RecordType;

        let answer_count = message.answers.len();
        for (index, record) in message.answers.iter().enumerate() {
            if self.record_count == 0
                && (record.rtype != RecordType::SOA || !record.name.eq_ignore_case(&self.origin))
            {
                return Err(
                    "The first record of an AXFR response must be the zone apex SOA".to_string(),
                );
            }
            if record.rtype == RecordType::SOA && record.name.eq_ignore_case(&self.origin) {
                if let Some(opening) = &self.opening_soa {
                    if !xfr_rr_equal(record, opening) {
                        return Err(
                            "The closing AXFR SOA does not match the opening SOA".to_string()
                        );
                    }
                    if index + 1 != answer_count {
                        return Err("Records follow the closing AXFR SOA".to_string());
                    }
                    return Ok(true);
                }
                self.opening_soa = Some(record.clone());
            }
            // The closing SOA repeats the opening one and is not counted.
            if self.record_count >= ZONE_RECORDS {
                return Err("AXFR response has too many records".to_string());
            }
            self.record_count += 1;
        }
        Ok(false)
    }
}

pub(super) fn build_axfr_query(origin: &onetdns_proto::Name) -> onetdns_proto::Message {
    use onetdns_proto::{DnsClass, Message, Question, RecordType};

    let mut query = Message::default();
    query.header.id = 0x4242;
    query.questions = vec![Question {
        name: origin.clone(),
        qtype: RecordType(252),
        qclass: DnsClass::IN,
    }];
    query
}

pub(super) fn axfr_fetch_prepared(
    origin: &onetdns_proto::Name,
    tsig: Option<&onetdns_dnssec::tsig::TsigKey>,
    prepared: PreparedXfrIo,
) -> Result<Vec<onetdns_proto::Record>, XfrError> {
    collect_axfr(origin, |accept| {
        xfr_exchange_prepared(prepared, tsig, accept)
    })
}

/// Done only when the opening and closing SOAs match; otherwise a transfer cut midway would be
/// taken as a whole zone.
fn collect_axfr(
    origin: &onetdns_proto::Name,
    exchange: impl FnOnce(
        &mut dyn FnMut(&onetdns_proto::Message) -> Result<bool, String>,
    ) -> Result<(), XfrError>,
) -> Result<Vec<onetdns_proto::Record>, XfrError> {
    let mut records = Vec::new();
    let mut sequence = AxfrSequence::new(origin);
    let mut footprint = ZoneFootprint::default();
    exchange(&mut |msg| {
        let complete = sequence.accept(msg)?;
        for record in &msg.answers {
            footprint.add(record)?;
            records.push(record.clone());
        }
        Ok(complete)
    })?;
    Ok(records)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::zones::secondary::testing::{axfr_fetch, axfr_test_server};

    #[test]
    /// Accepting it would use a transfer cut midway as a whole zone.
    fn axfr_rejects_transfer_without_closing_soa() {
        let (address, server) = axfr_test_server(false, false);
        let origin = onetdns_proto::Name::from_str("example.test").unwrap();
        let error = axfr_fetch(address, &origin, Duration::from_secs(1)).unwrap_err();
        assert!(
            error.contains("closing") && error.contains("SOA"),
            "{error}"
        );
        server.join().unwrap();
    }

    #[test]
    /// The closing SOA repeats the opening one, so a zone at the record limit still ends.
    fn a_zone_at_the_record_limit_ends_with_its_closing_soa() {
        use onetdns_authority::budget::ZONE_RECORDS;
        let zone = onetdns_authority::parse_zone(
            "$ORIGIN limit.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\n",
            "limit.test",
        )
        .unwrap();
        let records = zone.axfr_records();
        let message = |answers: &[onetdns_proto::Record]| onetdns_proto::Message {
            answers: answers.to_vec(),
            ..Default::default()
        };
        for (last, ends) in [(&records[2..], true), (&records[1..2], false)] {
            let mut sequence = super::AxfrSequence::new(zone.origin());
            assert_eq!(sequence.accept(&message(&records[..2])), Ok(false));
            sequence.record_count = ZONE_RECORDS;
            assert_eq!(
                sequence.accept(&message(last)).ok(),
                ends.then_some(true),
                "한도만큼 받은 뒤에는 닫는 SOA 만 받습니다"
            );
        }
    }

    #[test]
    fn axfr_accepts_matching_opening_and_closing_soa() {
        let (address, server) = axfr_test_server(true, false);
        let origin = onetdns_proto::Name::from_str("example.test").unwrap();
        let records = axfr_fetch(address, &origin, Duration::from_secs(1)).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records.first(), records.last());
        server.join().unwrap();
    }
}
