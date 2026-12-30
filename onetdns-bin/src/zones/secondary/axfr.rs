//! Full zone transfer (RFC 5936): where the response ends, and the records it carries.

use onetdns_authority::budget::Records;
use onetdns_dnssec::tsig::TsigKey;
use onetdns_proto::{DnsClass, Message, Name, Question, Record, RecordType};

use super::xfr::{check_closing, xfr_exchange_prepared, PreparedXfrIo, XfrError};

pub(super) struct AxfrSequence {
    origin: Name,
    opening: Option<Record>,
}

impl AxfrSequence {
    pub(super) fn new(origin: &Name) -> Self {
        Self {
            origin: origin.clone(),
            opening: None,
        }
    }

    /// Whether the closing SOA has arrived.
    pub(super) fn accept(&mut self, message: &Message) -> Result<bool, String> {
        for (at, record) in message.answers.iter().enumerate() {
            let is_soa =
                record.rtype == RecordType::SOA && record.name.eq_ignore_case(&self.origin);
            match &self.opening {
                None if is_soa => self.opening = Some(record.clone()),
                None => {
                    return Err(
                        "The first record of an AXFR response must be the zone apex SOA".into(),
                    )
                }
                Some(opening) if is_soa => {
                    check_closing(record, opening, &message.answers[at + 1..])?;
                    return Ok(true);
                }
                Some(_) => {}
            }
        }
        Ok(false)
    }
}

pub(super) fn build_axfr_query(origin: &Name) -> Message {
    let mut query = Message::default();
    query.questions.push(Question {
        name: origin.clone(),
        qtype: RecordType(252),
        qclass: DnsClass::IN,
    });
    query
}

pub(super) fn axfr_fetch_prepared(
    origin: &Name,
    tsig: Option<&TsigKey>,
    prepared: PreparedXfrIo,
) -> Result<Records, XfrError> {
    let mut records = Records::default();
    let mut sequence = AxfrSequence::new(origin);
    xfr_exchange_prepared(prepared, tsig, |message| {
        let complete = sequence.accept(&message)?;
        records.extend(message.answers)?;
        Ok(complete)
    })?;
    Ok(records)
}

#[cfg(test)]
#[path = "../../../tests/unit/zones/secondary/axfr.rs"]
mod tests;
