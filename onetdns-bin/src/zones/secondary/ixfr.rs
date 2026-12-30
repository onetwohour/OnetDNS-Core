//! Incremental zone transfer (RFC 1995): telling a change list from a full zone, and applying the
//! changes.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use onetdns_authority::budget::{pay, share, Records};
use onetdns_authority::Zone;
use onetdns_core::memory::{map_entry_bytes, Share};
use onetdns_dnssec::tsig::TsigKey;
use onetdns_proto::name::MAX_NAME_LEN;
use onetdns_proto::{DnsClass, Message, Name, Question, RData, Record, RecordType};

use super::xfr::{check_closing, xfr_exchange_prepared, PreparedXfrIo, XfrError};
use crate::zones::serial_gt;

pub(super) enum IxfrFetchResult {
    Unchanged,
    Incremental(Zone),
    Full(Zone),
}

#[derive(Clone, Copy)]
enum IxfrBody {
    Full,
    Delete(u32),
    Add(u32),
}

/// Tracks only the shape, continuity, and end of the IXFR stream.
pub(super) struct IxfrSequence {
    origin: Name,
    client_serial: u32,
    opening: Option<(Record, u32)>,
    body: Option<IxfrBody>,
}

impl IxfrSequence {
    pub(super) fn new(current: &Zone) -> Self {
        Self {
            origin: current.origin().clone(),
            client_serial: current.soa().serial,
            opening: None,
            body: None,
        }
    }

    pub(super) fn accept(&mut self, message: &Message) -> Result<bool, String> {
        for (at, record) in message.answers.iter().enumerate() {
            if self.step(record, &message.answers[at + 1..])? {
                return Ok(true);
            }
        }
        let opening = self.opening.as_ref().filter(|_| self.body.is_none());
        Ok(opening.is_some_and(|&(_, serial)| serial == self.client_serial))
    }

    fn step(&mut self, record: &Record, rest: &[Record]) -> Result<bool, String> {
        let soa = self.soa_serial(record)?;
        let Some((opening, current)) = &self.opening else {
            let serial =
                soa.ok_or("The first record of an IXFR response must be the zone apex SOA")?;
            if serial_gt(self.client_serial, serial) {
                return Err("The IXFR response serial is older than the serial asked with".into());
            }
            self.opening = Some((record.clone(), serial));
            return Ok(false);
        };
        let changes = soa.is_some_and(|serial| serial != *current);
        let body = *self.body.get_or_insert(if changes {
            IxfrBody::Add(self.client_serial)
        } else {
            IxfrBody::Full
        });
        let Some(serial) = soa else {
            return Ok(false);
        };
        self.body = Some(match body {
            IxfrBody::Add(reached) if reached != *current => {
                if serial != reached {
                    return Err("An IXFR change does not start where the last one ended".into());
                }
                IxfrBody::Delete(serial)
            }
            IxfrBody::Delete(from) => {
                if !serial_gt(serial, from) {
                    return Err("An IXFR change does not raise the serial".into());
                }
                IxfrBody::Add(serial)
            }
            IxfrBody::Full | IxfrBody::Add(_) => {
                check_closing(record, opening, rest)?;
                return Ok(true);
            }
        });
        Ok(false)
    }

    fn soa_serial(&self, record: &Record) -> Result<Option<u32>, String> {
        if record.rtype != RecordType::SOA {
            return Ok(None);
        }
        if record.class != DnsClass::IN || !record.name.eq_ignore_case(&self.origin) {
            return Err("IXFR contains an SOA outside the apex".into());
        }
        match &record.rdata {
            RData::Soa(soa) => Ok(Some(soa.serial)),
            _ => Err("Could not parse an SOA in the IXFR response".into()),
        }
    }
}

pub(super) fn build_ixfr_query(current: &Zone) -> Message {
    let mut query = Message::default();
    query.questions.push(Question {
        name: current.origin().clone(),
        qtype: RecordType(251),
        qclass: DnsClass::IN,
    });
    query.authorities.push(current.soa_record());
    query
}

/// The primary may send the whole zone instead of changes; the shape tells which.
pub(super) fn ixfr_fetch_prepared(
    current: &Zone,
    tsig: Option<&TsigKey>,
    prepared: PreparedXfrIo,
) -> Result<IxfrFetchResult, XfrError> {
    let mut records = Records::default();
    let mut sequence = IxfrSequence::new(current);
    xfr_exchange_prepared(prepared, tsig, |message| {
        let complete = sequence.accept(&message)?;
        records.extend(message.answers)?;
        Ok(complete)
    })?;
    match sequence.body {
        None => Ok(IxfrFetchResult::Unchanged),
        Some(IxfrBody::Full) => Zone::from_transfer(records)
            .map(IxfrFetchResult::Full)
            .map_err(|error| {
                format!("Invalid zone data in an IXFR response that is a full transfer: {error}")
                    .into()
            }),
        Some(IxfrBody::Delete(_) | IxfrBody::Add(_)) => {
            apply_ixfr_records(current, &records, &share()).map(IxfrFetchResult::Incremental)
        }
    }
}

struct Net<'a> {
    expected: bool,
    added: Option<&'a Record>,
}

/// Deleting a record that is not there means the zone drifted from the primary.
fn apply_ixfr_records(
    current: &Zone,
    transfer: &[Record],
    index: &Share,
) -> Result<Zone, XfrError> {
    let [soa, changes @ .., _] = transfer else {
        return Err("The IXFR response has no changes".into());
    };
    let mut owners: HashSet<Vec<u8>> = HashSet::new();
    let mut nets: HashMap<Vec<u8>, Net> = HashMap::new();
    let mut deleting = false;
    for record in changes {
        if record.rtype == RecordType::SOA {
            deleting = !deleting;
            continue;
        }
        let owner = record.name.canonical_key();
        if !owners.contains(&owner) {
            pay(index, owner.capacity() + map_entry_bytes::<Vec<u8>>())?;
            owners.insert(owner);
        }
        let key = record.canonical_key();
        let key_bytes = key.capacity();
        match nets.entry(key) {
            Entry::Vacant(entry) => {
                pay(index, key_bytes + map_entry_bytes::<(Vec<u8>, Net)>())?;
                entry.insert(Net {
                    expected: deleting,
                    added: (!deleting).then_some(record),
                });
            }
            Entry::Occupied(mut entry) if deleting => {
                entry.get_mut().added.take().ok_or(XfrError::Diverged)?;
            }
            Entry::Occupied(mut entry) => entry.get_mut().added = Some(record),
        }
    }

    let mut records = Records::default();
    records.push(soa.clone())?;
    let mut owner = [0; MAX_NAME_LEN];
    for record in current.all_records() {
        if record.rtype == RecordType::SOA {
            continue;
        }
        let owner = record.name.canonical_key_into(&mut owner);
        let net = owner
            .filter(|owner| owners.contains(*owner))
            .and_then(|_| nets.get_mut(&record.canonical_key()));
        match net {
            Some(net) => net.expected = false,
            None => records.push(record)?,
        }
    }
    if nets.values().any(|net| net.expected) {
        return Err(XfrError::Diverged);
    }
    records.extend(nets.values().filter_map(|net| net.added.cloned()))?;
    Zone::from_transfer(records)
        .map_err(|error| format!("Invalid zone data after the IXFR changes: {error}").into())
}

#[cfg(test)]
#[path = "../../../tests/unit/zones/secondary/ixfr.rs"]
mod tests;
