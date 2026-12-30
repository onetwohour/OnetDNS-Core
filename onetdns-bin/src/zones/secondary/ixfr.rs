//! Incremental zone transfer (RFC 1995): telling a change list from a full zone, and applying the
//! changes.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use onetdns_authority::budget::{ZoneFootprint, ZONE_RECORDS};
use onetdns_proto::name::MAX_NAME_LEN;

use super::xfr::{xfr_exchange_prepared, xfr_rr_equal, PreparedXfrIo, XfrError};
use crate::zones::serial_gt;

pub(super) enum IxfrFetchResult {
    Unchanged,
    Incremental(onetdns_authority::Zone),
    Full(onetdns_authority::Zone),
}

#[derive(Clone, Copy)]
enum IxfrWireMode {
    Undecided,
    Full,
    Delete,
    /// Carries the serial of that change.
    Add(u32),
}

/// Tracks only the shape, continuity, and end of the IXFR stream.
pub(super) struct IxfrSequence {
    origin: onetdns_proto::Name,
    client_serial: u32,
    record_count: usize,
    mode: IxfrWireMode,
    server_serial: Option<u32>,
    /// A single SOA saying nothing changed.
    unchanged: bool,
    opening_soa: Option<onetdns_proto::Record>,
}

impl IxfrSequence {
    pub(super) fn new(current: &onetdns_authority::Zone) -> Self {
        Self {
            origin: current.origin().clone(),
            client_serial: current.soa().serial,
            record_count: 0,
            mode: IxfrWireMode::Undecided,
            server_serial: None,
            unchanged: false,
            opening_soa: None,
        }
    }

    /// Whether the IXFR stream has ended.
    #[expect(clippy::too_many_lines)]
    pub(super) fn accept(&mut self, message: &onetdns_proto::Message) -> Result<bool, String> {
        use onetdns_proto::{DnsClass, RecordType};

        let answer_count = message.answers.len();
        for (index, record) in message.answers.iter().enumerate() {
            let last_in_message = index + 1 == answer_count;
            let is_apex_soa = record.rtype == RecordType::SOA
                && record.class == DnsClass::IN
                && record.name.eq_ignore_case(&self.origin);
            if record.rtype == RecordType::SOA && !is_apex_soa {
                return Err("IXFR contains an SOA outside the apex".to_string());
            }
            if self.record_count == 0 {
                if !is_apex_soa {
                    return Err(
                        "The first record of an IXFR response must be the zone apex SOA"
                            .to_string(),
                    );
                }
                let serial = record_soa_serial(record).ok_or_else(|| {
                    "Could not parse the first SOA of the IXFR response".to_string()
                })?;
                if serial != self.client_serial && !serial_gt(serial, self.client_serial) {
                    return Err(
                        "The IXFR response serial is older than the requesting client's serial"
                            .to_string(),
                    );
                }
                self.server_serial = Some(serial);
                self.opening_soa = Some(record.clone());
                self.record_count += 1;
                continue;
            }

            match self.mode {
                IxfrWireMode::Undecided => {
                    if is_apex_soa {
                        let serial = record_soa_serial(record).ok_or_else(|| {
                            "Could not parse an SOA in the IXFR response".to_string()
                        })?;
                        if serial == self.client_serial
                            && self
                                .server_serial
                                .is_some_and(|current| current != self.client_serial)
                        {
                            self.mode = IxfrWireMode::Delete;
                        } else {
                            self.mode = IxfrWireMode::Full;
                        }
                    } else {
                        self.mode = IxfrWireMode::Full;
                    }
                }
                IxfrWireMode::Full => {}
                IxfrWireMode::Delete => {
                    if is_apex_soa {
                        let serial = record_soa_serial(record).ok_or_else(|| {
                            "Could not parse the new SOA in the IXFR response".to_string()
                        })?;
                        self.mode = IxfrWireMode::Add(serial);
                    }
                }
                IxfrWireMode::Add(latest) => {
                    if is_apex_soa {
                        let serial = record_soa_serial(record).ok_or_else(|| {
                            "Could not parse the SOA of an IXFR change section".to_string()
                        })?;
                        if Some(latest) == self.server_serial {
                            let opening = self
                                .opening_soa
                                .as_ref()
                                .expect("The first IXFR record was stored above");
                            if Some(serial) != self.server_serial
                                || !xfr_rr_equal(record, opening)
                                || !last_in_message
                            {
                                return Err(
                                    "The last SOA of the IXFR response does not match the opening SOA"
                                        .to_string(),
                                );
                            }
                            self.record_count += 1;
                            return Ok(true);
                        }
                        if serial != latest {
                            return Err(
                                "The serial of an IXFR change does not follow the previous change"
                                    .to_string(),
                            );
                        }
                        self.mode = IxfrWireMode::Delete;
                    }
                }
            }

            if matches!(self.mode, IxfrWireMode::Full) && is_apex_soa {
                let opening = self
                    .opening_soa
                    .as_ref()
                    .expect("The first IXFR record was stored above");
                if xfr_rr_equal(record, opening) {
                    if !last_in_message {
                        return Err("Records remain after the last SOA of an IXFR response that fell back to a full transfer".to_string());
                    }
                    self.record_count += 1;
                    return Ok(true);
                }
            }
            // The closing SOA repeats the opening one and is not counted.
            if self.record_count >= ZONE_RECORDS {
                return Err("IXFR response has too many records".to_string());
            }
            self.record_count += 1;
        }

        if self.record_count == 1 && self.server_serial == Some(self.client_serial) {
            self.unchanged = true;
            return Ok(true);
        }
        Ok(false)
    }
}

fn record_soa_serial(record: &onetdns_proto::Record) -> Option<u32> {
    match &record.rdata {
        onetdns_proto::RData::Soa(soa) => Some(soa.serial),
        _ => None,
    }
}

pub(super) fn ixfr_fetch_prepared(
    current: &onetdns_authority::Zone,
    tsig: Option<&onetdns_dnssec::tsig::TsigKey>,
    prepared: PreparedXfrIo,
) -> Result<IxfrFetchResult, XfrError> {
    collect_ixfr(current, |accept| {
        xfr_exchange_prepared(prepared, tsig, accept)
    })
}

pub(super) fn build_ixfr_query(
    current: &onetdns_authority::Zone,
) -> Result<onetdns_proto::Message, String> {
    use onetdns_proto::{DnsClass, Message, Question, RecordType};

    let origin = current.origin();
    let mut query = Message::default();
    query.header.id = 0x4946;
    query.questions.push(Question {
        name: origin.clone(),
        qtype: RecordType(251),
        qclass: DnsClass::IN,
    });
    let client_soa = current
        .axfr_records_iter()
        .next()
        .ok_or_else(|| "The IXFR request has no client SOA record".to_string())?;
    query.authorities.push(client_soa);
    Ok(query)
}

/// The primary may send the whole zone instead of changes; the shape tells which.
fn collect_ixfr(
    current: &onetdns_authority::Zone,
    exchange: impl FnOnce(
        &mut dyn FnMut(&onetdns_proto::Message) -> Result<bool, String>,
    ) -> Result<(), XfrError>,
) -> Result<IxfrFetchResult, XfrError> {
    let origin = current.origin();
    let mut records = Vec::new();
    let mut sequence = IxfrSequence::new(current);
    let mut footprint = ZoneFootprint::default();
    exchange(&mut |message| {
        let complete = sequence.accept(message)?;
        for record in &message.answers {
            footprint.add(record)?;
            records.push(record.clone());
        }
        Ok(complete)
    })?;

    if sequence.unchanged {
        return Ok(IxfrFetchResult::Unchanged);
    }
    if matches!(sequence.mode, IxfrWireMode::Full) {
        let zone = onetdns_authority::Zone::from_records(records)
            .map_err(|error| format!("Zone data was invalid while handling the IXFR response as a full transfer: {error}"))?;
        if !zone.origin().eq_ignore_case(origin)
            || zone.soa().serial != sequence.server_serial.unwrap_or(0)
        {
            return Err("The zone name or serial of an IXFR response that fell back to a full transfer does not match the request".into());
        }
        return Ok(IxfrFetchResult::Full(zone));
    }
    apply_ixfr_records(current, &records).map(IxfrFetchResult::Incremental)
}

/// Applies the changes in order. A delete of a record that does not exist is refused: it means this
/// zone has drifted from the primary, and applying the rest would widen the drift.
fn apply_ixfr_records(
    current: &onetdns_authority::Zone,
    transfer: &[onetdns_proto::Record],
) -> Result<onetdns_authority::Zone, XfrError> {
    use onetdns_proto::{RData, RecordType};

    let current_soa = transfer
        .first()
        .and_then(record_soa_serial)
        .ok_or_else(|| "IXFR response has no current SOA".to_string())?;
    if transfer.len() < 4
        || !xfr_rr_equal(
            &transfer[0],
            transfer
                .last()
                .expect("The response length was checked above"),
        )
    {
        return Err("The opening and closing SOA of the IXFR response do not match".into());
    }
    let mut records = current.axfr_records();
    records.pop();
    let soa_slot = records
        .iter()
        .position(|record| record.rtype == RecordType::SOA)
        .ok_or_else(|| "The client DNS zone has no SOA record".to_string())?;
    let mut slots = changed_slots(&records, &transfer[1..transfer.len() - 1]);
    let mut records: Vec<_> = records.into_iter().map(Some).collect();
    let mut working_serial = current.soa().serial;
    let mut index = 1usize;
    while index + 1 < transfer.len() {
        let old_serial = record_soa_serial(&transfer[index])
            .ok_or_else(|| "An IXFR change section has no old SOA".to_string())?;
        if old_serial != working_serial {
            return Err("IXFR changes do not continue from the client's current serial".into());
        }
        index += 1;
        while index + 1 < transfer.len() && transfer[index].rtype != RecordType::SOA {
            let Some(slot) = slots.remove(&transfer[index].canonical_key()) else {
                return Err(XfrError::Diverged);
            };
            records[slot] = None;
            index += 1;
        }
        if index + 1 >= transfer.len() {
            return Err("An IXFR change section has no new SOA".into());
        }
        let new_soa = transfer[index].clone();
        let new_serial = record_soa_serial(&new_soa)
            .ok_or_else(|| "The new SOA of an IXFR change section is invalid".to_string())?;
        if !serial_gt(new_serial, working_serial) {
            return Err("The serial of an IXFR change section did not increase".into());
        }
        records[soa_slot] = Some(new_soa);
        working_serial = new_serial;
        index += 1;
        while index + 1 < transfer.len() && transfer[index].rtype != RecordType::SOA {
            let added = &transfer[index];
            if matches!(added.rdata, RData::Soa(_)) {
                return Err("The SOA of an IXFR addition section is misplaced".into());
            }
            match slots.entry(added.canonical_key()) {
                Entry::Occupied(slot) => {
                    if let Some(existing) = &mut records[*slot.get()] {
                        existing.ttl = added.ttl;
                    }
                }
                Entry::Vacant(slot) => {
                    slot.insert(records.len());
                    records.push(Some(added.clone()));
                }
            }
            index += 1;
        }
        if working_serial == current_soa {
            if index + 1 != transfer.len() {
                return Err("IXFR response has extra changes after the current serial".into());
            }
            break;
        }
    }
    if working_serial != current_soa {
        return Err(
            "After applying IXFR, the zone serial does not match the final serial of the response"
                .into(),
        );
    }
    let zone = onetdns_authority::Zone::from_records(records.into_iter().flatten().collect())
        .map_err(|error| {
            format!("Zone data validation failed after applying IXFR changes: {error}")
        })?;
    if !zone.origin().eq_ignore_case(current.origin()) || zone.soa().serial != current_soa {
        return Err(
            "After applying IXFR, the zone name or serial does not match the expected values"
                .into(),
        );
    }
    Ok(zone)
}

/// Where the zone holds each record the transfer deletes or adds, by `Record::canonical_key`. Only
/// records at owners the transfer names are keyed, so a small change to a large zone keys little.
fn changed_slots(
    records: &[onetdns_proto::Record],
    changes: &[onetdns_proto::Record],
) -> HashMap<Vec<u8>, usize> {
    let owners: HashSet<Vec<u8>> = changes
        .iter()
        .map(|record| record.name.canonical_key())
        .collect();
    let mut owner = [0; MAX_NAME_LEN];
    let mut slots = HashMap::new();
    for (slot, record) in records.iter().enumerate() {
        if record
            .name
            .canonical_key_into(&mut owner)
            .is_some_and(|key| owners.contains(key))
        {
            slots.insert(record.canonical_key(), slot);
        }
    }
    slots
}

#[cfg(test)]
#[path = "../../../tests/unit/zones/secondary/ixfr.rs"]
mod tests;
