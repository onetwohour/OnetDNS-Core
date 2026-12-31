use onetdns_proto::{master_file, Name, ProtoError, RData, Record, RecordType};

use crate::budget::Records;
use crate::{fields, Zone};

pub fn parse_zone(text: &str, default_origin: &str) -> Result<Zone, String> {
    Zone::build(parse_records(text, default_origin)?)
}

pub fn parse_records(text: &str, default_origin: &str) -> Result<Records, String> {
    let origin = Name::from_str(default_origin).map_err(|_| "Invalid origin".to_string())?;
    read_records(text, origin, |_| None)
}

pub fn parse_added_records(text: &str, zone: &Zone) -> Result<Records, String> {
    read_records(text, zone.origin().clone(), |record| {
        zone.rrset_ttl(&record.name, record.rtype)
    })
}

fn read_records(
    text: &str,
    origin: Name,
    joined_ttl: impl Fn(&Record) -> Option<u32>,
) -> Result<Records, String> {
    let mut records = Records::default();
    let mut file = MasterFile {
        origin,
        default_ttl: 3600,
        owner: None,
        owner_text: "",
        wire: Vec::new(),
    };
    master_file::for_each_record(text, |omits_owner, fields| {
        if !omits_owner && fields[0].starts_with('$') {
            return file.direct(fields);
        }
        let (owner, fields) = file.owner(omits_owner, fields)?;
        let record = file.record(&owner, fields, &joined_ttl);
        records.push(record.map_err(|error| format!("{owner}: {error}"))?)
    })?;
    Ok(records)
}

struct MasterFile<'t> {
    origin: Name,
    default_ttl: u32,
    owner: Option<Name>,
    owner_text: &'t str,
    wire: Vec<u8>,
}

impl<'t> MasterFile<'t> {
    fn direct(&mut self, fields: &[&str]) -> Result<(), String> {
        let &[directive, value] = fields else {
            return Err(format!("{} takes one value", fields[0]));
        };
        if directive.eq_ignore_ascii_case("$ORIGIN") {
            self.origin = parse_name(value, &self.origin)?;
            self.owner_text = "";
        } else if directive.eq_ignore_ascii_case("$TTL") {
            self.default_ttl =
                fields::seconds(value).ok_or_else(|| format!("Invalid $TTL value: {value}"))?;
        } else {
            return Err(format!("Unsupported directive: {directive}"));
        }
        Ok(())
    }

    fn owner<'f>(
        &mut self,
        omitted: bool,
        fields: &'f [&'t str],
    ) -> Result<(Name, &'f [&'t str]), String> {
        let (text, rest) = match fields {
            [text, rest @ ..] if !omitted => (*text, rest),
            _ => (self.owner_text, fields),
        };
        let owner = match &self.owner {
            Some(owner) if text == self.owner_text => owner.clone(),
            _ if omitted => self.origin.clone(),
            _ => parse_name(text, &self.origin)?,
        };
        self.owner = Some(owner.clone());
        self.owner_text = text;
        Ok((owner, rest))
    }

    fn record(
        &mut self,
        owner: &Name,
        mut fields: &[&str],
        joined_ttl: impl Fn(&Record) -> Option<u32>,
    ) -> Result<Record, String> {
        let (mut ttl, mut class) = (None, false);
        let rtype = loop {
            let [field, rest @ ..] = fields else {
                return Err("The record has no type".to_string());
            };
            fields = rest;
            if !class && field.eq_ignore_ascii_case("IN") {
                class = true;
                continue;
            }
            match fields::seconds(field) {
                Some(seconds) if ttl.is_none() => ttl = Some(seconds),
                _ => break *field,
            }
        };
        let rtype = RecordType::from_name(rtype)
            .ok_or_else(|| format!("Unsupported record type: {rtype}"))?;
        self.wire.clear();
        let rdata = read_rdata(rtype, fields, &self.origin, &mut self.wire)?;
        let mut record = Record::new(owner.clone(), ttl.unwrap_or(self.default_ttl), rdata);
        if ttl.is_none() {
            record.ttl = joined_ttl(&record).unwrap_or(record.ttl);
        }
        Ok(record)
    }
}

pub fn parse_rdata_text(rtype: RecordType, text: &str, origin: &Name) -> Result<RData, String> {
    let fields = master_file::fields(text)
        .ok_or_else(|| format!("{} RDATA ends in a comment or an open group", rtype.text()))?;
    read_rdata(rtype, &fields, origin, &mut Vec::new())
}

fn read_rdata(
    rtype: RecordType,
    fields: &[&str],
    origin: &Name,
    wire: &mut Vec<u8>,
) -> Result<RData, String> {
    fields::read(rtype, fields, origin.as_uncompressed_wire(), wire)?;
    RData::from_uncompressed_wire(rtype, wire).map_err(|error| match error {
        ProtoError::Eof => format!("{} RDATA is incomplete", rtype.text()),
        error => format!("Invalid {} RDATA: {error}", rtype.text()),
    })
}

pub fn parse_name(text: &str, origin: &Name) -> Result<Name, String> {
    if text == "@" {
        return Ok(origin.clone());
    }
    Name::under(text, origin.as_uncompressed_wire()).map_err(|_| format!("Invalid name: {text}"))
}

#[cfg(test)]
#[path = "../tests/unit/parse.rs"]
mod tests;
