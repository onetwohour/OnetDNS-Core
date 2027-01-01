use std::fmt::Write as _;
use std::io::{self, Write};

use onetdns_core::push_decimal;
use onetdns_proto::rdata::WireRecord;
use onetdns_proto::{Labels, Record, RecordType};

use super::source::{SourceDigest, ZoneText};
use super::{fields, Zone};

const NOTE: &str = ";; File in which OnetDNS saves dynamic DNS updates. Keep the format when editing it by hand.\n";

impl Zone {
    pub fn write_master_file(&self, signed: bool, out: impl Write) -> io::Result<SourceDigest> {
        let mut text = ZoneText::new(out);
        text.push(|line| {
            let _ = writeln!(line, "$ORIGIN {}", self.origin);
            line.push_str(NOTE);
        })?;
        let rest = self.wire_records();
        let rest = rest.filter(|record| record.rtype != RecordType::SOA);
        for record in self.wire_soa().into_iter().chain(rest) {
            text.push(|line| push_record(&record, line))?;
        }
        text.finish(signed)
    }
}

fn push_record(record: &WireRecord, out: &mut String) {
    if let Some(owner) = Labels::from_uncompressed_wire(record.owner) {
        let _ = owner.write_text(out);
    }
    out.push(' ');
    push_decimal(out, record.ttl);
    out.push_str(" IN ");
    out.push_str(&record.rtype.text());
    out.push(' ');
    fields::write(record.rtype, record.rdata, out);
    out.push('\n');
}

pub fn record_to_master_line(record: &Record) -> String {
    let mut line = String::new();
    push_record(&record.on_wire(&mut Vec::new()), &mut line);
    line
}

pub fn rdata_text(record: &WireRecord) -> String {
    let mut text = String::new();
    fields::write(record.rtype, record.rdata, &mut text);
    text
}

#[cfg(test)]
#[path = "../tests/unit/text.rs"]
mod tests;
