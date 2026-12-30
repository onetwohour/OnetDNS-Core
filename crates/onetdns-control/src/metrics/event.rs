//! Query events: a record decoded for the API and live delivery.

use std::net::IpAddr;

use onetdns_core::{json, ClientSource};
use onetdns_proto::Name;

use crate::querylog::record::{self, flag, RecordView, Tag};

#[derive(Debug, Clone)]
pub struct QueryEvent {
    pub id: u64,
    pub ts_ms: u64,
    pub client: IpAddr,
    pub name: Option<Name>,
    pub qtype: String,
    pub transport: &'static str,
    pub action: &'static str,
    pub rcode: String,
    pub reason: String,
    pub stage: String,
    pub detail: String,

    pub answers: String,
    pub upstream: String,
    /// Empty when the rule belongs to no list.
    pub rule: String,
    pub list: String,

    pub latency_us: u64,
    /// Bits from [`flag`], without [`flag::STAT`].
    pub flags: u16,
    pub client_id: String,
    /// The client entry's name and what matched it.
    pub profile: Option<(String, ClientSource)>,
    /// 0 when unknown.
    pub response_size: u16,

    pub log: bool,
    pub stat: bool,
}

impl QueryEvent {
    /// One JSON object; the API and live delivery share the format.
    pub fn to_json(&self) -> String {
        let mut flags = String::new();
        for (bit, name) in record::FLAG_NAMES {
            if self.flags & bit != 0 {
                if !flags.is_empty() {
                    flags.push(',');
                }
                flags.push('"');
                flags.push_str(name);
                flags.push('"');
            }
        }
        format!(
            "{{\"id\":{},\"ts_ms\":{},\"client\":{},\"name\":{},\"qtype\":{},\"transport\":{},\"action\":{},\"rcode\":{},\"reason\":{},\"stage\":{},\"detail\":{},\"answers\":{},\"upstream\":{},\"rule\":{},\"list\":{},\"latency_us\":{},\"flags\":[{}],\"client_id\":{},\"profile\":{},\"profile_by\":{},\"response_size\":{}}}",
            self.id,
            self.ts_ms,
            json::escape(&self.client.to_string()),
            json::escape(&self.name.as_ref().map(Name::to_string).unwrap_or_default()),
            json::escape(&self.qtype),
            json::escape(self.transport),
            json::escape(self.action),
            json::escape(&self.rcode),
            json::escape(&self.reason),
            json::escape(&self.stage),
            json::escape(&self.detail),
            json::escape(&self.answers),
            json::escape(&self.upstream),
            json::escape(&self.rule),
            json::escape(&self.list),
            self.latency_us,
            flags,
            json::escape(&self.client_id),
            json::escape(self.profile.as_ref().map_or("", |(name, _)| name)),
            json::escape(self.profile.as_ref().map_or("", |(_, by)| by.name())),
            self.response_size,
        )
    }

    pub(super) fn from_record(id: u64, record: &RecordView<'_>) -> Self {
        QueryEvent {
            id,
            ts_ms: record.ts_us() / 1_000,
            client: record.client(),
            name: record.name(),
            qtype: record
                .qtype()
                .map(|qtype| qtype.text().into_owned())
                .unwrap_or_default(),
            transport: record.transport().name(),
            action: record.action().name(),
            rcode: record.rcode().name().into_owned(),
            reason: record.text(Tag::Reason).to_string(),
            stage: record.text(Tag::Stage).to_string(),
            detail: record.text(Tag::Detail).to_string(),
            answers: {
                let mut text = Vec::new();
                record.answers_text(&mut text);
                String::from_utf8(text).unwrap_or_default()
            },
            upstream: record.upstream().to_string(),
            rule: record.text(Tag::Rule).to_string(),
            list: record.text(Tag::List).to_string(),
            latency_us: u64::from(record.latency_us()),
            flags: record.flags() & !flag::STAT,
            client_id: record.text(Tag::ClientId).to_string(),
            profile: record
                .profile_by()
                .map(|by| (record.text(Tag::Profile).to_string(), by)),
            response_size: record.response_size(),
            log: true,
            stat: record.flags() & flag::STAT != 0,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/event.rs"]
mod tests;
