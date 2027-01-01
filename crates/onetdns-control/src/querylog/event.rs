use std::fmt::{self, Display, Formatter};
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
    pub rule: String,
    pub list: String,

    pub latency_us: u64,
    pub flags: u16,
    pub client_id: String,
    pub profile: Option<(String, ClientSource)>,
    /// 0 when unknown.
    pub response_size: u16,

    pub log: bool,
    pub stat: bool,
}

impl QueryEvent {
    pub fn json(&self) -> EventJson<'_> {
        EventJson(self)
    }

    pub(crate) fn from_record(id: u64, record: &RecordView<'_>) -> Self {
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
                let mut text = String::new();
                record.write_answers(&mut text);
                text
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

pub struct EventJson<'a>(&'a QueryEvent);

impl Display for EventJson<'_> {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        let event = self.0;
        let name = event.name.as_ref().map(Name::to_string).unwrap_or_default();
        let flags = record::FLAG_NAMES
            .iter()
            .filter(|(bit, _)| event.flags & bit != 0);
        let flags = json::array(flags, |(_, name), out| write!(out, "\"{name}\""));
        write!(
            out,
            "{{\"id\":{},\"ts_ms\":{},\"client\":{},\"name\":{},\"qtype\":{},\"transport\":{},\"action\":{},\"rcode\":{},\"reason\":{},\"stage\":{},\"detail\":{},\"answers\":{},\"upstream\":{},\"rule\":{},\"list\":{},\"latency_us\":{},\"flags\":{},\"client_id\":{},\"profile\":{},\"profile_by\":{},\"response_size\":{}}}",
            event.id,
            event.ts_ms,
            json::escape(event.client),
            json::escape(name),
            json::escape(&event.qtype),
            json::escape(event.transport),
            json::escape(event.action),
            json::escape(&event.rcode),
            json::escape(&event.reason),
            json::escape(&event.stage),
            json::escape(&event.detail),
            json::escape(&event.answers),
            json::escape(&event.upstream),
            json::escape(&event.rule),
            json::escape(&event.list),
            event.latency_us,
            flags,
            json::escape(&event.client_id),
            json::escape(event.profile.as_ref().map_or("", |(name, _)| name)),
            json::escape(event.profile.as_ref().map_or("", |(_, by)| by.name())),
            event.response_size,
        )
    }
}

#[cfg(test)]
#[path = "../../tests/unit/querylog/event.rs"]
mod tests;
