//! Query events: a record decoded for the API, live delivery and the saved log file.

use std::net::IpAddr;

use onetdns_core::{json, Transport};
use onetdns_proto::Name;

use super::Action;
use crate::querylog::recent::RecentLog;
use crate::querylog::record::{self, flag, Entry, EventDiag, Rcode, RecordView, Tag};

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
    /// 0 when unknown.
    pub response_size: u16,

    pub log: bool,
    pub stat: bool,
}

impl QueryEvent {
    /// One JSON line; persistence and live delivery share the format.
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
            "{{\"id\":{},\"ts_ms\":{},\"client\":{},\"name\":{},\"qtype\":{},\"transport\":{},\"action\":{},\"rcode\":{},\"reason\":{},\"stage\":{},\"detail\":{},\"answers\":{},\"upstream\":{},\"rule\":{},\"list\":{},\"latency_us\":{},\"flags\":[{}],\"client_id\":{},\"response_size\":{}}}",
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
            self.response_size,
        )
    }

    /// Encodes an event loaded from a saved or handed-over log.
    pub(super) fn to_record(&self, out: &mut Vec<u8>) {
        record::encode(
            out,
            &Entry {
                ts_us: self.ts_ms.saturating_mul(1_000),
                latency_us: self.latency_us,
                transport: Transport::ALL
                    .into_iter()
                    .find(|transport| transport.name() == self.transport)
                    .unwrap_or(Transport::Do53Udp),
                action: Action::ALL
                    .into_iter()
                    .find(|action| action.name() == self.action)
                    .unwrap_or(Action::Resolved),
                client: self.client,
                qname: self.name.as_ref().map(Name::as_uncompressed_wire),
                qtype: record::saved_qtype(&self.qtype),
                stat: self.stat,
                diag: &EventDiag {
                    rcode: Rcode::from_name(&self.rcode),
                    reason: &self.reason,
                    stage: &self.stage,
                    detail: &self.detail,
                    answers: crate::querylog::Answers::Text(&self.answers),
                    upstream: &self.upstream,
                    rule: &self.rule,
                    list: &self.list,
                    client_id: &self.client_id,
                    flags: self.flags,
                    response_size: self.response_size,
                },
            },
        );
    }

    pub(super) fn from_record(id: u64, record: &RecordView<'_>) -> Self {
        QueryEvent {
            id,
            ts_ms: record.ts_us() / 1_000,
            client: record.client(),
            name: record.name(),
            qtype: record
                .qtype()
                .map(|qtype| qtype.name().to_string())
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
            response_size: record.response_size(),
            log: true,
            stat: record.flags() & flag::STAT != 0,
        }
    }
}

/// Maps to a static string, so events do not allocate one.
pub(crate) fn intern_transport(s: &str) -> &'static str {
    Transport::ALL
        .into_iter()
        .find(|t| t.name() == s)
        .map(|t| t.name())
        .unwrap_or("do53-udp")
}

pub(crate) fn intern_action(s: &str) -> &'static str {
    const NAMES: [&str; 7] = [
        "resolved",
        "blocked",
        "rewritten",
        "denied",
        "throttled",
        "servfail",
        "refused",
    ];
    NAMES.into_iter().find(|a| *a == s).unwrap_or("resolved")
}

/// The ring as events, oldest first.
pub(super) fn events(recent: &RecentLog) -> impl Iterator<Item = QueryEvent> + '_ {
    recent
        .iter()
        .map(|(id, record)| QueryEvent::from_record(id, &record))
}

/// Builds a ring from saved events; events whose ID does not increase are skipped.
pub(super) fn recent_from_events<'a>(
    events: impl IntoIterator<Item = &'a QueryEvent>,
) -> RecentLog {
    let mut recent = RecentLog::default();
    let mut encoded = Vec::new();
    let mut last_id = 0;
    for event in events {
        if event.id <= last_id {
            continue;
        }
        last_id = event.id;
        encoded.clear();
        event.to_record(&mut encoded);
        recent.push(event.id, &encoded, 1);
    }
    recent
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::testing::push_event;

    #[test]
    /// Saved events survive encoding to records and back.
    fn saved_events_survive_the_record() {
        let event = QueryEvent {
            id: 7,
            ts_ms: 1_700_000_000_123,
            client: "2001:db8::9".parse().unwrap(),
            name: Some(Name::from_str("Saved.Example.").unwrap()),
            qtype: "UNKNOWN".into(),
            transport: Transport::DoT.name(),
            action: Action::Blocked.name(),
            rcode: "UNKNOWN(4000)".into(),
            reason: "FILTER_BLOCKED".into(),
            stage: "filter".into(),
            detail: "detail".into(),
            answers: "A 192.0.2.1 · +3 more".into(),
            upstream: "cache".into(),
            rule: "||saved.example^".into(),
            list: "ads".into(),
            latency_us: 1_234,
            flags: flag::CACHE_HIT | flag::SECURE | flag::DO,
            client_id: "laptop".into(),
            response_size: 512,
            log: true,
            stat: false,
        };
        let mut recent = RecentLog::default();
        push_event(&mut recent, event.clone());
        push_event(
            &mut recent,
            QueryEvent {
                id: 8,
                qtype: "AAAA".into(),
                rcode: "NXDOMAIN".into(),
                answers: String::new(),
                upstream: String::new(),
                flags: 0,
                ..event.clone()
            },
        );
        let back = events(&recent).collect::<Vec<_>>();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].to_json(), event.to_json());
        assert_eq!(back[1].qtype, "AAAA");
        assert_eq!(back[1].rcode, "NXDOMAIN");
        assert_eq!(back[1].upstream, "");
    }
}
