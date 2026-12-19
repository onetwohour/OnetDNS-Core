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

    #[cfg(test)]
    pub(super) fn to_record(&self, out: &mut Vec<u8>) {
        use super::Action;
        use onetdns_core::Transport;
        use record::{Entry, EventDiag, Rcode};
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
                // A name without a type, such as `UNKNOWN`, reads as a reserved type.
                qtype: (!self.qtype.is_empty()).then(|| {
                    onetdns_proto::RecordType::from_name(&self.qtype)
                        .unwrap_or(onetdns_proto::RecordType(u16::MAX))
                }),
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
                    profile: self.profile.as_ref().map(|(name, by)| (name.as_str(), *by)),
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
mod tests {
    use super::*;
    use crate::metrics::testing::push_event;
    use crate::metrics::Action;
    use crate::querylog::recent::RecentLog;
    use onetdns_core::Transport;

    #[test]
    fn an_event_survives_the_record() {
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
            profile: Some(("Kids".into(), ClientSource::Neighbor)),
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
        let back: Vec<QueryEvent> = recent
            .iter()
            .map(|(id, record)| QueryEvent::from_record(id, &record))
            .collect();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].to_json(), event.to_json());
        assert_eq!(back[1].qtype, "AAAA");
        assert_eq!(back[1].rcode, "NXDOMAIN");
        assert_eq!(back[1].upstream, "");
    }
}
