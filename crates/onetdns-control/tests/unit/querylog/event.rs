use super::*;

use onetdns_core::Transport;
use onetdns_proto::{RData, Record};

use crate::action::Action;
use crate::querylog::recent::RecentLog;
use crate::recording::testing::push_event;

impl QueryEvent {
    pub(crate) fn to_record(&self, out: &mut Vec<u8>) {
        use record::{Entry, EventDiag, Rcode};
        let answers: Vec<Record> = self
            .answers
            .split(" · ")
            .filter_map(|text| text.strip_prefix("A ")?.parse().ok())
            .map(|ip| Record::new(Name::root(), 60, RData::A(ip)))
            .collect();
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
                qtype: onetdns_proto::RecordType::from_name(&self.qtype),
                stat: self.stat,
                diag: &EventDiag {
                    rcode: Rcode::from_name(&self.rcode),
                    reason: &self.reason,
                    stage: &self.stage,
                    detail: &self.detail,
                    answers: crate::querylog::Answers::Records(&answers),
                    upstream: &self.upstream,
                    rule: &self.rule,
                    list: &self.list,
                    client_id: &self.client_id,
                    profile: self.profile.as_ref().map(|(name, by)| (name.as_str(), *by)),
                    flags: self.flags,
                    response_size: self.response_size,
                    cache_lookups_and_hits: (0, 0),
                },
            },
        );
    }
}

#[test]
fn an_event_survives_the_record() {
    let event = QueryEvent {
        id: 7,
        ts_ms: 1_700_000_000_123,
        client: "2001:db8::9".parse().unwrap(),
        name: Some(Name::from_str("Saved.Example.").unwrap()),
        qtype: "TYPE65280".into(),
        transport: Transport::DoT.name(),
        action: Action::Blocked.name(),
        rcode: "UNKNOWN(4000)".into(),
        reason: "FILTER_BLOCKED".into(),
        stage: "filter".into(),
        detail: "detail".into(),
        answers: "A 192.0.2.1 · A 192.0.2.2".into(),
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
    assert_eq!(back[0].json().to_string(), event.json().to_string());
    assert_eq!(back[1].qtype, "AAAA");
    assert_eq!(back[1].rcode, "NXDOMAIN");
    assert_eq!(back[1].upstream, "");
}
