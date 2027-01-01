use std::net::IpAddr;
use std::time::{Instant, SystemTime};

use onetdns_control::{flag, Action, Answers, EventDiag, QueryName, QueryRecord, Rcode, Recorder};
use onetdns_core::{ClientInfo, CnameTarget, DropReason, MatchStage, RewriteTarget};
use onetdns_filter::FilterClient;
use onetdns_proto::{Message, Name, RData, RecordType, ResponseCode};
use onetdns_resolver::cache::wire::ScannedQuery;
use onetdns_resolver::outcome::ResolveFailure;
use onetdns_resolver::trace::{AnsweredBy, Label, Trace};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};

use crate::NativeFeatures;

pub(crate) fn client_diag<'a>(client: &'a FilterClient, mut diag: EventDiag<'a>) -> EventDiag<'a> {
    diag.client_id = client.client_id.as_deref().unwrap_or("");
    diag.profile = client.profile();
    if client.authenticated {
        diag.flags |= flag::AUTHENTICATED;
    }
    diag
}

pub(crate) fn query_flags(request: &Message) -> u16 {
    let mut flags = 0;
    if request.header.recursion_desired {
        flags |= flag::RD;
    }
    if request.header.checking_disabled {
        flags |= flag::CD;
    }
    if let Some(opt) = request.opt() {
        flags |= flag::EDNS;
        // DO is the top bit of the low half of the OPT TTL.
        if opt.ttl & 0x8000 != 0 {
            flags |= flag::DO;
        }
    }
    flags
}

pub(crate) fn scanned_query_flags(scanned: &ScannedQuery<'_>) -> u16 {
    let mut flags = 0;
    if scanned.rd {
        flags |= flag::RD;
    }
    if scanned.cd {
        flags |= flag::CD;
    }
    if let Some(edns) = scanned.edns {
        flags |= flag::EDNS;
        if edns.dnssec_ok {
            flags |= flag::DO;
        }
    }
    flags
}

pub(crate) fn response_flags(response: &Message) -> u16 {
    let mut flags = 0;
    if response.header.authoritative {
        flags |= flag::AUTHORITATIVE;
    }
    if response.header.authentic_data {
        flags |= flag::SECURE;
    }
    if response.header.truncated {
        flags |= flag::TRUNCATED;
    }
    flags
}

pub(crate) fn wire_response_flags(wire: &[u8]) -> u16 {
    let (Some(&high), Some(&low)) = (wire.get(2), wire.get(3)) else {
        return 0;
    };
    let mut flags = 0;
    if high & 0x04 != 0 {
        flags |= flag::AUTHORITATIVE;
    }
    if high & 0x02 != 0 {
        flags |= flag::TRUNCATED;
    }
    if low & 0x20 != 0 {
        flags |= flag::SECURE;
    }
    flags
}

/// Extended rcodes live in OPT and are not read.
pub(crate) fn wire_rcode(wire: &[u8]) -> ResponseCode {
    ResponseCode(wire.get(3).map_or(0, |low| u16::from(low & 0x0f)))
}

pub(crate) fn resolved_action(rcode: ResponseCode) -> Action {
    match rcode {
        ResponseCode::NoError | ResponseCode::NXDomain => Action::Resolved,
        _ => Action::ServFail,
    }
}

pub(crate) fn wire_size(wire: &[u8]) -> u16 {
    u16::try_from(wire.len()).unwrap_or(u16::MAX)
}

pub(crate) fn tap(features: &NativeFeatures, ctx: &RequestCtx, received: Instant, wire: &[u8]) {
    let Some(writer) = &features.dnstap else {
        return;
    };
    let now = SystemTime::now();
    let received = now.checked_sub(received.elapsed()).unwrap_or(now);
    writer.log_client_response(ctx.src, dnstap_proto(ctx.transport), received, wire);
}

pub struct QueryLog<'a> {
    record: Option<QueryRecord<'a>>,
    pub(crate) trace: Trace,
}

impl<'a> QueryLog<'a> {
    fn of(record: Option<QueryRecord<'a>>) -> Self {
        let trace = Trace::new(record.is_some());
        Self { record, trace }
    }

    pub(crate) fn new(recorder: Option<&'a Recorder>, received: Instant) -> Self {
        Self::of(recorder.map(|recorder| recorder.query(received)))
    }

    pub(crate) fn until_sent(recorder: Option<&'a Recorder>, received: Instant) -> Self {
        Self::of(recorder.map(|recorder| recorder.query(received).until_sent()))
    }

    pub(crate) fn is_on(&self) -> bool {
        self.record.is_some()
    }

    pub(crate) fn sent(&self, wire: &[u8]) {
        if let Some(record) = &self.record {
            record.sent(wire);
        }
    }

    pub(crate) fn cut(&self) {
        if let Some(record) = &self.record {
            record.cut();
        }
    }

    pub(crate) fn failure(
        &self,
        client: &FilterClient,
        question: Option<(&Name, RecordType)>,
        reason: &'static str,
        stage: &'static str,
        detail: impl FnOnce() -> String,
    ) {
        resolution_failed(reason, stage, question.map(|(name, _)| name));
        if self.is_on() {
            self.record(
                client,
                Action::ServFail,
                question.map(|(name, _)| name),
                question.map(|(_, qtype)| qtype),
                "",
                EventDiag {
                    reason,
                    stage,
                    detail: &detail(),
                    ..Default::default()
                },
            );
        }
    }

    pub(crate) fn final_answer(&self, client: &FilterClient, request: &Message, resp: &Message) {
        if !self.is_on() {
            return;
        }
        let question = &request.questions[0];
        let action = resolved_action(ResponseCode(resp.header.rcode));
        let (log, _) = client.log_stat();
        let mut flags = query_flags(request) | response_flags(resp);
        let upstream = match self.trace.take_answered_by() {
            Some(AnsweredBy::Cache) => {
                flags |= flag::CACHE_HIT;
                None
            }
            Some(AnsweredBy::Upstream(label)) => Some(label),
            Some(AnsweredBy::Server(server)) => log.then(|| Label::of(server)),
            None => None,
        };
        self.rec_diag(
            client,
            action,
            &question.name,
            Some(question.qtype),
            "",
            EventDiag {
                rcode: Rcode::Code(resp.header.rcode),
                answers: Answers::Records(&resp.answers),
                upstream: upstream.as_deref().unwrap_or(""),
                flags,
                ..Default::default()
            },
        );
    }

    pub(crate) fn rec(
        &self,
        client: &FilterClient,
        action: Action,
        name: Option<&Name>,
        qtype: Option<RecordType>,
    ) {
        self.rec_rule(client, action, name, qtype, "");
    }

    pub(crate) fn rec_rule<'r, 'n>(
        &self,
        client: &FilterClient,
        action: Action,
        name: impl Into<QueryName<'n>>,
        qtype: Option<RecordType>,
        rule: impl Into<RuleMatch<'r>>,
    ) {
        note_rejection(action, client);
        self.rec_diag(client, action, name, qtype, rule, EventDiag::default());
    }

    /// The reason tells the operator to look at capacity, not at the client.
    pub(crate) fn overloaded(&self, client: &FilterClient, name: &Name, qtype: RecordType) {
        note_rejection(Action::Throttled, client);
        self.record(
            client,
            Action::Throttled,
            name,
            Some(qtype),
            "",
            EventDiag {
                reason: "MAX_INFLIGHT",
                ..Default::default()
            },
        );
    }

    /// The target is the detail: a query of another type gets no records to show it.
    pub(crate) fn rewrite<'r>(
        &self,
        client: &FilterClient,
        (name, qtype): (&Name, RecordType),
        target: &RewriteTarget,
        response: &Message,
        rule: impl Into<RuleMatch<'r>>,
    ) {
        if response.header.rcode == ResponseCode::ServFail.0 {
            self.failure(
                client,
                Some((name, qtype)),
                "REWRITE_TARGET_RESOLUTION_FAILED",
                "rewrite",
                || "Resolving the rewrite target did not produce a valid response".to_string(),
            );
        } else if self.is_on() {
            let detail = rewrite_target_summary(target);
            self.record(
                client,
                Action::Rewritten,
                name,
                Some(qtype),
                rule,
                EventDiag {
                    detail: &detail,
                    answers: Answers::Records(&response.answers),
                    flags: response_flags(response),
                    ..Default::default()
                },
            );
        }
    }

    pub(crate) fn rec_diag<'r, 'n>(
        &self,
        client: &FilterClient,
        action: Action,
        name: impl Into<QueryName<'n>>,
        qtype: Option<RecordType>,
        rule: impl Into<RuleMatch<'r>>,
        diag: EventDiag<'_>,
    ) {
        let reason = match action {
            Action::ServFail => "UNSPECIFIED_SERVFAIL",
            Action::Refused | Action::Denied => "POLICY_REFUSED",
            Action::Blocked => "FILTER_BLOCKED",
            Action::Throttled => "RATE_LIMITED",
            _ => "",
        };
        self.record(
            client,
            action,
            name,
            qtype,
            rule,
            EventDiag { reason, ..diag },
        );
    }

    fn record<'r, 'n>(
        &self,
        client: &FilterClient,
        action: Action,
        name: impl Into<QueryName<'n>>,
        qtype: Option<RecordType>,
        rule: impl Into<RuleMatch<'r>>,
        diag: EventDiag<'_>,
    ) {
        let Some(record) = &self.record else {
            return;
        };
        let (log, stat) = client.log_stat();
        let rule = rule.into();
        debug_assert!(!matches!(action, Action::Blocked) || !rule.rule.is_empty());
        let diag = EventDiag {
            rule: rule.rule,
            list: rule.list,
            cache_lookups_and_hits: self.trace.take_lookups(),
            ..diag
        };
        record.record(
            client.transport,
            action,
            client.source_ip,
            name,
            qtype,
            log,
            stat,
            client_diag(client, diag),
        );
    }
}

/// Per verdict, so only powers of two are logged per kind.
pub(super) fn note_rejection(action: Action, client: &ClientInfo) {
    static DENIED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static THROTTLED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let counter = match action {
        Action::Denied => &DENIED,
        Action::Throttled => &THROTTLED,
        _ => return,
    };
    let count = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if !count.is_power_of_two() {
        return;
    }
    match (action, client.client_id) {
        (Action::Throttled, _) => {
            onetdns_core::warn!(event = "dns.client_rejected", reason = "rate_limit", client = %client.source_ip, count = count, "Blocked a rate-limited query");
        }
        // A relay's address stands for every device behind it.
        (_, Some(id)) => {
            onetdns_core::warn!(event = "dns.client_rejected", reason = "acl", client = %client.source_ip, client_id = %&*id, client_id_from = id.source().name(), count = count, "Blocked a query from a client that is not allowed");
        }
        (_, None) => {
            onetdns_core::warn!(event = "dns.client_rejected", reason = "acl", client = %client.source_ip, count = count, "Blocked a query from an address that is not allowed");
        }
    }
}

/// The only trace of a silent drop, logged at powers of two per reason.
pub(super) fn note_dropped(source: IpAddr, reason: DropReason) {
    static LISTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static UNLISTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let counter = match reason {
        DropReason::DropList => &LISTED,
        DropReason::Unlisted => &UNLISTED,
    };
    let count = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if !count.is_power_of_two() {
        return;
    }
    match reason {
        DropReason::DropList => {
            onetdns_core::warn!(event = "dns.client_rejected", reason = "acl_drop", client = %source, count = count, "Dropped traffic from an address in acl_drop without responding");
        }
        DropReason::Unlisted => {
            onetdns_core::warn!(event = "dns.client_rejected", reason = "acl_unlisted", client = %source, count = count, "Dropped traffic from a client that matches no access rule without responding");
        }
    }
}

/// With stats off, the only trace of resolution failures.
fn resolution_failed(reason: &'static str, stage: &'static str, name: Option<&Name>) {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if !count.is_power_of_two() {
        return;
    }
    let qname = name.map(|n| n.to_ascii_lower()).unwrap_or_default();
    onetdns_core::warn!(event = "dns.resolution_failed", reason = reason, stage = stage, qname = %qname, count = count, "Could not resolve the query; answered SERVFAIL");
}

pub(crate) fn failure_diagnosis(
    failure: &ResolveFailure,
) -> (&'static str, &'static str, Option<u16>) {
    match failure {
        ResolveFailure::TransportExhausted => (
            "RESOLVER_TRANSPORT_EXHAUSTED",
            "transport_exhausted",
            Some(onetdns_proto::ede_code::NETWORK_ERROR),
        ),
        ResolveFailure::Permanent(ede) => ("RESOLVER_PERMANENT_FAILURE", "permanent", *ede),
        // No extended DNS error code fits.
        ResolveFailure::Busy | ResolveFailure::Full => ("UPSTREAM_SOCKET_LIMIT", "busy", None),
    }
}

#[derive(Default, Clone, Copy)]
pub(crate) struct RuleMatch<'a> {
    pub(crate) rule: &'a str,
    pub(crate) list: &'a str,
}

impl<'a> RuleMatch<'a> {
    pub(crate) fn filter(stage: MatchStage, rule: Option<&'a str>, list: Option<&'a str>) -> Self {
        RuleMatch {
            rule: rule.unwrap_or(stage.as_str()),
            list: list.unwrap_or(""),
        }
    }
}

impl<'a> From<&'a str> for RuleMatch<'a> {
    fn from(rule: &'a str) -> Self {
        RuleMatch { rule, list: "" }
    }
}

fn dnstap_proto(t: RtTransport) -> onetdns_control::DnstapProtocol {
    match t {
        RtTransport::Do53Udp => onetdns_control::DnstapProtocol::Udp,
        RtTransport::Do53Tcp => onetdns_control::DnstapProtocol::Tcp,
        RtTransport::DoT => onetdns_control::DnstapProtocol::Dot,
        RtTransport::DoH => onetdns_control::DnstapProtocol::Doh,
        RtTransport::DoH3 => onetdns_control::DnstapProtocol::Doh3,
        RtTransport::DoQ => onetdns_control::DnstapProtocol::Doq,
        RtTransport::DnsCryptUdp => onetdns_control::DnstapProtocol::DnscryptUdp,
        RtTransport::DnsCryptTcp => onetdns_control::DnstapProtocol::DnscryptTcp,
    }
}

fn rewrite_target_summary(target: &RewriteTarget) -> String {
    match target {
        RewriteTarget::Records(rdatas) => {
            rdata_summary(rdatas.iter().map(|rdata| (rdata.record_type(), rdata)))
        }
        RewriteTarget::Cname(CnameTarget::Name(name)) => format!("CNAME {}", name.to_ascii_lower()),
        RewriteTarget::Cname(CnameTarget::Wildcard(suffix)) => {
            format!("CNAME *.{}", suffix.to_ascii_lower())
        }
    }
}

fn rdata_summary<'a>(records: impl ExactSizeIterator<Item = (RecordType, &'a RData)>) -> String {
    let mut out = String::new();
    let _ = onetdns_control::querylog::write_rdata_summary(&mut out, records);
    out
}

#[cfg(test)]
#[path = "../tests/unit/observe.rs"]
mod tests;
