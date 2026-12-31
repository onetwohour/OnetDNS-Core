use std::cell::Cell;
use std::fmt::Write;
use std::net::{IpAddr, SocketAddr};
use std::time::{Instant, SystemTime};

use onetdns_control::{flag, Action, Answers, EventDiag, QueryName, QueryRecord, Rcode, Recorder};
use onetdns_core::{ClientInfo, DropReason, RewriteTarget};
use onetdns_filter::FilterClient;
use onetdns_proto::{Message, Name as ApName, RecordType as ApRt, ResponseCode};
use onetdns_runtime::RequestCtx;

use crate::cache::wire::ScannedQuery;
use crate::native::query::{dnstap_proto, RuleMatch};
use crate::native::response::rewrite_target_summary;
use crate::native::NativeFeatures;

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
pub(crate) fn wire_rcode(wire: &[u8]) -> Rcode {
    Rcode::Code(wire.get(3).map_or(0, |low| u16::from(low & 0x0f)))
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

pub(crate) struct QueryLog<'a> {
    record: Option<QueryRecord<'a>>,
    answered_by: Cell<Option<AnsweredBy>>,
}

impl<'a> QueryLog<'a> {
    pub(crate) fn new(recorder: Option<&'a Recorder>, received: Instant) -> Self {
        Self {
            record: recorder.map(|recorder| recorder.query(received)),
            answered_by: Cell::default(),
        }
    }

    pub(crate) fn until_sent(recorder: Option<&'a Recorder>, received: Instant) -> Self {
        Self {
            record: recorder.map(|recorder| recorder.query(received).until_sent()),
            answered_by: Cell::default(),
        }
    }

    pub(crate) fn off() -> QueryLog<'static> {
        QueryLog {
            record: None,
            answered_by: Cell::default(),
        }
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

    pub(crate) fn cache_lookup(&self, hit: bool) {
        if let Some(record) = &self.record {
            record.cache_lookup(hit);
            if hit {
                self.answered_by.set(Some(AnsweredBy::Cache));
            }
        }
    }

    pub(crate) fn answered_by(&self, server: impl FnOnce() -> AnsweredBy) {
        if self.is_on() {
            self.answered_by.set(Some(server()));
        }
    }

    pub(crate) fn failure(
        &self,
        client: &FilterClient,
        question: Option<(&ApName, ApRt)>,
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
                    rcode: Rcode::Code(ResponseCode::ServFail.0),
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
        let action = match ResponseCode(resp.header.rcode) {
            ResponseCode::NoError | ResponseCode::NXDomain => Action::Resolved,
            _ => Action::ServFail,
        };
        let (log, _) = client.log_stat();
        let mut flags = query_flags(request) | response_flags(resp);
        let upstream = match self.answered_by.take() {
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
        name: Option<&ApName>,
        qtype: Option<ApRt>,
    ) {
        let rcode = match action {
            Action::ServFail => Rcode::Code(ResponseCode::ServFail.0),
            Action::Refused | Action::Denied => Rcode::Code(ResponseCode::Refused.0),
            Action::Blocked => Rcode::Code(ResponseCode::NXDomain.0),
            Action::Throttled => Rcode::Dropped,
            _ => Rcode::Code(ResponseCode::NoError.0),
        };
        self.rec_rule(client, action, name, qtype, rcode, "");
    }

    pub(crate) fn rec_rc(
        &self,
        client: &FilterClient,
        action: Action,
        name: Option<&ApName>,
        qtype: Option<ApRt>,
        rcode: ResponseCode,
    ) {
        self.rec_rule(client, action, name, qtype, Rcode::Code(rcode.0), "");
    }

    pub(crate) fn rec_rule<'r, 'n>(
        &self,
        client: &FilterClient,
        action: Action,
        name: impl Into<QueryName<'n>>,
        qtype: Option<ApRt>,
        rcode: Rcode,
        rule: impl Into<RuleMatch<'r>>,
    ) {
        note_rejection(action, client);
        let diag = EventDiag {
            rcode,
            ..Default::default()
        };
        self.rec_diag(client, action, name, qtype, rule, diag);
    }

    /// The reason tells the operator to look at capacity, not at the client.
    pub(crate) fn overloaded(&self, client: &FilterClient, name: &ApName, qtype: ApRt) {
        note_rejection(Action::Throttled, client);
        self.record(
            client,
            Action::Throttled,
            name,
            Some(qtype),
            "",
            EventDiag {
                rcode: Rcode::Code(ResponseCode::ServFail.0),
                reason: "MAX_INFLIGHT",
                ..Default::default()
            },
        );
    }

    /// The rcode of a response that never went out would say the client got it.
    pub(crate) fn dropped<'r>(
        &self,
        client: &FilterClient,
        name: &ApName,
        qtype: ApRt,
        rule: impl Into<RuleMatch<'r>>,
    ) {
        let diag = EventDiag {
            rcode: Rcode::Dropped,
            ..Default::default()
        };
        self.rec_diag(client, Action::Blocked, name, Some(qtype), rule, diag);
    }

    /// The target is the detail: a query of another type gets no records to show it.
    pub(crate) fn rewrite<'r>(
        &self,
        client: &FilterClient,
        (name, qtype): (&ApName, ApRt),
        target: &RewriteTarget,
        response: &Message,
        rule: impl Into<RuleMatch<'r>>,
    ) {
        let rcode = ResponseCode(response.header.rcode);
        if rcode == ResponseCode::ServFail {
            self.failure(
                client,
                Some((name, qtype)),
                "REWRITE_TARGET_RESOLUTION_FAILED",
                "rewrite",
                || "Resolving the rewrite target did not produce a valid response".to_string(),
            );
        } else if rcode == ResponseCode::Refused {
            self.rec_rc(client, Action::Refused, Some(name), Some(qtype), rcode);
        } else if self.is_on() {
            let detail = rewrite_target_summary(target);
            self.record(
                client,
                Action::Rewritten,
                name,
                Some(qtype),
                rule,
                EventDiag {
                    rcode: Rcode::Code(rcode.0),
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
        qtype: Option<ApRt>,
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
        qtype: Option<ApRt>,
        rule: impl Into<RuleMatch<'r>>,
        diag: EventDiag<'_>,
    ) {
        let Some(record) = &self.record else {
            return;
        };
        let (log, stat) = client.log_stat();
        let rule = rule.into();
        let diag = EventDiag {
            rule: rule.rule,
            list: rule.list,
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

pub enum AnsweredBy {
    Cache,
    Upstream(Label),
    Server(SocketAddr),
}

impl AnsweredBy {
    pub(crate) fn upstream(label: &str) -> Self {
        AnsweredBy::Upstream(Label::of(label))
    }
}

thread_local! {
    static SPARE_LABEL: Cell<String> = const { Cell::new(String::new()) };
}

pub struct Label(String);

impl Label {
    fn of(shown: impl std::fmt::Display) -> Self {
        let mut buffer = SPARE_LABEL.take();
        buffer.clear();
        let _ = write!(buffer, "{shown}");
        Self(buffer)
    }
}

impl std::ops::Deref for Label {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for Label {
    fn drop(&mut self) {
        let buffer = std::mem::take(&mut self.0);
        // Fails only while the thread exits; the buffer is then freed.
        let _ = SPARE_LABEL.try_with(|spare| spare.set(buffer));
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
fn resolution_failed(reason: &'static str, stage: &'static str, name: Option<&ApName>) {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if !count.is_power_of_two() {
        return;
    }
    let qname = name.map(|n| n.to_ascii_lower()).unwrap_or_default();
    onetdns_core::warn!(event = "dns.resolution_failed", reason = reason, stage = stage, qname = %qname, count = count, "Could not resolve the query; answered SERVFAIL");
}
