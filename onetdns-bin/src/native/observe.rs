//! Records query results to metrics, dnstap, and the query log.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::time::SystemTime;

use onetdns_control::{
    flag, Action, Answers, DnstapProtocol, DnstapWriter, EventDiag, QueryName, Rcode, Recorder,
};
use onetdns_core::{ClientInfo, DropReason, MatchStage, Sent};
use onetdns_forward::ResponseSource;
use onetdns_proto::{Message, Name as ApName, RecordType as ApRt, ResponseCode};
use onetdns_runtime::RequestCtx;

use crate::native::query::{dnstap_proto, RuleMatch};
use crate::native::{NativeFeatures, NativeServer};
use crate::wirecache::ScannedQuery;

/// The rule and list behind a filter verdict, held until recorded.
pub(crate) struct FilterRuleLabel {
    /// The verdict stage name when there is no rule text.
    rule: String,
    list: String,
}

impl FilterRuleLabel {
    pub(crate) fn new(stage: MatchStage, matched: Option<String>, source: Option<String>) -> Self {
        Self {
            rule: matched.unwrap_or_else(|| stage.as_str().to_string()),
            list: source.unwrap_or_default(),
        }
    }

    pub(crate) fn as_match(&self) -> RuleMatch<'_> {
        RuleMatch {
            rule: &self.rule,
            list: &self.list,
        }
    }
}

/// What every record of this client carries.
pub(crate) fn client_diag<'a>(client: &'a ClientInfo, mut diag: EventDiag<'a>) -> EventDiag<'a> {
    diag.client_id = client.client_id.as_deref().unwrap_or("");
    if client.authenticated {
        diag.flags |= flag::AUTHENTICATED;
    }
    diag
}

/// What the log shows of the query itself.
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

/// [`query_flags`] of a query the wire fast path took.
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

/// What the log shows of the response a client got.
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

/// [`response_flags`] of an encoded response.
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

/// The header rcode of an encoded response; extended rcodes live in OPT and are not read.
pub(crate) fn wire_rcode(wire: &[u8]) -> Rcode {
    Rcode::Code(wire.get(3).map_or(0, |low| u16::from(low & 0x0f)))
}

pub(crate) fn wire_size(wire: &[u8]) -> u16 {
    u16::try_from(wire.len()).unwrap_or(u16::MAX)
}

/// dnstap for one query: logs each response as it goes out.
pub(crate) struct Tap<'a> {
    writer: &'a DnstapWriter,
    client: SocketAddr,
    protocol: DnstapProtocol,
    received: SystemTime,
}

impl<'a> Tap<'a> {
    /// None while dnstap is off.
    pub(crate) fn open(features: &'a NativeFeatures, ctx: &RequestCtx) -> Option<Self> {
        Some(Tap {
            writer: features.dnstap.as_deref()?,
            client: ctx.src,
            protocol: dnstap_proto(ctx.transport),
            received: SystemTime::now(),
        })
    }

    pub(crate) fn sent(&self, sent: Sent<'_>) {
        self.writer
            .log_client_response(self.client, self.protocol, self.received, sent.wire);
    }
}

impl NativeServer {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rec_failure(
        &self,
        client: &ClientInfo,
        name: Option<&ApName>,
        qtype: Option<ApRt>,
        reason: &'static str,
        stage: &'static str,
        detail: &str,
    ) {
        resolution_failed(reason, stage, name);
        if let Some(r) = self.events() {
            let (log, stat) = self.filter.load().client_log_stat(client);
            r.record_detailed(
                client.transport,
                Action::ServFail,
                client.source_ip,
                name,
                qtype,
                log,
                stat,
                client_diag(
                    client,
                    EventDiag {
                        rcode: Rcode::Code(ResponseCode::ServFail.0),
                        reason,
                        stage,
                        detail,
                        ..Default::default()
                    },
                ),
            );
        }
    }

    pub(crate) fn rec_final_answer(
        &self,
        client: &ClientInfo,
        request: &Message,
        qname: &ApName,
        qtype: ApRt,
        resp: &Message,
    ) {
        let source = onetdns_forward::take_response_source();
        let Some(recorder) = self.events() else {
            return;
        };
        if resp.header.rcode == ResponseCode::ServFail.0 {
            let detail = format!(
                "The DNS handling path returned a server error response. backend={}",
                self.resolver_mode(client)
            );
            self.rec_failure(
                client,
                Some(qname),
                Some(qtype),
                "UPSTREAM_SERVFAIL",
                "upstream",
                &detail,
            );
            return;
        }
        let action = if resp.header.rcode == ResponseCode::Refused.0 {
            Action::Refused
        } else if resp.header.rcode != ResponseCode::NoError.0
            && resp.header.rcode != ResponseCode::NXDomain.0
        {
            Action::ServFail
        } else {
            Action::Resolved
        };
        let (log, stat) = self.filter.load().client_log_stat(client);
        let mut flags = query_flags(request) | response_flags(resp);
        let upstream = match &source {
            Some(ResponseSource::Cache) => {
                flags |= flag::CACHE_HIT;
                Cow::Borrowed("")
            }
            Some(ResponseSource::Label(label)) => Cow::Borrowed(&**label),
            // Formatted only when the query will be logged.
            Some(source) if log => Cow::Owned(source.to_string()),
            _ => Cow::Borrowed(""),
        };
        self.rec_rc_diag_with(
            recorder,
            client,
            action,
            qname,
            Some(qtype),
            Rcode::Code(resp.header.rcode),
            "",
            log,
            stat,
            None,
            EventDiag {
                answers: Answers::Records(&resp.answers),
                upstream: &upstream,
                flags,
                ..Default::default()
            },
        );
    }

    pub(crate) fn rec_latency(&self, client: &ClientInfo, qname: Option<&ApName>, elapsed_us: u64) {
        if let Some(r) = self.events() {
            let (_, stat) = self.filter.load().client_log_stat(client);
            r.record_latency_for(elapsed_us, stat, qname);
        }
    }

    pub(crate) fn rec(
        &self,
        client: &ClientInfo,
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
        self.rec_rc_diag(client, action, name, qtype, rcode, "");
    }

    pub(crate) fn rec_rc(
        &self,
        client: &ClientInfo,
        action: Action,
        name: Option<&ApName>,
        qtype: Option<ApRt>,
        rcode: ResponseCode,
    ) {
        self.rec_rc_diag(client, action, name, qtype, Rcode::Code(rcode.0), "");
    }

    pub(crate) fn rec_rc_diag<'r>(
        &self,
        client: &ClientInfo,
        action: Action,
        name: Option<&ApName>,
        qtype: Option<ApRt>,
        rcode: Rcode,
        rule: impl Into<RuleMatch<'r>>,
    ) {
        note_rejection(action, client);
        if let Some(recorder) = self.events() {
            let (log, stat) = self.filter.load().client_log_stat(client);
            self.rec_rc_diag_with(
                recorder,
                client,
                action,
                name,
                qtype,
                rcode,
                rule,
                log,
                stat,
                None,
                EventDiag::default(),
            );
        }
    }

    /// Counted as Throttled like rate limiting, but the reason differs, and it tells the operator
    /// whether to look at the client or at server capacity.
    pub(crate) fn rec_overloaded(&self, client: &ClientInfo, name: &ApName, qtype: ApRt) {
        note_rejection(Action::Throttled, client);
        if let Some(recorder) = self.events() {
            let (log, stat) = self.filter.load().client_log_stat(client);
            self.rec_rc_diag_with(
                recorder,
                client,
                Action::Throttled,
                name,
                Some(qtype),
                Rcode::Code(ResponseCode::ServFail.0),
                "",
                log,
                stat,
                Some("MAX_INFLIGHT"),
                EventDiag::default(),
            );
        }
    }

    /// Counted as blocked, with DROPPED where the rcode goes; logging the rcode of a response that
    /// never went out would tell the operator the client got it.
    pub(crate) fn rec_dropped<'r>(
        &self,
        client: &ClientInfo,
        name: &ApName,
        qtype: ApRt,
        rule: impl Into<RuleMatch<'r>>,
    ) {
        if let Some(recorder) = self.events() {
            let (log, stat) = self.filter.load().client_log_stat(client);
            self.rec_rc_diag_with(
                recorder,
                client,
                Action::Blocked,
                name,
                Some(qtype),
                Rcode::Dropped,
                rule,
                log,
                stat,
                None,
                EventDiag::default(),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    /// `reason` is for when the action alone does not decide it; otherwise it comes from the
    /// action. `diag` brings what only the caller knows, such as the answers.
    pub(crate) fn rec_rc_diag_with<'r, 'n>(
        &self,
        recorder: &Recorder,
        client: &ClientInfo,
        action: Action,
        name: impl Into<QueryName<'n>>,
        qtype: Option<ApRt>,
        rcode: Rcode,
        rule: impl Into<RuleMatch<'r>>,
        log: bool,
        stat: bool,
        reason: Option<&'static str>,
        diag: EventDiag<'_>,
    ) {
        let reason = reason.unwrap_or(match action {
            Action::ServFail => "UNSPECIFIED_SERVFAIL",
            Action::Refused | Action::Denied => "POLICY_REFUSED",
            Action::Blocked => "FILTER_BLOCKED",
            Action::Throttled => "RATE_LIMITED",
            _ => "",
        });
        let rule = rule.into();
        recorder.record_detailed(
            client.transport,
            action,
            client.source_ip,
            name,
            qtype,
            log,
            stat,
            client_diag(
                client,
                EventDiag {
                    rcode,
                    reason,
                    rule: rule.rule,
                    list: rule.list,
                    ..diag
                },
            ),
        );
    }
}

/// Logs refused clients. Otherwise the verdicts reach only the stats recorder, and with it off
/// nothing shows why queries fail. Called per verdict, so only powers of two are logged per kind.
pub(super) fn note_rejection(action: Action, client: &ClientInfo) {
    static DENIED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static THROTTLED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let (counter, denied) = match action {
        Action::Denied => (&DENIED, true),
        Action::Throttled => (&THROTTLED, false),
        _ => return,
    };
    let count = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if !count.is_power_of_two() {
        return;
    }
    if denied {
        onetdns_core::warn!(event = "dns.client_rejected", reason = "acl", client = %client.source_ip, count = count, "Blocked a query from an address that is not allowed");
    } else {
        onetdns_core::warn!(event = "dns.client_rejected", reason = "rate_limit", client = %client.source_ip, count = count, "Blocked a rate-limited query");
    }
}

/// Logs silent ACL drops. A dropped query has no rcode and appears in neither the query log nor
/// stats, so this is the only trace. Called per packet and connection, so only powers of two are
/// logged per reason. Unlisted drops come from Internet-wide scanning; one shared counter would
/// bury the drop-list entries.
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

/// Logs a SERVFAIL for a query that could not be resolved. With stats off this is the only trace of
/// resolution failures. Called per query, so only powers of two are logged.
fn resolution_failed(reason: &'static str, stage: &'static str, name: Option<&ApName>) {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if !count.is_power_of_two() {
        return;
    }
    let qname = name.map(|n| n.to_ascii_lower()).unwrap_or_default();
    onetdns_core::warn!(event = "dns.resolution_failed", reason = reason, stage = stage, qname = %qname, count = count, "Could not resolve the query; answered SERVFAIL");
}
