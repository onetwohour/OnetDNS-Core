//! Whether a response ends the query or another upstream should be asked, and the log of the
//! responses that did not.

use onetdns_proto::alias::{answers_question, chain_end};
use onetdns_proto::{Message, RecordType, ResponseCode};

use crate::stats::UpstreamStat;
use crate::upstream::Upstream;

/// Decides whether a response becomes the answer or other upstreams are tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RespClass {
    /// Actually answers the question; the only class counted as success.
    Final,

    Retryable,

    /// Formally successful but with no answer: NXDOMAIN without a proving SOA, NOERROR without
    /// records for the name asked. Taking it would cache a false "does not exist".
    Incomplete,
}

/// NXDOMAIN is final only with a proving SOA; a negative answer without one cannot be cached, so it
/// is Incomplete.
pub(crate) fn response_class(request: &Message, resp: &Message) -> RespClass {
    let rcode = resp.header.rcode;
    if rcode == ResponseCode::NXDomain.0 {
        return if !answers_question(request, &resp.answers) && has_negative_soa(request, resp) {
            RespClass::Final
        } else {
            RespClass::Incomplete
        };
    }
    if rcode == ResponseCode::YXDomain.0 {
        return RespClass::Final;
    }
    if rcode != ResponseCode::NoError.0 {
        return RespClass::Retryable;
    }
    if answers_question(request, &resp.answers) || has_negative_soa(request, resp) {
        RespClass::Final
    } else {
        RespClass::Incomplete
    }
}

/// Logs only every power-of-two such answer from an upstream, so one that keeps sending them does
/// not turn the log into load.
pub(crate) fn observe_non_final(
    upstream: &Upstream,
    stat: &UpstreamStat,
    class: RespClass,
    request: &Message,
    response: &Message,
) {
    let count = stat.note_non_final(class);
    if count.is_power_of_two() {
        let (qname, qtype) = request
            .questions
            .first()
            .map(|question| {
                (
                    question.name.to_ascii_lower(),
                    format!("{:?}", question.qtype),
                )
            })
            .unwrap_or_else(|| ("-".to_string(), "-".to_string()));
        onetdns_core::warn!(event = "forward.upstream_response_anomaly",
            upstream = %upstream.endpoint,
            transport = ?upstream.transport,
            response_class = ?class,
            rcode = response.header.rcode,
            answers = response.answers.len(),
            authorities = response.authorities.len(),
            qname = %qname,
            qtype = %qtype,
            count = count,
            "Upstream DNS server returned a message that is not a final response"
        );
    }
}

impl RespClass {
    /// Whether an answer of this class is kept over one of `kept`'s when none is final: an error
    /// beats an empty answer, which would be cached as a false "does not exist".
    pub(crate) fn outranks(self, kept: RespClass) -> bool {
        self == RespClass::Retryable && kept == RespClass::Incomplete
    }
}

/// Whether the proving SOA comes from an ancestor zone of the query name. Without this check, a
/// response with any SOA attached would prove a name absent, letting an attacker plant negative
/// answers for arbitrary names in the cache.
fn has_negative_soa(request: &Message, resp: &Message) -> bool {
    let Some(question) = request.questions.first() else {
        return false;
    };
    let Some(terminal) = chain_end(request, &resp.answers) else {
        return false;
    };
    resp.authorities.iter().any(|record| {
        record.class == question.qclass
            && record.rtype == RecordType::SOA
            && record.name.num_labels() <= terminal.num_labels()
            && terminal
                .suffix(record.name.num_labels())
                .eq_ignore_case(&record.name)
    })
}

#[cfg(test)]
#[path = "../tests/unit/classify.rs"]
mod tests;
