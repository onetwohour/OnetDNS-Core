use onetdns_proto::alias::{answers_question, chain_end};
use onetdns_proto::{Message, RecordType, ResponseCode};

use crate::stats::UpstreamStat;
use crate::upstream::Upstream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RespClass {
    Final,

    Retryable,

    /// NXDOMAIN without a proving SOA, or NOERROR without records for the name.
    Incomplete,
}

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

/// Only powers of two are logged, so an upstream cannot turn the log into load.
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
    /// An empty answer would be cached as a false "does not exist".
    pub(crate) fn outranks(self, kept: RespClass) -> bool {
        self == RespClass::Retryable && kept == RespClass::Incomplete
    }
}

/// An SOA from elsewhere proves nothing, or anyone could deny any name.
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
